package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hxddh/https-traffic-inspector/v5/internal/exchange"
)

// testChain builds leaf <- intermediate <- root and returns them leaf first.
func testChain(t *testing.T, leafCN string, sans []string, ips []net.IP) []*x509.Certificate {
	t.Helper()
	mk := func(tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	now := time.Now()
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root := mk(rootT, rootT, &rk.PublicKey, rk)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(3, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	inter := mk(interT, root, &ik.PublicKey, rk)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: leafCN}, DNSNames: sans, IPAddresses: ips,
		NotBefore: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), NotAfter: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	leaf := mk(leafT, inter, &lk.PublicKey, ik)
	return []*x509.Certificate{leaf, inter}
}

func TestFillCertInfo_ChainSANsValidity(t *testing.T) {
	chain := testChain(t, "leaf.test", []string{"leaf.test", "alt.test"}, []net.IP{net.ParseIP("10.0.0.1")})
	ci := &exchange.ConnInfo{}
	fillCertInfo(ci, chain, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))

	if ci.CertSubject != "leaf.test" || ci.CertIssuer != "Test Intermediate" {
		t.Errorf("subject/issuer = %q / %q", ci.CertSubject, ci.CertIssuer)
	}
	if got := strings.Join(ci.CertSANs, ","); got != "leaf.test,alt.test,10.0.0.1" {
		t.Errorf("SANs = %q", got)
	}
	if ci.CertNotBefore != "2026-01-02T03:04:05Z" || ci.CertNotAfter != "2027-01-02T03:04:05Z" {
		t.Errorf("validity = %s → %s", ci.CertNotBefore, ci.CertNotAfter)
	}
	want := []exchange.CertRef{{Subject: "leaf.test", Issuer: "Test Intermediate"}, {Subject: "Test Intermediate", Issuer: "Test Root"}}
	if fmt.Sprint(ci.CertChain) != fmt.Sprint(want) {
		t.Errorf("chain = %v, want %v", ci.CertChain, want)
	}
	if ci.CertDaysLeft == nil || *ci.CertDaysLeft != 215 {
		t.Errorf("days left = %v", ci.CertDaysLeft)
	}
}

// A leaf-only chain records no cert_chain (it would only repeat the leaf), and
// a leaf without a common name still falls back to its first DNS name.
func TestFillCertInfo_LeafOnlyAndSubjectFallback(t *testing.T) {
	chain := testChain(t, "", []string{"only.test"}, nil)
	ci := &exchange.ConnInfo{}
	fillCertInfo(ci, chain[:1], time.Now())
	if ci.CertChain != nil {
		t.Errorf("leaf-only chain should not be recorded, got %v", ci.CertChain)
	}
	if ci.CertSubject != "only.test" {
		t.Errorf("subject fallback = %q, want the first DNS name", ci.CertSubject)
	}
}

func TestFillCertInfo_CapsSANs(t *testing.T) {
	var sans []string
	for i := range maxCertSANs + 5 {
		sans = append(sans, fmt.Sprintf("h%d.test", i))
	}
	chain := testChain(t, "many.test", sans, nil)
	ci := &exchange.ConnInfo{}
	fillCertInfo(ci, chain, time.Now())
	if len(ci.CertSANs) != maxCertSANs+1 || ci.CertSANs[maxCertSANs] != "…(+5 more)" {
		t.Errorf("SANs not capped as expected: %d entries, last %q", len(ci.CertSANs), ci.CertSANs[len(ci.CertSANs)-1])
	}
}

// A verification failure keeps the chain the server presented; any other
// failure records nothing.
func TestFailedCertConn(t *testing.T) {
	chain := testChain(t, "bad.test", []string{"bad.test"}, nil)
	err := fmt.Errorf("Get \"https://bad.test/\": %w",
		&tls.CertificateVerificationError{UnverifiedCertificates: chain, Err: x509.UnknownAuthorityError{}})
	ci := failedCertConn(err, time.Now())
	if ci == nil || ci.CertSubject != "bad.test" || len(ci.CertChain) != 2 {
		t.Fatalf("failedCertConn = %+v", ci)
	}
	if failedCertConn(errors.New("connection refused"), time.Now()) != nil {
		t.Error("non-certificate failure should record no conn")
	}
}

// The detail view labels a failed exchange's certificate as presented (not a
// connection) and marks the issuer the server did not send.
func TestXRay_ShowsPresentedChain(t *testing.T) {
	days := 30
	e := &exchange.Exchange{
		Error: &exchange.Error{Kind: exchange.KindTLSVerify, Message: "x509: certificate signed by unknown authority"},
		Conn: &exchange.ConnInfo{CertSubject: "leaf.test", CertIssuer: "Test Intermediate", CertDaysLeft: &days,
			CertNotBefore: "2026-01-02T03:04:05Z", CertNotAfter: "2027-01-02T03:04:05Z",
			CertSANs:  []string{"leaf.test"},
			CertChain: []exchange.CertRef{{Subject: "leaf.test", Issuer: "Test Intermediate"}, {Subject: "Test Intermediate", Issuer: "Test Root"}}},
	}
	out := formatExchangeXRay(e)
	for _, want := range []string{"Certificate presented: cert leaf.test by Test Intermediate", "SANs: leaf.test",
		"Chain: leaf.test → Test Intermediate → Test Root (not sent)"} {
		if !strings.Contains(out, want) {
			t.Errorf("x-ray lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Connection:") {
		t.Errorf("a failed exchange should not show a Connection line:\n%s", out)
	}

	// Leaf only (new record, no chain): the missing issuer is called out.
	e.Conn.CertChain = nil
	if out := formatExchangeXRay(e); !strings.Contains(out, "Chain: leaf.test → Test Intermediate (not sent)") {
		t.Errorf("leaf-only chain not described:\n%s", out)
	}
}

// Review finding: when the server sends the leaf and the root but omits the
// intermediate, the view must not read as a complete chain. Each certificate's
// issuer is compared with the next presented subject, and a gap is marked.
func TestXRay_MarksMissingIntermediateBetweenPresented(t *testing.T) {
	days := 30
	e := &exchange.Exchange{Conn: &exchange.ConnInfo{
		ID: 1, RemoteAddr: "127.0.0.1:443", TLSVersion: "TLS 1.3",
		CertSubject: "leaf.test", CertIssuer: "Test Intermediate", CertDaysLeft: &days,
		CertNotBefore: "2026-01-02T03:04:05Z", CertNotAfter: "2027-01-02T03:04:05Z",
		CertChain: []exchange.CertRef{
			{Subject: "leaf.test", Issuer: "Test Intermediate"},
			{Subject: "Test Root", Issuer: "Test Root"}, // self-signed root, intermediate omitted
		}}}
	out := formatExchangeXRay(e)
	if want := "Chain: leaf.test → Test Intermediate (not sent) → Test Root"; !strings.Contains(out, want) {
		t.Errorf("missing intermediate not marked; want %q in:\n%s", want, out)
	}
}
