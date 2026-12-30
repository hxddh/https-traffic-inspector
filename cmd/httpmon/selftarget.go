package main

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---- requests addressed to the proxy itself ----
//
// Someone who opens the proxy's address in a browser, or a client whose
// target is that address, sends a request httpmon would forward to itself,
// again and again. Such requests are answered here instead.

// proxyListenIP is the address the proxy is bound to; nil until it listens.
var proxyListenIP net.IP

// selfCAPath is where the proxy serves its CA certificate, so a phone or
// browser can fetch it from the address it is being configured with.
const selfCAPath = "/httpmon-ca.crt"

// isSelfTarget reports whether hostport is this proxy's own listener.
func isSelfTarget(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || proxyListenIP == nil || port != proxyPort {
		return false
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else if strings.EqualFold(host, "localhost") {
		ips = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	} else {
		// The port already matches, so this lookup is rare.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return false
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if ip.Equal(proxyListenIP) {
			return true
		}
		if proxyListenIP.IsUnspecified() && isLocalIP(ip) {
			return true
		}
	}
	return false
}

// isLocalIP reports whether ip belongs to this machine.
func isLocalIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// isSelfURL is isSelfTarget for a URL whose port may be the scheme's default.
func isSelfURL(u *url.URL) bool {
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	return isSelfTarget(hostPortDefault(u, port))
}

// serveSelf answers a request made to the proxy's own address: its CA
// certificate, or a page that says what this address is.
func serveSelf(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch req.URL.Path {
	case selfCAPath:
		pem := caPEM()
		w.Header().Set("Content-Type", "application/x-x509-ca-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="httpmon-ca.crt"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(pem)))
		w.Write(pem) //nolint:errcheck
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		//nolint:errcheck
		fmt.Fprintf(w, `<!DOCTYPE html>
<meta name="viewport" content="width=device-width">
<title>httpmon</title>
<h1>httpmon proxy</h1>
<p>This address is an HTTP and HTTPS proxy, not a web site. Set it as the proxy of a client: <code>%s</code></p>
<p>HTTPS clients must trust its CA certificate: <a href="%s">download it</a>.</p>
`, html.EscapeString(req.Host), selfCAPath)
	default:
		http.Error(w, "httpmon: this address is the proxy itself; it serves only / and "+selfCAPath, http.StatusNotFound)
	}
}
