package store

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// B9b/c: when the index is missing a line, has a stale offset, or otherwise
// stops matching the records, the store must fall back to the records (the
// source of truth) rather than returning wrong or invisible exchanges.
func TestCorruptIndex_FallsBackToRecords(t *testing.T) {
	newSession := func(t *testing.T) string {
		dir := t.TempDir()
		w := writeN(t, dir, 0, 1, 5, 10)
		w.Close() //nolint:errcheck
		return dir
	}
	idxPath := func(dir string) string { return filepath.Join(dir, CurrentIndex) }

	// Baseline: healthy index shows all 5.
	t.Run("healthy", func(t *testing.T) {
		dir := newSession(t)
		s, err := Open(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if len(s.Entries) != 5 {
			t.Fatalf("healthy: %d entries, want 5", len(s.Entries))
		}
	})

	// Missing middle line (B9b): still all 5 visible via rescan.
	t.Run("missing-line", func(t *testing.T) {
		dir := newSession(t)
		b, _ := os.ReadFile(idxPath(dir))
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		lines = append(lines[:2], lines[3:]...) // drop the 3rd line
		os.WriteFile(idxPath(dir), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
		s, err := Open(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if len(s.Entries) != 5 {
			t.Fatalf("missing-line: %d entries, want 5", len(s.Entries))
		}
		for i := 1; i <= 5; i++ {
			e, err := s.Read(s.Find(i)[0])
			if err != nil || !strings.HasSuffix(e.URL, "/item/"+strconv.Itoa(i)) {
				t.Fatalf("read %d: %v %v", i, e, err)
			}
		}
	})

	// Stale offset (B9c): first line's length inflated so later offsets are
	// wrong. Must be rejected and rebuilt, and reads must not be garbage.
	t.Run("stale-offset", func(t *testing.T) {
		dir := newSession(t)
		b, _ := os.ReadFile(idxPath(dir))
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		f := strings.SplitN(lines[0], "\t", 4)
		f[2] = "99999" // corrupt len of first entry
		lines[0] = strings.Join(f, "\t")
		os.WriteFile(idxPath(dir), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
		s, err := Open(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for i := 1; i <= 5; i++ {
			e, err := s.Read(s.Find(i)[0])
			if err != nil || !strings.HasSuffix(e.URL, "/item/"+strconv.Itoa(i)) {
				t.Fatalf("stale-offset read %d: %v %v", i, e, err)
			}
		}
	})

	// B9d: a negative length in the index must yield an error, not a panic.
	t.Run("negative-len-no-panic", func(t *testing.T) {
		dir := newSession(t)
		b, _ := os.ReadFile(idxPath(dir))
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		f := strings.SplitN(lines[0], "\t", 4)
		f[2] = "-1"
		lines[0] = strings.Join(f, "\t")
		os.WriteFile(idxPath(dir), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
		// Open rebuilds from records (negative len makes the index invalid),
		// so all 5 are visible and readable without panicking.
		s, err := Open(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if len(s.Entries) != 5 {
			t.Fatalf("negative-len: %d entries, want 5", len(s.Entries))
		}
	})
}
