//go:build !windows

package lmiceroot

import (
	"strings"
	"testing"
)

const hostsBefore = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n# a line by hand\n192.168.1.5 printer\n"

// The block is one marked section: written whole, everything else as it
// was, a second run the same, off takes it out to the byte.
func TestTheHostsBlockIsOneSectionOfItsOwn(t *testing.T) {
	text, err := HostsWithBlock(hostsBefore, []string{"metrics.example.com", "a.example.org", "metrics.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, hostsBefore) {
		t.Fatalf("the rest of the file changed:\n%s", text)
	}
	for _, want := range []string{hostsBegin, "0.0.0.0 a.example.org\n:: a.example.org\n0.0.0.0 metrics.example.com", hostsEnd} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q:\n%s", want, text)
		}
	}
	if got := HostsBlocked(text); strings.Join(got, ",") != "a.example.org,metrics.example.com" {
		t.Fatalf("blocked %v", got)
	}
	again, _ := HostsWithBlock(text, []string{"a.example.org", "metrics.example.com"})
	if again != text {
		t.Fatalf("a second run changed it:\n%s", again)
	}
	fewer, _ := HostsWithBlock(text, []string{"a.example.org"})
	if strings.Contains(fewer, "metrics.example.com") || strings.Count(fewer, hostsBegin) != 1 {
		t.Fatalf("the section is the new list alone:\n%s", fewer)
	}
	off, _ := HostsWithBlock(text, nil)
	if off != hostsBefore {
		t.Fatalf("off left:\n%q", off)
	}
}

// A section written with the old marker lines (before the privacy
// integration left lmice) is read, and writing replaces it with
// one section, so a machine never holds two.
func TestTheHostsBlockTakesOverTheOldSection(t *testing.T) {
	old := hostsBefore + "\n" + hostsOldBegin + "\n0.0.0.0 a.example.org\n:: a.example.org\n" + hostsOldEnd + "\n"
	if got := HostsBlocked(old); strings.Join(got, ",") != "a.example.org" {
		t.Fatalf("blocked %v", got)
	}
	text, err := HostsWithBlock(old, []string{"a.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, hostsOldBegin) || strings.Count(text, hostsBegin) != 1 || strings.Count(text, "0.0.0.0 a.example.org") != 1 {
		t.Fatalf("not one new section:\n%s", text)
	}
	if off, _ := HostsWithBlock(old, nil); off != hostsBefore {
		t.Fatalf("off left:\n%q", off)
	}
}

func TestTheHostsBlockRefusesWhatIsNoHostName(t *testing.T) {
	for _, bad := range []string{"*.sentry.io", "localhost", "a b.com", "evil.com\n1.2.3.4 bank.com", "-x.com", "UPPER.com", "a.com;rm", ""} {
		if _, err := HostsWithBlock(hostsBefore, []string{bad}); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	many := make([]string, HostsMax+1)
	for i := range many {
		many[i] = "h" + strings.Repeat("x", i%5) + ".example.com"
	}
	if _, err := HostsWithBlock(hostsBefore, many); err == nil {
		t.Error("more than HostsMax hosts were taken")
	}
}
