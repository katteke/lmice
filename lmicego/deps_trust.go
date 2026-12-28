package main

// `lmice deps`' trust stores: the root certificates the programs on a
// machine trust where they do not use the system's own store.
//
// The system's side is read on the machine (deps-probe.sh): its bundle
// (/etc/ssl/certs/ca-certificates.crt on Debian and Ubuntu), the roots it
// distrusts (the ! lines of /etc/ca-certificates.conf, deselected, and the
// names its ca-certificates package's changelog says it blocks, with why).
// A removed root's file is gone from the system, so a distrusted root is
// known by what a used copy holds: each root in a used store that the
// system's bundle does not hold is sent here (its DER), and one whose
// names match a distrusted entry is a finding; the others (dropped for
// other reasons, or newer than the system's bundle) are information, and
// so is an expired root, which nothing accepts any more.
//
// Used stores read: each running container's own system store (read from
// outside, as deps reads containers; its fix is a newer image), the store
// compiled into each Node found (Node uses it unless built or started to
// use OpenSSL's), and certifi's cacert.pem in the Python environments deps
// reads, when its where() names that file (judged from its core.py: Debian
// and Ubuntu patch it to return the system's bundle, a copy nobody reads).

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DepsTrust is a machine's trust stores.
type DepsTrust struct {
	// System: the system's bundle read, and how many roots it holds.
	System      string `json:"system,omitempty"`
	SystemRoots int    `json:"system_roots,omitempty"`
	// Distrusted: what the system distrusts, each with why.
	Distrusted []string         `json:"distrusted"`
	Stores     []DepsTrustStore `json:"stores"`
	Unread     []string         `json:"unread,omitempty"`
	entries    []distrustEntry
}

// DepsTrustStore is one store a program uses instead of the system's.
type DepsTrustStore struct {
	// Kind: container, node or certifi.
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	Roots     int    `json:"roots"`
	// UsesSystem: why this copy reads the system's store, so it is not
	// compared.
	UsesSystem string `json:"uses_system,omitempty"`
	// NotInSystem: its roots the system's bundle does not hold.
	NotInSystem []DepsRoot `json:"not_in_system,omitempty"`
	// Unparsed: certificates in it that could not be read.
	Unparsed int `json:"unparsed,omitempty"`
	certs    []string
}

// DepsRoot is one root certificate of a store.
type DepsRoot struct {
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	NotAfter string `json:"not_after"`
	Expired  bool   `json:"expired,omitempty"`
	// Distrusted: the system's entries it matches, with why.
	Distrusted string `json:"distrusted,omitempty"`
}

// distrustEntry is one root the system distrusts, by name.
type distrustEntry struct {
	name, why string
}

// trustUnread is what is not compared, on every machine whose trust
// stores were read.
const trustUnread = "trust stores lmice does not compare yet: Java's keystores, programs that carry roots of their own (a Go or Rust program built with embedded roots), browsers' own stores, certifi in projects' own environments and pip's vendored copy (recent pip uses the system's)"

func (d *DepsDevice) trust() *DepsTrust {
	if d.Trust == nil {
		d.Trust = &DepsTrust{Distrusted: []string{}, Stores: []DepsTrustStore{}}
	}
	return d.Trust
}

// parseTrustLine reads a trust line of the probe.
func parseTrustLine(d *DepsDevice, name, value string, f []string) {
	t := d.trust()
	switch name {
	case "truststore":
		if len(f) < 4 {
			return
		}
		n, _ := strconv.Atoi(f[1])
		p := strings.Join(f[3:], "|")
		if f[0] == "system" {
			t.System, t.SystemRoots = p, n
			t.Unread = append(t.Unread, trustUnread)
			return
		}
		t.Stores = append(t.Stores, DepsTrustStore{Kind: f[0], Roots: n, Container: f[2], Path: p})
	case "trustcert":
		if i := len(t.Stores) - 1; i >= 0 && t.Stores[i].UsesSystem == "" {
			t.Stores[i].certs = append(t.Stores[i].certs, value)
		}
	case "trustuses":
		if len(f) >= 3 {
			t.Stores = append(t.Stores, DepsTrustStore{Kind: f[0], Path: f[1], UsesSystem: strings.Join(f[2:], "|")})
		}
	case "trustunread":
		t.Unread = append(t.Unread, value)
	case "distrust":
		switch {
		case f[0] == "deselected" && len(f) >= 2:
			label := strings.TrimSuffix(path.Base(f[1]), ".crt")
			t.entries = append(t.entries, distrustEntry{name: strings.ReplaceAll(label, "_", " "), why: "deselected in /etc/ca-certificates.conf (" + f[1] + ")"})
		case f[0] == "blocked" && len(f) >= 3:
			t.entries = append(t.entries, distrustEntry{name: f[1], why: "blocked by its ca-certificates package: " + f[2]})
		}
	}
}

// trustGeneric are words of a root's name that say nothing of whose it is.
var trustGeneric = map[string]bool{"root": true, "ca": true, "certificate": true, "certification": true, "authority": true, "the": true, "of": true}

func nameWords(s string) map[string]bool {
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if !trustGeneric[w] {
			words[w] = true
		}
	}
	return words
}

// distrustedBy is the system's entries a root matches, by name: the
// distinctive words of its common name (its unit's when it has none) are
// all in the entry's, and the entry's are all in the root's names with
// its organisation's (Debian's label "Comodo AAA Services root" is the
// root "AAA Certificate Services" of "Comodo CA Limited"). A root the
// system's bundle holds is never asked, so a near name cannot make a
// trusted root distrusted.
func distrustedBy(c *x509.Certificate, entries []distrustEntry) string {
	cn := c.Subject.CommonName
	if cn == "" && len(c.Subject.OrganizationalUnit) > 0 {
		cn = c.Subject.OrganizationalUnit[0]
	}
	own := nameWords(cn)
	if len(own) == 0 {
		return ""
	}
	all := nameWords(cn + " " + strings.Join(c.Subject.Organization, " ") + " " + strings.Join(c.Subject.OrganizationalUnit, " "))
	var why []string
	for _, e := range entries {
		label := nameWords(e.name)
		ok := len(label) > 0
		for w := range own {
			ok = ok && label[w]
		}
		for w := range label {
			ok = ok && all[w]
		}
		if ok && !slices.Contains(why, e.why) {
			why = append(why, e.why)
		}
	}
	return strings.Join(why, "; ")
}

func rootName(c *x509.Certificate) string {
	switch {
	case c.Subject.CommonName != "":
		return c.Subject.CommonName
	case len(c.Subject.OrganizationalUnit) > 0:
		return c.Subject.OrganizationalUnit[0]
	case len(c.Subject.Organization) > 0:
		return c.Subject.Organization[0]
	}
	return c.Subject.String()
}

// judgeTrust reads the roots each used store holds beyond the system's and
// adds a finding per store that has any.
func judgeTrust(d *DepsDevice, now time.Time) {
	t := d.Trust
	if t == nil {
		return
	}
	t.Distrusted = []string{}
	for _, e := range t.entries {
		t.Distrusted = append(t.Distrusted, e.name+": "+e.why)
	}
	images := map[string]string{}
	for _, c := range d.Containers {
		images[c.Name] = c.Image
	}
	for i := range t.Stores {
		s := &t.Stores[i]
		s.Image = images[s.Container]
		for _, b := range s.certs {
			der, err := base64.StdEncoding.DecodeString(b)
			if err != nil {
				s.Unparsed++
				continue
			}
			c, err := x509.ParseCertificate(der)
			if err != nil {
				s.Unparsed++
				continue
			}
			sum := sha256.Sum256(der)
			s.NotInSystem = append(s.NotInSystem, DepsRoot{Name: rootName(c), SHA256: hex.EncodeToString(sum[:]), NotAfter: c.NotAfter.UTC().Format("2006-01-02"), Expired: c.NotAfter.Before(now), Distrusted: distrustedBy(c, t.entries)})
		}
		s.certs = nil
		if f, ok := trustFinding(d, *s); ok {
			d.Findings = append(d.Findings, f)
		}
	}
	sort.SliceStable(d.Findings, func(i, j int) bool {
		return severityRank(d.Findings[i].Severity) > severityRank(d.Findings[j].Severity)
	})
}

// trustFinding: a store with roots the system distrusts is a warning, one
// with other roots the system does not hold information.
func trustFinding(d *DepsDevice, s DepsTrustStore) (DepsFinding, bool) {
	var bad, other []DepsRoot
	for _, r := range s.NotInSystem {
		if r.Distrusted != "" && !r.Expired {
			bad = append(bad, r)
		} else {
			other = append(other, r)
		}
	}
	if len(bad) == 0 && len(other) == 0 {
		return DepsFinding{}, false
	}
	where := s.Kind + ": " + s.Path
	what := fmt.Sprintf("%s's store %s", s.Kind, s.Path)
	if s.Container != "" {
		where = fmt.Sprintf("container %s: %s", s.Container, s.Path)
		what = fmt.Sprintf("container %s (%s)", s.Container, s.Image)
	}
	f := DepsFinding{Rule: "trust", Where: []string{where}, Container: s.Container, Image: s.Image}
	describe := func(rs []DepsRoot) string {
		var parts []string
		for _, r := range rs {
			p := fmt.Sprintf("%s (SHA-256 %s, until %s", r.Name, r.SHA256, r.NotAfter)
			if r.Expired {
				p += ", expired"
			}
			if r.Distrusted != "" {
				p += "; on " + d.Device + ": " + r.Distrusted
			}
			parts = append(parts, p+")")
		}
		return strings.Join(parts, "; ")
	}
	if len(bad) == 0 {
		f.Severity = "info"
		f.Title = fmt.Sprintf("%s: %s trusts %d root(s) the system's store does not hold", d.Device, what, len(other))
		f.Detail = fmt.Sprintf("None of them is one %s distrusts, or each has expired (nothing accepts it any more); a root its store dropped for another reason, or one newer than it: %s.", d.Device, describe(other))
		f.Fix = "nothing to act on"
		return f, true
	}
	var names []string
	for _, r := range bad {
		names = append(names, r.Name)
	}
	f.Severity = "warn"
	f.Title = fmt.Sprintf("%s: %s trusts %d root(s) the system distrusts: %s", d.Device, what, len(bad), listOf(names, 3, nil))
	f.Detail = fmt.Sprintf("What uses this store accepts a certificate chained to them, which the system's own store refuses. %s.", describe(bad))
	if len(other) > 0 {
		f.Detail += fmt.Sprintf(" It also holds %d other root(s) the system's store does not (-o json lists them).", len(other))
	}
	switch s.Kind {
	case "container":
		f.Fix = fmt.Sprintf("a newer image of %s (%s) whose ca-certificates leaves them out: pull it and recreate the container (lmice deps fix moves a container on when a package finding in it names a fix); lmice does not rebuild images", s.Container, s.Image)
	case "node":
		f.Fix = "a Node release whose bundled roots leave them out (its patch through mise or nvm), or start it with --use-openssl-ca (or --use-system-ca on a newer Node) so it reads the system's store"
	case "certifi":
		f.Fix = "a certifi release without them in that environment (pipx upgrade or uv tool upgrade the tool that brings it), or SSL_CERT_FILE and REQUESTS_CA_BUNDLE set to the system's bundle for it"
	default:
		f.Fix = "a copy of the store without them, or the program pointed at the system's store"
	}
	return f, true
}

// textTrust is a machine's trust stores, a line each.
func textTrust(d DepsDevice) string {
	t := d.Trust
	if t == nil {
		return ""
	}
	var b strings.Builder
	if t.System != "" {
		fmt.Fprintf(&b, "   trust: the system's store %s, %d root(s); %d distrusted entr(ies)\n", t.System, t.SystemRoots, len(t.entries))
	}
	for _, s := range t.Stores {
		place := s.Kind + " " + s.Path
		if s.Container != "" {
			place = "container " + s.Container + " " + s.Path
		}
		if s.UsesSystem != "" {
			fmt.Fprintf(&b, "   trust: %s uses the system's store (%s)\n", place, s.UsesSystem)
			continue
		}
		bad := 0
		for _, r := range s.NotInSystem {
			if r.Distrusted != "" && !r.Expired {
				bad++
			}
		}
		fmt.Fprintf(&b, "   trust: %s, %d root(s), %d not in the system's, %d it distrusts\n", place, s.Roots, len(s.NotInSystem), bad)
	}
	for _, u := range t.Unread {
		fmt.Fprintf(&b, "   trust not read: %s\n", u)
	}
	return b.String()
}
