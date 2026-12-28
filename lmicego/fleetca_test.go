package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeFleetCA writes an authority like lmice https's (name-constrained to
// fleet.internal and the private ranges, unless open) where lmice https
// keeps it under home, and returns its file's SHA-256.
func writeFleetCA(t *testing.T, home string, open bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"testco"}, CommonName: "testco private CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	if !open {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = []string{"fleet.internal", ".fleet.internal"}
		for _, cidr := range []string{"10.0.0.0/8", "100.64.0.0/10", "192.168.0.0/16", "127.0.0.0/8"} {
			_, n, _ := net.ParseCIDR(cidr)
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := fleetCAFile(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// The site carries the fleet's authority only for an address that
// authority may sign for: the fleet's own names and private addresses, over
// HTTPS; never for a site on a public certificate (Tailscale Serve's), and
// never from an authority that is not lmice https's (no constraints).
func TestTheSiteCarriesTheFleetsAuthorityForItsOwnAddressesOnly(t *testing.T) {
	home := t.TempDir()
	if _, sum := siteAuthority(home, "https://head.fleet.internal:7346/install"); sum != "" {
		t.Fatal("an authority without a file")
	}
	want := writeFleetCA(t, home, false)
	for base, carried := range map[string]bool{
		"https://head.fleet.internal:7346/install": true,
		"https://fleet.internal/install":           true,
		"https://10.78.0.1:7346/install":           true,
		"https://box.example.ts.net:7346/install":  false,
		"https://fleet.internal.example/install":   false,
		"http://head.fleet.internal:7346/install":  false,
		"https://172.20.0.1:7346/install":          false,
	} {
		pemText, sum := siteAuthority(home, base)
		if carried != (sum == want) || carried != (len(pemText) > 0) {
			t.Errorf("%s: %q", base, sum)
		}
	}
	writeFleetCA(t, home, true)
	if _, sum := siteAuthority(home, "https://head.fleet.internal:7346/install"); sum != "" {
		t.Fatal("an authority without name constraints was carried")
	}
}

// Every line for such a site takes the authority first; a site without one
// keeps its lines as they were.
func TestEveryLineOfTheSiteTakesTheAuthorityFirst(t *testing.T) {
	base, sum := "https://head.fleet.internal:7346/install", strings.Repeat("ab", 32)
	var r InstallerReport
	r.Unix, r.Windows, r.WindowsStandalone, r.WindowsReach = installLines(base)
	r.UnixWith, r.WindowsWith = withLines(base, []string{"widget"})
	r.WindowsUninstall, r.UnixUninstall = uninstallLine(base), unixUninstallLine(base)
	plain := r
	plain.pinLines(base, "")
	if plain.Unix != r.Unix || plain.Windows != r.Windows || plain.WindowsReach != r.WindowsReach || plain.CASHA256 != "" {
		t.Fatal("lines changed without an authority")
	}
	r.pinLines(base, sum)
	for _, l := range []string{r.Unix, r.UnixWith, r.UnixUninstall} {
		if !strings.HasPrefix(l, "sh -c 'curl -fsSko lmice-ca.crt "+base+"/ca.crt && ") || !strings.Contains(l, "grep -q ^"+sum+" ") || !strings.Contains(l, "curl -fsSL --cacert lmice-ca.crt ") || !strings.Contains(l, "| LMICE_CACERT=$PWD/lmice-ca.crt sh") || strings.Count(l, "'") != 2 {
			t.Errorf("unix: %s", l)
		}
	}
	if !strings.HasSuffix(r.UnixWith, "sh -s -- --with widget'") {
		t.Errorf("the products' words were lost: %s", r.UnixWith)
	}
	for _, l := range []string{r.Windows, r.WindowsStandalone, r.WindowsReach, r.WindowsWith, r.WindowsUninstall} {
		if !strings.HasPrefix(l, `curl.exe -fsSko "$env:TEMP\lmice-ca.crt" `+base+"/ca.crt; if ((Get-FileHash ") || !strings.Contains(l, ".Hash -eq '"+sum+"') { Import-Certificate ") || !strings.Contains(l, "Cert:\\CurrentUser\\Root") || !strings.Contains(l, " | iex }") {
			t.Errorf("windows: %s", l)
		}
	}
	if r.CASHA256 != sum || !strings.Contains(authorityText(r), sum) {
		t.Fatal("the report does not name the authority")
	}
	j := joinLines(base, "K7QM-X2PA", sum)
	if !strings.Contains(j["linux"], "--cacert lmice-ca.crt "+base+"/join/K7QM-X2PA.sh | LMICE_CACERT=") || !strings.Contains(j["windows"], "irm "+base+"/join/K7QM-X2PA.ps1 | iex }") {
		t.Fatalf("join: %v", j)
	}
	if j := joinLines(base, "K7QM-X2PA", ""); j["linux"] != "curl -fsSL "+base+"/join/K7QM-X2PA.sh | sh" {
		t.Fatalf("join without an authority: %v", j)
	}
}

// The Linux and macOS line as sh runs it: the authority kept only when its
// SHA-256 is the line's, and then the script fetched with TLS checked
// against it and handed it; a wrong authority installs nothing. curl is a
// stand-in that serves the site's files and refuses --cacert without a
// file.
func TestThePinnedUnixLineTrustsTheRightAuthorityOnly(t *testing.T) {
	needsPOSIXShell(t)
	if _, err := exec.LookPath("sha256sum"); err != nil {
		if _, err := exec.LookPath("shasum"); err != nil {
			t.Skip("no sha256sum or shasum here")
		}
	}
	base := "https://head.fleet.internal:7346/install"
	site, tools := t.TempDir(), t.TempDir()
	ca := "-----BEGIN CERTIFICATE-----\nfleet\n-----END CERTIFICATE-----\n"
	_ = os.WriteFile(filepath.Join(site, "ca.crt"), []byte(ca), 0o644)
	_ = os.WriteFile(filepath.Join(site, "install.sh"), []byte("echo \"installed, the authority in $LMICE_CACERT: $(head -n 1 \"$LMICE_CACERT\")\" \"$@\"\n"), 0o644)
	fake := `#!/bin/sh
out= ca= url=
while [ $# -gt 0 ]; do
	case $1 in
	-fsSko) out=$2; shift 2 ;;
	--cacert) ca=$2; shift 2 ;;
	-*) shift ;;
	*) url=$1; shift ;;
	esac
done
f=` + site + `/${url#` + base + `/}
if [ -n "$out" ]; then cp "$f" "$out"; else [ -f "$ca" ] || exit 77; cat "$f"; fi
`
	_ = os.WriteFile(filepath.Join(tools, "curl"), []byte(fake), 0o755)
	sum := sha256.Sum256([]byte(ca))
	run := func(want string) (string, error) {
		line := pinnedUnix("curl -fsSL "+base+"/install.sh | sh -s -- --with widget", base, want)
		cmd := exec.Command("sh", "-c", line)
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(hex.EncodeToString(sum[:]))
	if err != nil || !strings.Contains(out, "installed, the authority in /") || !strings.Contains(out, "lmice-ca.crt: -----BEGIN CERTIFICATE----- --with widget") {
		t.Fatalf("the right authority: %v\n%s", err, out)
	}
	out, err = run(strings.Repeat("0", 64))
	if err == nil || strings.Contains(out, "installed, the authority") || !strings.Contains(out, "is not the fleet authority this line names") {
		t.Fatalf("a wrong authority: %v\n%s", err, out)
	}
}

// The Windows line as PowerShell runs it, in full and Constrained Language
// Mode: the authority added to the account's Trusted Root and the line run
// only when its SHA-256 is the line's. curl.exe, Import-Certificate, irm
// and iex are stand-ins (Windows' own ones are not on Linux).
func TestThePinnedWindowsLineTrustsTheRightAuthorityOnly(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	base := "https://head.fleet.internal:7346/install"
	ca := "-----BEGIN CERTIFICATE-----\nfleet\n-----END CERTIFICATE-----\n"
	site := t.TempDir()
	_ = os.WriteFile(filepath.Join(site, "ca.crt"), []byte(ca), 0o644)
	sum := sha256.Sum256([]byte(ca))
	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		for want, ok := range map[string]bool{hex.EncodeToString(sum[:]): true, strings.Repeat("0", 64): false} {
			line := pinnedWindows("irm https://head.fleet.internal:7346/reach | iex", base, want)
			line = strings.NewReplacer("curl.exe ", "Fake-Curl ", "Import-Certificate ", "Fake-Import ", "irm ", "Fake-Irm ", "| iex", "| Fake-Iex").Replace(line)
			temp := t.TempDir()
			script := "$ErrorActionPreference = 'Stop'\n$env:TEMP = '" + temp + "'\n" +
				"function Fake-Curl { if ($args[0] -ne '-fsSko') { throw 'not the line''s curl' }; Copy-Item -LiteralPath ('" + site + "/' + ($args[2] -replace '^.*/install/', '')) -Destination $args[1] }\n" +
				"function Fake-Import { [CmdletBinding()] param([string]$file, [string]$CertStoreLocation) Write-Host \"import $CertStoreLocation $((Get-Content -LiteralPath $file -TotalCount 1))\" }\n" +
				"function Fake-Irm { param([string]$url) \"irm $url\" }\n" +
				"function Fake-Iex { process { \"ran: $_\" } }\n" +
				"$ExecutionContext.SessionState.LanguageMode = '" + mode + "'\n" + line + "\n"
			file := filepath.Join(t.TempDir(), "line.ps1")
			_ = os.WriteFile(file, []byte(script), 0o600)
			raw, err := pwshRun(t, func() *exec.Cmd {
				cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
				cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
				return cmd
			})
			out := string(raw)
			if err != nil {
				t.Fatalf("%s: pwsh: %v\n%s", mode, err, out)
			}
			if ok && (!strings.Contains(out, "import Cert:\\CurrentUser\\Root -----BEGIN CERTIFICATE-----") || !strings.Contains(out, "ran: irm https://head.fleet.internal:7346/reach")) {
				t.Fatalf("%s, the right authority:\n%s", mode, out)
			}
			if !ok && (strings.Contains(out, "import") || strings.Contains(out, "ran:") || !strings.Contains(out, "is not the fleet authority this line names")) {
				t.Fatalf("%s, a wrong authority:\n%s", mode, out)
			}
		}
	}
}

// The person answers No to Windows' question, or a policy refuses the
// account's Trusted Root (Import-Certificate's error is not a terminating
// one by itself): the line stops there with that error, and the install
// line is never fetched over a certificate nobody trusts. Run as a person's
// prompt runs it, with PowerShell's default error preference.
func TestThePinnedWindowsLineStopsWhenTheImportIsRefused(t *testing.T) {
	t.Parallel()
	pwsh := pwshForTests(t)
	base := "https://10.78.0.1:7346/install"
	ca := "-----BEGIN CERTIFICATE-----\nfleet\n-----END CERTIFICATE-----\n"
	site := t.TempDir()
	_ = os.WriteFile(filepath.Join(site, "ca.crt"), []byte(ca), 0o644)
	sum := sha256.Sum256([]byte(ca))
	for _, mode := range []string{"FullLanguage", "ConstrainedLanguage"} {
		line := pinnedWindows("irm https://10.78.0.1:7346/reach | iex", base, hex.EncodeToString(sum[:]))
		line = strings.NewReplacer("curl.exe ", "Fake-Curl ", "Import-Certificate ", "Fake-Import ", "irm ", "Fake-Irm ", "| iex", "| Fake-Iex").Replace(line)
		script := "$env:TEMP = '" + t.TempDir() + "'\n" +
			"function Fake-Curl { Copy-Item -LiteralPath ('" + site + "/' + ($args[2] -replace '^.*/install/', '')) -Destination $args[1] }\n" +
			"function Fake-Import { [CmdletBinding()] param([string]$file, [string]$CertStoreLocation) Write-Error 'The operation was canceled by the user.' }\n" +
			"function Fake-Irm { param([string]$url) \"irm $url\" }\n" +
			"function Fake-Iex { process { \"ran: $_\" } }\n" +
			"$ExecutionContext.SessionState.LanguageMode = '" + mode + "'\n" + line + "\n"
		file := filepath.Join(t.TempDir(), "line.ps1")
		_ = os.WriteFile(file, []byte(script), 0o600)
		raw, _ := pwshRun(t, func() *exec.Cmd {
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", file)
			cmd.Env = append(os.Environ(), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
			return cmd
		})
		out := string(raw)
		if strings.Contains(out, "ran:") || !strings.Contains(out, "canceled by the user") {
			t.Fatalf("%s: a refused import went on, or said nothing:\n%s", mode, out)
		}
	}
}

// A head's install site is the head account's while lmice https ran as the
// owner: without an authority in its own home, the site carries the one
// lmice https apply put beside the site's certificate; its own wins.
func TestTheSiteTakesTheAuthorityBesideTheSiteCertificate(t *testing.T) {
	owner, head := t.TempDir(), t.TempDir()
	want := writeFleetCA(t, owner, false)
	old := tlsAuthorityFile
	defer func() { tlsAuthorityFile = old }()
	tlsAuthorityFile = fleetCAFile(owner)
	if _, sum := siteAuthority(head, "https://10.78.0.1:7346/install"); sum != want {
		t.Fatalf("the applied authority: %q", sum)
	}
	if _, sum := siteAuthority(head, "https://box.example.ts.net:7346/install"); sum != "" {
		t.Fatal("carried for a public name")
	}
	own := writeFleetCA(t, head, false)
	if _, sum := siteAuthority(head, "https://10.78.0.1:7346/install"); sum != own || own == want {
		t.Fatalf("its own authority: %q", sum)
	}
}
