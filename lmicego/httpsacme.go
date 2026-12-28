package main

// `lmice https acme`: a certificate from Let's Encrypt by DNS-01 at
// Cloudflare, checked against DNS before any live request, using the system
// certbot package and its own renewal timer (ADR 0066).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/vault"
)

const httpsAcmeMaxNames = 10

type httpsAcmeRequest struct {
	Names   []string
	Host    string
	Email   string
	Token   string
	Staging bool
}

// httpsAcmeName accepts two or more lowercase DNS labels, the last with a
// letter, and at most one `*.` prefix.
func httpsAcmeName(name string) bool {
	bare := strings.TrimPrefix(name, "*.")
	if len(bare) > 253 {
		return false
	}
	labels := strings.Split(bare, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := range len(label) {
			b := label[i]
			if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	for i := range len(tld) {
		if tld[i] >= 'a' && tld[i] <= 'z' {
			return true
		}
	}
	return false
}

// httpsAcmeCovers reports whether a certificate for name is valid for host.
func httpsAcmeCovers(name, host string) bool {
	if base, ok := strings.CutPrefix(name, "*."); ok {
		label, rest, has := strings.Cut(host, ".")
		return has && rest == base && label != ""
	}
	return name == host
}

func httpsAcmeEmail(email string) bool {
	user, domain, ok := strings.Cut(email, "@")
	if !ok || user == "" || len(user) > 64 || strings.HasPrefix(domain, "*.") {
		return false
	}
	for i := range len(user) {
		b := user[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("._+-", b) >= 0) {
			return false
		}
	}
	return httpsAcmeName(domain)
}

func httpsPlainSecret(word string) bool {
	if word == "" || len(word) > 128 {
		return false
	}
	for i := range len(word) {
		b := word[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || strings.IndexByte("._-", b) >= 0) {
			return false
		}
	}
	return true
}

func httpsAcmeHost(device string, req httpsAcmeRequest) (string, error) {
	if len(req.Names) == 0 || len(req.Names) > httpsAcmeMaxNames {
		return "", fmt.Errorf("give 1 to %d names (*.example.com example.com)", httpsAcmeMaxNames)
	}
	for i, name := range req.Names {
		if !httpsAcmeName(name) {
			return "", fmt.Errorf("%q is not a name a certificate can hold: lowercase, two labels or more, `*.` only in front", name)
		}
		if slices.Contains(req.Names[:i], name) {
			return "", fmt.Errorf("%s is given twice", name)
		}
	}
	if !httpsAcmeEmail(req.Email) {
		return "", errors.New("--email: the address Let's Encrypt writes to about this certificate (name@example.com)")
	}
	v, name, hasSlash := strings.Cut(req.Token, "/")
	if !hasSlash || !httpsPlainSecret(v) || !httpsPlainSecret(name) {
		return "", errors.New("--token: the Cloudflare token's place in the vault, VAULT/NAME")
	}
	host := req.Host
	if host == "" {
		for _, n := range req.Names {
			if !strings.HasPrefix(n, "*.") {
				host = n
				break
			}
		}
		if host == "" {
			host = fmt.Sprintf("%s.%s", strings.ToLower(device), strings.TrimPrefix(req.Names[0], "*."))
		}
	}
	if strings.HasPrefix(host, "*.") || !httpsAcmeName(host) {
		return "", fmt.Errorf("--host: the one name the sites are served at (head.example.com), not %q", host)
	}
	covered := false
	for _, n := range req.Names {
		if httpsAcmeCovers(n, host) {
			covered = true
			break
		}
	}
	if !covered {
		return "", fmt.Errorf("%s is not among the certificate's names (%s): add it, or give --host", host, strings.Join(req.Names, ", "))
	}
	return host, nil
}

func httpsLineage(staging bool) string {
	if staging {
		return "lmice-staging"
	}
	return "lmice"
}

const httpsAcmeHook = `#!/bin/sh
# lmice https acme: certbot's deploy hook (written by lmice https acme).
# The certificate certbot issued or renewed for lmice goes where nginx reads
# it, then nginx reloads. Other certificates on this machine are not touched.
set -eu
le=/etc/letsencrypt
tls=/etc/lmice/tls
want=$(cat "$le/lmice/lineage" 2>/dev/null) || exit 0
[ -n "$want" ] && [ "${RENEWED_LINEAGE:-}" = "$le/live/$want" ] || exit 0
mkdir -p "$tls"
chmod 755 "$tls" "$(dirname "$tls")"
( umask 077; cp "$RENEWED_LINEAGE/privkey.pem" "$tls/server.key.new" )
chmod 600 "$tls/server.key.new"
cp "$RENEWED_LINEAGE/fullchain.pem" "$tls/server.crt.new"
chmod 644 "$tls/server.crt.new"
mv "$tls/server.key.new" "$tls/server.key"
mv "$tls/server.crt.new" "$tls/server.crt"
printf 'acme' > "$tls/san"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx 2>/dev/null; then
  systemctl reload nginx
fi
echo "deployed=$tls/server.crt"
`

const httpsAcmeRoot = `set -eu
export LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin"
if [ "$(id -u)" = 0 ]; then s=
elif sudo -n true 2>/dev/null </dev/null; then s='sudo -n'
else
  token=
  echo "error=this is a root step on $(hostname): run it in a terminal as an account with sudo (it asks for the password once), or as root; nothing was changed"
  exit 3
fi
`

func httpsAcmeScript(names []string, host, email string, staging bool) string {
	var domains strings.Builder
	for _, n := range names {
		fmt.Fprintf(&domains, "-d '%s' ", n)
	}
	testFlag := ""
	stagingFlag := 0
	if staging {
		testFlag = "--test-cert "
		stagingFlag = 1
	}
	return fmt.Sprintf(`IFS= read -r token || true
%s[ -n "$token" ] || { echo "error=no token came on stdin; nothing was changed"; exit 2; }
le=%s
tls=/etc/lmice/tls
own="$le/lmice"
hook="$le/renewal-hooks/deploy/lmice-https"
lineage=%s
put() { $s sh -c 'umask 077; cat > "$1.new"; chmod "$2" "$1.new"; mv "$1.new" "$1"' sh "$1" "$2"; }
# 1. Debian's own packages: certbot with its Cloudflare plugin, and the
#    certbot.timer that renews (as root, twice a day, under 30 days left).
if ! command -v certbot >/dev/null || ! dpkg -s python3-certbot-dns-cloudflare >/dev/null 2>&1; then
  command -v apt-get >/dev/null || { token=; echo "error=certbot and python3-certbot-dns-cloudflare are missing and there is no apt-get to install them"; exit 3; }
  if ! $s env DEBIAN_FRONTEND=noninteractive apt-get install -y -q certbot python3-certbot-dns-cloudflare >/dev/null 2>&1; then
    $s apt-get update -q >/dev/null 2>&1 || true
    $s env DEBIAN_FRONTEND=noninteractive apt-get install -y -q certbot python3-certbot-dns-cloudflare >/dev/null 2>&1 || { token=; echo "error=apt-get could not install certbot python3-certbot-dns-cloudflare"; exit 4; }
  fi
  echo "installed=certbot python3-certbot-dns-cloudflare"
fi
# 2. The token: root's only (0600 in a 0700 folder), where certbot reads it
#    at every renewal. A replaced token is not kept: the vault holds it.
$s mkdir -p "$own" "$le/renewal-hooks/deploy"
$s chmod 700 "$own"
printf '# lmice https acme: the Cloudflare API token certbot uses (Zone / DNS / Edit, one zone)\ndns_cloudflare_api_token = %%s\n' "$token" | put "$own/cloudflare.ini" 600
token=
echo "token=$own/cloudflare.ini"
# 3. The deploy hook, and which lineage it serves (the old one put back when
#    certbot fails).
put "$hook" 755 <<'LMICE_HOOK'
%sLMICE_HOOK
old=$($s cat "$own/lineage" 2>/dev/null || true)
printf '%%s\n' "$lineage" | put "$own/lineage" 600
# The fleet authority's certificate, the first time: kept beside it.
if $s test -f "$tls/server.crt" && [ "$($s cat "$tls/san" 2>/dev/null || true)" != acme ]; then
  d=$(date +%%Y%%m%%d); sfx=bak-$d; i=1
  while $s test -e "$tls/server.crt.$sfx"; do i=$((i + 1)); sfx=bak-$d-$i; done
  $s cp -p "$tls/server.crt" "$tls/server.crt.$sfx"
  if $s test -f "$tls/server.key"; then $s cp -p "$tls/server.key" "$tls/server.key.$sfx"; fi
  echo "kept=$tls/server.crt.$sfx"
fi
# 4. The certificate, by DNS-01 through the zone's API: the server needs no
#    port open to the internet.
if ! out=$($s certbot certonly --non-interactive --agree-tos --no-eff-email --email '%s' \
    --dns-cloudflare --dns-cloudflare-credentials "$own/cloudflare.ini" --dns-cloudflare-propagation-seconds 30 \
    --cert-name "$lineage" --keep-until-expiring %s%s2>&1); then
  if [ -n "$old" ]; then printf '%%s\n' "$old" | put "$own/lineage" 600; else $s rm -f "$own/lineage"; fi
  # certbot's reason, not its headings ("An unexpected error occurred:",
  # where its log is, where to ask for help).
  why=$(printf '%%s\n' "$out" | grep -v -e '^Saving debug log' -e 'error occurred:$' -e '^Ask for help' -e 'letsencrypt.log' -e '^ *$' | grep -m 1 -iE 'error|problem|unable|detail|failed|refused' || printf '%%s\n' "$out" | tail -n 1)
  echo "error=certbot: $why (its log: /var/log/letsencrypt/letsencrypt.log)"
  exit 4
fi
# 5. Where nginx reads it, now (certbot runs the hook only when it issued
#    one), and the source written down for apply and the status.
$s env RENEWED_LINEAGE="$le/live/$lineage" "$hook" >/dev/null
printf "# lmice https acme: this device's certificate comes from Let's Encrypt (lmice https acme --off goes back to the fleet's own authority)\nsource=letsencrypt\nnames=%%s\nhost=%%s\nlineage=%%s\nstaging=%%s\n" '%s' '%s' "$lineage" '%d' | put %s 644
# 6. Renewal: Debian's certbot.timer, as root; the hook reloads nginx.
if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
  $s systemctl enable --now certbot.timer >/dev/null 2>&1 || true
  echo "renewal=certbot.timer $(systemctl is-active certbot.timer 2>/dev/null || true)"
else
  echo "renewal=cron (/etc/cron.d/certbot)"
fi
echo "issued=$lineage until $(openssl x509 -in "$tls/server.crt" -noout -enddate 2>/dev/null | cut -d= -f2)"
`,
		httpsAcmeRoot,
		httpsLetsEncryptDir,
		httpsLineage(staging),
		httpsAcmeHook,
		email,
		testFlag,
		domains.String(),
		strings.Join(names, " "),
		host,
		stagingFlag,
		httpsAcmeFile,
	)
}

func httpsAcmeOffScript() string {
	return fmt.Sprintf(`%stls=/etc/lmice/tls
own=%s/lmice
[ -f %s ] || { echo "off=already: the fleet's own authority"; exit 0; }
d=$(date +%%Y%%m%%d); sfx=bak-$d; i=1
while $s test -e "%s.$sfx"; do i=$((i + 1)); sfx=bak-$d-$i; done
$s mv %s "%s.$sfx"
if $s test -f "$own/lineage"; then $s mv "$own/lineage" "$own/lineage.$sfx"; fi
printf off | $s sh -c 'cat > "$1"' sh "$tls/san"
echo "off=%s.$sfx"
`, httpsAcmeRoot, httpsLetsEncryptDir, httpsAcmeFile, httpsAcmeFile, httpsAcmeFile, httpsAcmeFile, httpsAcmeFile)
}

type httpsZoneKind int

const (
	zoneCloudflare httpsZoneKind = iota
	zoneElsewhere
	zoneMissing
	zoneUnknown
)

type httpsZone struct {
	Kind httpsZoneKind
	Name string
	NS   []string
	Why  string
}

func (z httpsZone) ready() bool { return z.Kind == zoneCloudflare }

func (z httpsZone) equal(other httpsZone) bool {
	return z.Kind == other.Kind && z.Name == other.Name && z.Why == other.Why && slices.Equal(z.NS, other.NS)
}

func (z httpsZone) line(name string) string {
	switch z.Kind {
	case zoneCloudflare:
		return fmt.Sprintf("zone %s: answers, at Cloudflare (%s)", z.Name, strings.Join(z.NS, ", "))
	case zoneElsewhere:
		return fmt.Sprintf("zone %s: its nameservers are %s, not Cloudflare's: set the two Cloudflare gives the zone at the registrar first", z.Name, strings.Join(z.NS, ", "))
	case zoneMissing:
		return fmt.Sprintf("%s: no zone above it answers yet (the domain is not bought, or its nameservers are not set)", name)
	default:
		return fmt.Sprintf("%s: DNS could not be asked (%s)", name, z.Why)
	}
}

func httpsZoneOf(name string, server netip.AddrPort) httpsZone {
	labels := strings.Split(strings.TrimPrefix(name, "*."), ".")
	for len(labels) >= 2 {
		candidate := strings.Join(labels, ".")
		ns, err := httpsDNSNS(candidate, server)
		if err != nil {
			return httpsZone{Kind: zoneUnknown, Why: err.Error()}
		}
		if len(ns) > 0 {
			allCF := true
			for _, host := range ns {
				if !strings.HasSuffix(host, ".ns.cloudflare.com") {
					allCF = false
					break
				}
			}
			if allCF {
				return httpsZone{Kind: zoneCloudflare, Name: candidate, NS: ns}
			}
			return httpsZone{Kind: zoneElsewhere, Name: candidate, NS: ns}
		}
		labels = labels[1:]
	}
	return httpsZone{Kind: zoneMissing}
}

func httpsDNSResolver() netip.AddrPort {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if ip, err := netip.ParseAddr(fields[1]); err == nil {
					return netip.AddrPortFrom(ip, 53)
				}
			}
		}
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 53}), 53)
}

func httpsDNSQuery(id uint16, name string) []byte {
	packet := make([]byte, 0, 64)
	packet = binary.BigEndian.AppendUint16(packet, id)
	packet = append(packet, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(name, ".") {
		packet = append(packet, byte(len(label)))
		packet = append(packet, label...)
	}
	packet = append(packet, 0, 0, 2, 0, 1)
	return packet
}

func httpsDNSNS(name string, server netip.AddrPort) ([]string, error) {
	network := "udp4"
	if server.Addr().Is6() {
		network = "udp6"
	}
	raddr := net.UDPAddrFromAddrPort(server)
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	id := uint16(os.Getpid()) ^ (uint16(len(name))<<8 | uint16(len(name))>>8)
	packet := httpsDNSQuery(id, name)
	buf := make([]byte, 4096)
	lastErr := ""
	for range 2 {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.WriteToUDP(packet, raddr); err != nil {
			lastErr = err.Error()
			continue
		}
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		if from != server {
			lastErr = "an answer from another address"
			continue
		}
		return httpsDNSParse(buf[:n], id, name)
	}
	return nil, fmt.Errorf("%s: %s", server.String(), lastErr)
}

func httpsDNSParse(packet []byte, id uint16, name string) ([]string, error) {
	u16 := func(at int) (int, bool) {
		if at+2 > len(packet) {
			return 0, false
		}
		return int(binary.BigEndian.Uint16(packet[at : at+2])), true
	}
	gotID, ok := u16(0)
	if len(packet) < 12 || !ok || gotID != int(id) || packet[2]&0x80 == 0 {
		return nil, errors.New("not an answer to the question")
	}
	switch code := packet[3] & 0x0f; code {
	case 0:
	case 3:
		return []string{}, nil
	default:
		return nil, fmt.Errorf("the resolver answered with error code %d", code)
	}
	questions, ok1 := u16(4)
	answers, ok2 := u16(6)
	if !ok1 || !ok2 {
		return nil, errors.New("a broken answer")
	}
	at := 12
	for range questions {
		_, next, ok := httpsDNSReadName(packet, at)
		if !ok || next+4 > len(packet) {
			return nil, errors.New("a broken answer")
		}
		at = next + 4
	}
	found := []string{}
	for range answers {
		owner, next, ok := httpsDNSReadName(packet, at)
		if !ok {
			return nil, errors.New("a broken answer")
		}
		kind, ok1 := u16(next)
		length, ok2 := u16(next + 8)
		data := next + 10
		if !ok1 || !ok2 || data+length > len(packet) {
			return nil, errors.New("a broken answer")
		}
		if kind == 2 && strings.EqualFold(owner, name) {
			ns, _, ok := httpsDNSReadName(packet, data)
			if !ok {
				return nil, errors.New("a broken answer")
			}
			found = append(found, strings.ToLower(ns))
		}
		at = data + length
	}
	return found, nil
}

func httpsDNSReadName(packet []byte, at int) (string, int, bool) {
	var labels []string
	end := -1
	for range 64 {
		if at >= len(packet) {
			return "", 0, false
		}
		length := int(packet[at])
		switch {
		case length == 0:
			if end < 0 {
				end = at + 1
			}
			return strings.Join(labels, "."), end, true
		case length >= 0xc0:
			if at+1 >= len(packet) {
				return "", 0, false
			}
			if end < 0 {
				end = at + 2
			}
			at = ((length & 0x3f) << 8) | int(packet[at+1])
		case length <= 63:
			if at+1+length > len(packet) {
				return "", 0, false
			}
			labels = append(labels, string(packet[at+1:at+1+length]))
			at += 1 + length
		default:
			return "", 0, false
		}
	}
	return "", 0, false
}

func httpsSudoOnce(device string) error {
	if device != httpsDeviceFunc() {
		return nil
	}
	if os.Geteuid() == 0 {
		return nil
	}
	if exec.Command("sudo", "-n", "true").Run() == nil {
		return nil
	}
	if !cli.Terminal(os.Stdin) || !cli.Terminal(os.Stderr) {
		return nil
	}
	fmt.Fprintln(os.Stderr, "This is a root step: sudo asks for your password once.")
	cmd := exec.Command("sudo", "-v")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sudo did not give root on %s; nothing was changed", device)
	}
	return nil
}

func httpsAcmeResult(device, output, token string) (string, error) {
	if token != "" {
		output = strings.ReplaceAll(output, token, "[token]")
	}
	var kv []string
	for _, line := range strings.Split(output, "\n") {
		if msg, ok := strings.CutPrefix(line, "error="); ok {
			return "", fmt.Errorf("%s: %s", device, msg)
		}
		if strings.Contains(line, "=") {
			kv = append(kv, strings.Replace(line, "=", ": ", 1))
		}
	}
	return strings.Join(kv, ", "), nil
}

// httpsVaultForStep reads a single-line secret for `lmice https acme`,
// enforcing local data boundary, vault policy, secret uses (`run`), and
// approval.
func httpsVaultForStep(opts cli.Options, spec, purpose, device string) (string, error) {
	if !vault.Here() {
		return "", fmt.Errorf("%s: this account has no vault here (lmice vault init, then lmice vault add %s); the secret is read where the step runs", spec, spec)
	}
	if keepsDataHere() && device != httpsDeviceFunc() {
		return "", fmt.Errorf("%s: this device keeps its data on it (data = \"local\"), so its secrets go to %s only from %s's own vault", spec, device, device)
	}
	cfg, err := vault.ReadConfig()
	if err != nil {
		return "", err
	}
	path, which, hasColon := strings.Cut(spec, ":")
	if hasColon && which != "password" {
		return "", fmt.Errorf("%s: give the secret itself, VAULT/NAME", spec)
	}
	v, name, hasSlash := strings.Cut(path, "/")
	if !hasSlash {
		return "", fmt.Errorf("secrets are VAULT/NAME (e.g. work/github); vaults: %s", strings.Join(cfg.Vaults, ", "))
	}
	if !slices.Contains(cfg.Vaults, v) || !vault.Plain(name) {
		return "", fmt.Errorf("no secret %s/%s", v, name)
	}
	secretPath, _ := vault.Files(v, name)
	if _, err := os.Stat(secretPath); err != nil {
		return "", fmt.Errorf("no secret %s/%s", v, name)
	}
	if vault.Protected(v) {
		return "", fmt.Errorf("the %s vault is protected with a passphrase and agents never open it; what agents use is in %s (lmice vault)", v, vault.Org())
	}
	mustAsk, err := vault.Check(v, name, "run")
	if err != nil {
		return "", err
	}
	meta := vault.ReadMeta(v, name)
	if meta.Ask || mustAsk {
		question := fmt.Sprintf("Use %s/%s for %s?", v, name, purpose)
		if err := cli.Approve(opts, question); err != nil {
			return "", err
		}
	} else {
		p := purpose
		if len(p) > 160 {
			p = p[:160]
		}
		_ = changes.Append(changes.Path(), "vault.use", fmt.Sprintf("used %s/%s for %s", v, name, p), "", platform.DeviceName(""), nil, time.Now())
	}
	payload, err := vault.Decrypt(v, name)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(payload.Password)
	if value == "" || strings.ContainsAny(value, "\n\r") {
		return "", fmt.Errorf("%s/%s is empty or more than one line", v, name)
	}
	return value, nil
}

func httpsAcme(opts cli.Options, device string, req httpsAcmeRequest) (string, error) {
	if device == "" {
		device = httpsDeviceFunc()
	}
	host, err := httpsAcmeHost(device, req)
	if err != nil {
		return "", err
	}
	server := httpsResolverFunc()
	type namedZone struct {
		name string
		zone httpsZone
	}
	var zones []namedZone
	for _, name := range req.Names {
		z := httpsZoneOf(name, server)
		seen := false
		for _, prev := range zones {
			if prev.zone.equal(z) {
				seen = true
				break
			}
		}
		if !seen {
			zones = append(zones, namedZone{name: name, zone: z})
		}
	}
	ready := true
	for _, z := range zones {
		if !z.zone.ready() {
			ready = false
		}
	}
	kind := "a"
	testCert := ""
	if req.Staging {
		kind = "a staging (test, trusted by nothing)"
		testCert = " --test-cert"
	}
	plan := []string{
		fmt.Sprintf("%s certificate from Let's Encrypt for %s on %s, by DNS-01 at Cloudflare:", kind, strings.Join(req.Names, ", "), device),
	}
	for _, z := range zones {
		plan = append(plan, "  "+z.zone.line(z.name))
	}
	plan = append(plan,
		"  1. certbot and python3-certbot-dns-cloudflare, Debian's own packages, when missing",
		fmt.Sprintf("  2. the token from %s into %s/lmice/cloudflare.ini (root only, 0600); never shown", req.Token, httpsLetsEncryptDir),
		fmt.Sprintf("  3. certbot certonly --dns-cloudflare --cert-name %s%s as root, its deploy hook %s/renewal-hooks/deploy/lmice-https putting it in /etc/lmice/tls and reloading nginx", httpsLineage(req.Staging), testCert, httpsLetsEncryptDir),
		"  4. renewal by Debian's certbot.timer, as root, under 30 days left; lmice's own account takes no part",
		fmt.Sprintf("  then the sites answer at https://%s:PORT (after lmice https apply)", host),
	)
	fmt.Fprintln(os.Stderr, strings.Join(plan, "\n"))
	question := fmt.Sprintf("Get %s certificate from Let's Encrypt for %s on %s?", kind, strings.Join(req.Names, ", "), device)
	if ready || opts.DryRun {
		if err := cli.Approve(opts, question); err != nil {
			return "", err
		}
	}
	if !ready {
		var missing []string
		for _, z := range zones {
			if !z.zone.ready() {
				missing = append(missing, z.zone.line(z.name))
			}
		}
		return "", fmt.Errorf("the zone does not answer at Cloudflare yet, so no certificate was asked for and nothing was changed: %s", strings.Join(missing, "; "))
	}
	token, err := httpsVaultStepFunc(opts, req.Token, fmt.Sprintf("lmice https acme on %s: certbot's DNS token", device), device)
	if err != nil {
		changes.RecordApproved("https.acme", question, err)
		return "", err
	}
	if err := httpsSudoOnceFunc(device); err != nil {
		changes.RecordApproved("https.acme", question, err)
		return "", err
	}
	script := httpsAcmeScript(req.Names, host, req.Email, req.Staging)
	input := append([]byte(token), '\n')
	output, err := httpsFeedFunc(opts.Config, device, script, input)
	vault.Wipe(input)
	if err != nil {
		scrubbed := errors.New(strings.ReplaceAll(err.Error(), token, "[token]"))
		changes.RecordApproved("https.acme", question, scrubbed)
		return "", scrubbed
	}
	done, err := httpsAcmeResult(device, output, token)
	changes.RecordApproved("https.acme", question, err)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s: %s; the sites answer at https://%s:PORT after lmice https apply -d %s", device, done, host, device), nil
}

func httpsAcmeOff(opts cli.Options, device string) (string, error) {
	if device == "" {
		device = httpsDeviceFunc()
	}
	question := fmt.Sprintf("Go back to the fleet's own authority on %s? The Let's Encrypt settings are moved aside; the next lmice https apply issues the authority's certificate", device)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	if err := httpsSudoOnceFunc(device); err != nil {
		changes.RecordApproved("https.acme", question, err)
		return "", err
	}
	output, err := httpsFeedFunc(opts.Config, device, httpsAcmeOffScript(), nil)
	if err != nil {
		changes.RecordApproved("https.acme", question, err)
		return "", err
	}
	done, err := httpsAcmeResult(device, output, "")
	changes.RecordApproved("https.acme", question, err)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s: %s; next: lmice https apply -d %s (certbot keeps renewing its own copy until sudo certbot delete --cert-name lmice)", device, done, device), nil
}
