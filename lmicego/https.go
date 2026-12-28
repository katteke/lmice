package main

// `lmice https`: HTTPS for fleet services without Tailscale (ADR 0066).
//
// - The fleet's own certificate authority, made with the system `openssl`
//   on the device that serves: ECDSA P-256, ten years, and name constraints
//   so it can only vouch for the fleet's private domain (`fleet.internal`,
//   or the fleet file's `https_domain`) and the private address ranges,
//   never for a public site, even if its key leaked. The key stays in
//   ~/.config/linuxmice/ca/ (0600, in the nightly backup).
// - One server certificate per device (DEVICE.fleet.internal plus its
//   private addresses), 90 days, renewed by `apply` when under 30 days left.
// - nginx (the system package; ADR 0063: a proven system tool) terminates
//   TLS and forwards to the service. Each site listens on its port on all
//   addresses; the firewall lets it in only from the tailnet and LinuxMice's
//   WireGuard (lmice0), never the LAN or the internet.
// - Names: DEVICE.fleet.internal (`.internal` is reserved for private
//   networks) in each device's /etc/hosts, pointing at the tailnet address
//   first and the WireGuard one second.
//
// The sites are listed in ~/.config/linuxmice/https.toml on the serving
// device. `apply` makes the device match it; it only adds and rewrites its
// own files (/etc/nginx/conf.d/lmice-*.conf, /etc/lmice/tls/).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/platform"
	"linuxmice/lmicego/internal/toml"
	"linuxmice/lmicego/lmiceroot"
)

const (
	httpsSchema         = "linuxmice.https.v1"
	httpsConfigRel      = "~/.config/linuxmice/https.toml"
	httpsTimeout        = 10 * time.Minute
	httpsDefaultBodyMB  = uint32(64)
	httpsAcmeFile       = "/etc/lmice/tls/acme"
	httpsLetsEncryptDir = "/etc/letsencrypt"
)

// httpsReservedPorts are ports a site may not take: SSH, plain HTTP, HTTPS
// and DNS; ports held by services on the server are checked at apply time.
var httpsReservedPorts = []uint16{22, 53, 80, 443}

// HttpsSite is one [[site]] entry in ~/.config/linuxmice/https.toml.
type HttpsSite struct {
	Name      string `toml:"name"`
	Port      uint16 `toml:"port"`
	To        string `toml:"to"`
	MaxBodyMB uint32 `toml:"max_body_mb"`
}

// HttpsFile is ~/.config/linuxmice/https.toml.
type HttpsFile struct {
	Site []HttpsSite `toml:"site"`
}

// HttpsSiteState is one site's status in `lmice https -o json`.
type HttpsSiteState struct {
	Name   string `json:"name"`
	Port   uint16 `json:"port"`
	URL    string `json:"url"`
	To     string `json:"to"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// HttpsReport is `lmice https -o json`.
type HttpsReport struct {
	SchemaVersion string           `json:"schema_version"`
	Device        string           `json:"device"`
	Host          string           `json:"host"`
	CAFingerprint string           `json:"ca_fingerprint"`
	CADaysLeft    *int64           `json:"ca_days_left"`
	CertDaysLeft  *int64           `json:"cert_days_left"`
	Source        string           `json:"source"`
	Issuer        string           `json:"issuer"`
	AcmeNames     []string         `json:"acme_names"`
	Staging       bool             `json:"staging"`
	Renewal       string           `json:"renewal"`
	RenewalResult string           `json:"renewal_result"`
	Nginx         string           `json:"nginx"`
	Sites         []HttpsSiteState `json:"sites"`
	Detail        string           `json:"detail"`
}

const httpsDetails = "Serves services at https://DEVICE.DOMAIN:PORT (DOMAIN is the fleet file's https_domain, fleet.internal by default) with certificates from the fleet's own certificate authority (openssl; name-constrained to DOMAIN and private addresses) through nginx, reachable over the tailnet and lmice's WireGuard, never the LAN. Sites are listed in ~/.config/linuxmice/https.toml on the serving device. `add`/`remove` change that list and apply it; `apply` also renews the certificate (90 days, renewed under 30); `trust` puts the CA in a device's trust store; `names` writes the DOMAIN names into a device's /etc/hosts. `acme` takes the certificate from Let's Encrypt instead (DNS-01 at Cloudflare, a name or a wildcard; Debian's certbot renews it as root)."

const httpsOptions = `Usage: lmice https [apply | add NAME --port P --to URL [--max-body-mb MB] | remove NAME | trust [--from DEVICE] | schedule on|off | acme [NAME...] --email E --token VAULT/NAME [--host H] [--staging] | acme --off | names [--server DEVICE]...] [-d DEVICE] [--config FILE] [-y|-n] [-o json]

  apply               make the device match https.toml: CA, certificate, nginx, firewall
  add NAME            serve a local service at https://DEVICE.DOMAIN:PORT (--port, --to, --max-body-mb, default 64)
  remove NAME         stop serving a site over HTTPS (the service itself is untouched)
  trust               trust the fleet's CA on a device (-d, default this one; --from DEVICE holds the CA)
  schedule on|off     renew certificates daily on the serving device
  acme                take the certificate from Let's Encrypt (DNS-01 at Cloudflare), or --off to return to the fleet's CA
  names               write the sites' names into a device's /etc/hosts (--server DEVICE, repeatable)
  -d, --device DEVICE the serving device, or with trust/names the device to set up
  --config FILE       another fleet inventory file than this device's own

`

var cmdHttps = Command{
	Name:    "https",
	About:   "HTTPS for fleet services without Tailscale: the fleet's own CA, nginx, private names",
	Example: "lmice https --device server1; lmice https add forgejo --port 3443 --to http://127.0.0.1:3000 --device server1; lmice https trust; lmice https names",
	Changes: true,
	Data:    dataMachine,
	words:   true,
	Details: httpsDetails,
	options: httpsOptions,
	run:     runHttps,
}

// Replaced by tests so they never reach SSH, the network, or the live machine.
var (
	httpsRunFunc       = httpsRunOn
	httpsFeedFunc      = httpsFeed
	httpsCADeviceFunc  = httpsCADevice
	httpsFleetOrgFunc  = httpsFleetOrg
	httpsDeviceFunc    = func() string { return platform.DeviceName("") }
	httpsSudoOnceFunc  = httpsSudoOnce
	httpsVaultStepFunc = httpsVaultForStep
	httpsResolverFunc  = httpsDNSResolver
)

// httpsDomain is the fleet file's https_domain, else fleet.internal.
func httpsDomain() string {
	return fleetHTTPSDomain()
}

// httpsCAFile is the CA's file name in a device's trust store, after the
// domain's first label (fleet-ca.crt for fleet.internal).
func httpsCAFile() string {
	first, _, _ := strings.Cut(httpsDomain(), ".")
	var b strings.Builder
	for i := range len(first) {
		c := first[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		}
	}
	label := b.String()
	if label == "" {
		label = "fleet"
	}
	return label + "-ca.crt"
}

// httpsCADevice is the device with the certificate authority: the fleet
// file's ca_device, else release_host.
func httpsCADevice() (string, error) {
	l, err := loadFleetFile()
	host := ""
	if err == nil {
		host = l.File.Fleet.CADevice
		if host == "" {
			host = l.File.Fleet.ReleaseHost
		}
	}
	if host == "" {
		return "", errors.New("name the device with the certificate authority: --from DEVICE, or ca_device in the fleet file's [fleet]")
	}
	return host, nil
}

// httpsFleetOrg is the CA's organisation name, from the fleet file's name.
func httpsFleetOrg() string {
	l, err := loadFleetFile()
	if err != nil {
		return "lmice fleet"
	}
	var b strings.Builder
	for i := range len(l.File.Fleet.Name) {
		c := l.File.Fleet.Name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '-' {
			b.WriteByte(c)
		}
	}
	org := strings.TrimSpace(b.String())
	if org == "" {
		return "lmice fleet"
	}
	return org
}

func httpsPlain(word string) bool {
	if word == "" || len(word) > 32 {
		return false
	}
	for i := range len(word) {
		c := word[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// httpsValidUpstream accepts http://HOST:PORT with a loopback or private
// IPv4 host, or the literal `tailnet` host (filled in at apply time).
func httpsValidUpstream(to string) bool {
	rest, ok := strings.CutPrefix(to, "http://")
	if !ok {
		return false
	}
	host, portStr, ok := strings.Cut(rest, ":")
	if !ok {
		return false
	}
	private := host == "tailnet"
	if !private {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is4() {
			octets := addr.As4()
			private = addr.IsLoopback() || addr.IsPrivate() || (octets[0] == 100 && octets[1] >= 64 && octets[1] < 128)
		}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	return private && err == nil && port > 0
}

func httpsValidate(file HttpsFile) error {
	ports := map[uint16]bool{}
	for _, site := range file.Site {
		if !httpsPlain(site.Name) {
			return errors.New("https.toml: site names are lowercase words")
		}
		if site.Port < 1024 || slices.Contains(httpsReservedPorts, site.Port) || ports[site.Port] {
			return fmt.Errorf("https.toml: %s needs its own port of 1024 or above", site.Name)
		}
		ports[site.Port] = true
		if !httpsValidUpstream(site.To) {
			return fmt.Errorf("https.toml: %s must forward to http://PRIVATE-IP:PORT on this device", site.Name)
		}
		if site.MaxBodyMB < 1 || site.MaxBodyMB > 4096 {
			return errors.New("https.toml: max_body_mb is 1 to 4096")
		}
	}
	return nil
}

func httpsShellPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		return fmt.Sprintf(`"$HOME"/%s`, shellQuote(rest))
	}
	return shellQuote(path)
}

func httpsParseFile(text string) (HttpsFile, error) {
	if strings.TrimSpace(text) == "" {
		return HttpsFile{}, nil
	}
	doc, err := toml.Parse(text)
	if err != nil {
		return HttpsFile{}, fmt.Errorf("~/.config/linuxmice/https.toml: %w", err)
	}
	for key := range doc {
		if key != "site" {
			return HttpsFile{}, fmt.Errorf("~/.config/linuxmice/https.toml: unknown field %q", key)
		}
	}
	var out HttpsFile
	if rawSites, ok := doc["site"]; ok {
		list, ok := rawSites.([]any)
		if !ok {
			return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: site must be a table list")
		}
		for _, item := range list {
			tbl, ok := item.(map[string]any)
			if !ok {
				return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: each site must be a table")
			}
			site := HttpsSite{MaxBodyMB: httpsDefaultBodyMB}
			var hasName, hasPort, hasTo bool
			for k, v := range tbl {
				switch k {
				case "name":
					s, ok := v.(string)
					if !ok {
						return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: site name must be a string")
					}
					site.Name, hasName = s, true
				case "port":
					n, ok := v.(int64)
					if !ok || n < 0 || n > 65535 {
						return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: site port must be a valid port")
					}
					site.Port, hasPort = uint16(n), true
				case "to":
					s, ok := v.(string)
					if !ok {
						return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: site to must be a string")
					}
					site.To, hasTo = s, true
				case "max_body_mb":
					n, ok := v.(int64)
					if !ok || n < 0 || n > 1<<31-1 {
						return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: max_body_mb must be an integer")
					}
					site.MaxBodyMB = uint32(n)
				default:
					return HttpsFile{}, fmt.Errorf("~/.config/linuxmice/https.toml: unknown field %q", k)
				}
			}
			if !hasName || !hasPort || !hasTo {
				return HttpsFile{}, errors.New("~/.config/linuxmice/https.toml: each site needs name, port and to")
			}
			out.Site = append(out.Site, site)
		}
	}
	if err := httpsValidate(out); err != nil {
		return HttpsFile{}, err
	}
	return out, nil
}

func httpsRenderFile(device string, file HttpsFile) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Sites `lmice https` serves on this device (ADR 0066). Each listens on\n# https://%s.%s:PORT and forwards to `to`.\n", device, httpsDomain())
	for _, s := range file.Site {
		fmt.Fprintf(&b, "\n[[site]]\nname = %q\nport = %d\nto = %q\nmax_body_mb = %d\n", s.Name, s.Port, s.To, s.MaxBodyMB)
	}
	return b.String()
}

// httpsRunOn runs script with `sh -c` on device (here or over SSH) and
// returns success and combined stdout+stderr.
func httpsRunOn(config, device, script string, timeout time.Duration) (bool, string, error) {
	this := httpsDeviceFunc()
	if device == this {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", script)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if ctx.Err() == context.DeadlineExceeded {
			return false, "", fmt.Errorf("%s: timed out after %s", device, timeout)
		}
		combined := stdout.String() + stderr.String()
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return false, combined, nil
			}
			return false, "", fmt.Errorf("%s: %w", device, err)
		}
		return true, combined, nil
	}
	loadedThis, machines, err := loadMachinesFrom(config)
	if err != nil {
		return false, "", fmt.Errorf("%s: %w", device, err)
	}
	m, err := findMachine(machines, device)
	if err != nil {
		return false, "", fmt.Errorf("%s: %w", device, err)
	}
	r := runOn(m, loadedThis, []string{"sh", "-s"}, script, timeout)
	if r.TimedOut {
		return false, "", fmt.Errorf("%s: timed out after %s", device, timeout)
	}
	if r.Err != nil && r.Code < 0 {
		return false, "", fmt.Errorf("%s: %w", device, r.Err)
	}
	if r.Code == 255 {
		detail := strings.TrimSpace(r.Stderr)
		if detail == "" {
			detail = "the SSH connection ended without a message (exit 255); the device or the network may have dropped it, try again"
		}
		return false, "", fmt.Errorf("%s: %s", device, detail)
	}
	return r.Code == 0, r.Stdout + r.Stderr, nil
}

// httpsFeed runs script on device with input on stdin, failing on non-zero exit.
func httpsFeed(config, device, script string, input []byte) (string, error) {
	this := httpsDeviceFunc()
	var cmd *exec.Cmd
	ctx, cancel := context.WithTimeout(context.Background(), httpsTimeout)
	defer cancel()
	if device == this {
		cmd = exec.CommandContext(ctx, "sh", "-c", script)
	} else {
		loadedThis, machines, err := loadMachinesFrom(config)
		if err != nil {
			return "", fmt.Errorf("%s: %w", device, err)
		}
		m, err := findMachine(machines, device)
		if err != nil {
			return "", fmt.Errorf("%s: %w", device, err)
		}
		if m.ID == loadedThis {
			cmd = exec.CommandContext(ctx, "sh", "-c", script)
		} else {
			if m.Refused != "" {
				return "", fmt.Errorf("%s: %s", device, m.Refused)
			}
			if why := runOnAway(m, loadedThis); why != "" {
				return "", fmt.Errorf("%s: %s", device, why)
			}
			if len(m.SSH) == 0 {
				return "", fmt.Errorf("%s: lmice fleet list gives no SSH command", device)
			}
			args := append(slices.Clone(m.SSH[1:]), "sh -c "+shellQuote(script))
			cmd = exec.CommandContext(ctx, m.SSH[0], args...)
		}
	}
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	text := stdout.String() + stderr.String()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("%s: timed out after %s", device, httpsTimeout)
	}
	if err != nil {
		lines := strings.Split(text, "\n")
		msg := "failed"
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.TrimSpace(lines[i]) != "" {
				msg = strings.TrimSpace(lines[i])
				break
			}
		}
		return "", fmt.Errorf("%s: %s", device, msg)
	}
	return text, nil
}

func httpsReadFile(config, device string) (HttpsFile, error) {
	script := fmt.Sprintf("f=%s; [ -f \"$f\" ] && cat \"$f\"; true", httpsShellPath(httpsConfigRel))
	_, text, err := httpsRunFunc(config, device, script, httpsTimeout)
	if err != nil {
		return HttpsFile{}, err
	}
	return httpsParseFile(text)
}

func httpsWriteFile(config, device string, file HttpsFile) error {
	if err := httpsValidate(file); err != nil {
		return err
	}
	text := httpsRenderFile(device, file)
	script := fmt.Sprintf(
		"set -eu\nf=%s\nmkdir -p \"$(dirname \"$f\")\"\n[ -f \"$f\" ] && cp -p \"$f\" \"$f.bak\"\ncat > \"$f.new\"\nmv \"$f.new\" \"$f\"\necho written\n",
		httpsShellPath(httpsConfigRel),
	)
	_, err := httpsFeedFunc(config, device, script, []byte(text))
	return err
}

// httpsSitesShell builds the shell function `lmice_sites DIR` that writes
// the device's nginx site files into DIR, as apply installs them.
func httpsSitesShell(host string, sites []HttpsSite) string {
	var configs strings.Builder
	for _, site := range sites {
		fmt.Fprintf(&configs, "cat > \"$t/lmice-%s.conf\" <<'LMICE_SITE'\n"+
			"# lmice https: %s (managed by `lmice https apply`; edit https.toml instead)\n"+
			"server {\n"+
			"    listen %d ssl;\n"+
			"    server_name %s;\n"+
			"    ssl_certificate /etc/lmice/tls/server.crt;\n"+
			"    ssl_certificate_key /etc/lmice/tls/server.key;\n"+
			"    ssl_protocols TLSv1.2 TLSv1.3;\n"+
			"    ssl_session_cache shared:lmice:1m;\n"+
			"    client_max_body_size %dm;\n"+
			"    location / {\n"+
			"        proxy_pass %s;\n"+
			"        proxy_http_version 1.1;\n"+
			"        proxy_set_header Host $http_host;\n"+
			"        proxy_set_header X-Forwarded-Proto https;\n"+
			"        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"+
			"        proxy_set_header X-Real-IP $remote_addr;\n"+
			"        proxy_set_header Upgrade $http_upgrade;\n"+
			"        proxy_set_header Connection $connection_upgrade;\n"+
			"        proxy_read_timeout 600s;\n"+
			"        proxy_buffering off;\n"+
			"    }\n"+
			"}\n"+
			"LMICE_SITE\n",
			site.Name, site.Name, site.Port, host, site.MaxBodyMB, site.To,
		)
	}
	return fmt.Sprintf(`lmice_sites() {
t=$1
cat > "$t/lmice-upgrade.conf" <<'LMICE_SITE'
# lmice https: WebSocket upgrades (managed by `+"`lmice https apply`"+`)
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
LMICE_SITE
%sif [ -n "$acme" ]; then sed -i "s/^    server_name .*;$/    server_name $host;/" "$t"/lmice-*.conf; fi
tn=$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
if grep -q 'http://tailnet:' "$t"/lmice-*.conf; then
  [ -n "$tn" ] || { echo "error=a site forwards to the tailnet address, but $(hostname) is not on the tailnet"; return 4; }
  sed -i "s#http://tailnet:#http://$tn:#" "$t"/lmice-*.conf
fi
}
`, configs.String())
}

// httpsUnchangedScript reads the device's TLS and nginx state as the
// device's own account (no root) before `apply` asks for approval.
func httpsUnchangedScript(device string, sites []HttpsSite) string {
	host := fmt.Sprintf("%s.%s", device, httpsDomain())
	return fmt.Sprintf(`export LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin"
host=%s
ca="$HOME/.config/linuxmice/ca"
tls=/etc/lmice/tls
acme=
if [ -r %s ]; then
  a=$(sed -n 's/^host=//p' %s | head -n 1)
  case "$a" in ""|*[!a-z0-9.-]*) a= ;; esac
  [ -n "$a" ] && { acme=1; host=$a; echo acme=1; }
fi
[ -f "$ca/ca.key" ] && echo ca=1
%ssame=1
{ command -v nginx && command -v openssl && systemctl is-active --quiet nginx; } >/dev/null 2>&1 || same=
{ [ -f "$ca/ca.crt" ] && cmp -s "$ca/ca.crt" "$tls/ca.crt"; } || same=
ips="127.0.0.1"
for i in tailscale0 lmice0; do
  a=$(ip -4 -o addr show dev "$i" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
  [ -n "$a" ] && ips="$ips $a"
done
san="DNS:$host"; for a in $ips; do san="$san,IP:$a"; done
if [ -n "$same" ] && [ -n "$acme" ]; then
  [ -r "$tls/server.crt" ] || same=
elif [ -n "$same" ]; then
  openssl x509 -in "$tls/server.crt" -noout -checkend $((30*86400)) >/dev/null 2>&1 || same=
  [ "$(cat "$tls/san" 2>/dev/null)" = "$san" ] || same=
fi
if [ -n "$same" ]; then
  n=$(mktemp -d)
  if lmice_sites "$n" >/dev/null 2>&1; then
    for f in "$n"/lmice-*.conf; do cmp -s "$f" "/etc/nginx/conf.d/${f##*/}" || same=; done
    for f in /etc/nginx/conf.d/lmice-*.conf; do [ -f "$f" ] && [ ! -f "$n/${f##*/}" ] && same=; done
  else
    same=
  fi
  rm -rf "$n"
fi
[ -n "$same" ] && echo "unchanged=$(ls /etc/nginx/conf.d/lmice-*.conf 2>/dev/null | wc -l)"
true
`, host, httpsAcmeFile, httpsAcmeFile, httpsSitesShell(host, sites))
}

// httpsCAPlan describes whose CA `apply` issues from on device, or refuses
// making a second CA on another device.
func httpsCAPlan(device, fleetCA string, hasCA, acme bool) (string, error) {
	if acme {
		return fmt.Sprintf("its Let's Encrypt certificate (lmice https acme) on %s", device), nil
	}
	if fleetCA == "" {
		suffix := ", made there now"
		if hasCA {
			suffix = ""
		}
		return fmt.Sprintf("certificates from %s's own certificate authority%s (the fleet file names no ca_device)", device, suffix), nil
	}
	if fleetCA == device {
		suffix := " (made there now, once)"
		if hasCA {
			suffix = ""
		}
		return fmt.Sprintf("certificates from the fleet's certificate authority on %s%s", device, suffix), nil
	}
	if hasCA {
		return fmt.Sprintf("certificates from the certificate authority already in %s's ~/.config/linuxmice/ca, which is not the fleet's (that one is on %s): devices that trust only the fleet's CA will not trust them", device, fleetCA), nil
	}
	return "", fmt.Errorf("%s has no certificate authority, and apply makes none there: the fleet's is on %s (ca_device in the fleet file's [fleet]), and a second one would issue certificates the devices that trust the fleet's CA refuse; apply on %s (lmice https apply -d %s), or name %s as ca_device", device, fleetCA, fleetCA, fleetCA, device)
}

func httpsFirewallScript(ports []string) string {
	joined := strings.Join(ports, " ")
	return fmt.Sprintf(`if command -v ufw >/dev/null && $s ufw status | grep -q '^Status: active'; then
  for p in %s; do
    $s ufw status | grep -q "^$p/tcp on lmice0 " || $s ufw allow in on lmice0 to any port "$p" proto tcp comment "lmice-https" >/dev/null
  done
  added=$($s ufw show added)
  printf '%%s\n' "$added" | sed -n "s/^ufw allow in on \([A-Za-z0-9_.-]*\) to any port \([0-9][0-9]*\) proto tcp comment 'lmice-https'$/\1 \2/p" | while read -r i p; do
    case " %s " in *" $p "*) continue ;; esac
    $s ufw delete allow in on "$i" to any port "$p" proto tcp comment lmice-https >/dev/null
    echo "closed=$p on $i"
  done
fi
`, joined, joined)
}

func httpsApplyScript(device string, sites []HttpsSite, ownCA bool) string {
	domain := httpsDomain()
	org := httpsFleetOrgFunc()
	host := fmt.Sprintf("%s.%s", device, domain)
	ports := make([]string, 0, len(sites))
	var listed strings.Builder
	fmt.Fprintf(&listed, "host %s\\n", host)
	for _, site := range sites {
		ports = append(ports, strconv.Itoa(int(site.Port)))
		fmt.Fprintf(&listed, "site %s %d %s %d\\n", site.Name, site.Port, site.To, site.MaxBodyMB)
	}
	ownCAFlag := 0
	if ownCA {
		ownCAFlag = 1
	}
	return fmt.Sprintf(`%sset -eu
export LC_ALL=C
%s# nginx is in /usr/sbin, which a user's PATH on Debian lacks (else an
# installed nginx reads as absent).
PATH="$PATH:/usr/sbin:/sbin"
host=%s
ca="$HOME/.config/linuxmice/ca"
# A certificate from Let's Encrypt (`+"`lmice https acme`"+`): certbot and its
# deploy hook keep it in /etc/lmice/tls; apply serves it under its own name
# and never issues one from the fleet's authority over it.
acme=
if [ -r %s ]; then
  a=$(sed -n 's/^host=//p' %s | head -n 1)
  case "$a" in ""|*[!a-z0-9.-]*) echo "error=%s names no host"; exit 3 ;; esac
  acme=1; host=$a
fi
command -v openssl >/dev/null || { echo "error=openssl is missing"; exit 3; }
[ -n "$lmr" ] || { echo "error=apply needs lmice-root or sudo on $(hostname): in your own terminal there, sudo -v first (your password, once per terminal), then this again in that terminal"; exit 3; }
# Root steps through lmice-root where it is installed (ADR 0108): it installs
# nginx, the files and the firewall rule itself from the bundle made below.
# Else through sudo -n, as before ($s: empty as root).
s=; [ "$lmr" = sudo ] && s='sudo -n'
if [ "$lmr" != helper ] && ! command -v nginx >/dev/null; then
  if command -v apt-get >/dev/null; then
    $s env DEBIAN_FRONTEND=noninteractive apt-get install -y -q nginx >/dev/null
    # Debian's default site listens on port 80 everywhere; move it aside.
    [ -L /etc/nginx/sites-enabled/default ] && $s mv /etc/nginx/sites-enabled/default /etc/nginx/default-site-moved-by-lmice
  elif command -v pacman >/dev/null; then
    # Arch: from the package lists as they are; refreshing them alone and
    # then installing is a partial upgrade, which Arch does not support.
    $s pacman -S --needed --noconfirm nginx >/dev/null || { echo "error=pacman -S nginx failed on $(hostname): bring it up to date first (omarchy update -y on Omarchy, else sudo pacman -Syu), then this again"; exit 4; }
    # Arch's own nginx.conf serves a default site on port 80 itself and
    # reads no conf.d: a fresh install gets one that only reads conf.d
    # (the package's is kept beside it).
    $s cp -p /etc/nginx/nginx.conf "/etc/nginx/nginx.conf.bak-$(date +%%Y%%m%%d%%H%%M%%S)"
    printf 'worker_processes auto;\nevents { worker_connections 1024; }\nhttp {\n    include mime.types;\n    default_type application/octet-stream;\n    sendfile on;\n    keepalive_timeout 65;\n    types_hash_max_size 4096;\n    include /etc/nginx/conf.d/*.conf;\n}\n' | $s tee /etc/nginx/nginx.conf >/dev/null
  else
    echo "error=nginx is not installed on $(hostname), and neither apt-get nor pacman is there to install it"; exit 3
  fi
  echo "installed=nginx"
fi
# The sites live in conf.d, which Debian's nginx.conf reads and Arch's
# does not: an nginx.conf without it gets the line inside http { } (the
# file kept as .bak-DATE first).
c=/etc/nginx/nginx.conf
if [ "$lmr" != helper ] && [ -f "$c" ] && ! grep -Eq '^[[:space:]]*include[[:space:]]+/etc/nginx/conf\.d/\*\.conf;' "$c"; then
  $s cp -p "$c" "$c.bak-$(date +%%Y%%m%%d%%H%%M%%S)"
  $s sed -i 's|^\([[:space:]]*http[[:space:]]*{\)[[:space:]]*$|\1\n    include /etc/nginx/conf.d/*.conf;|' "$c"
  grep -Eq '^[[:space:]]*include[[:space:]]+/etc/nginx/conf\.d/\*\.conf;' "$c" || { echo "error=$c has no line http { of its own to add include /etc/nginx/conf.d/*.conf; to; add it there by hand"; exit 4; }
  echo "included=conf.d"
fi
# The fleet's CA, once: can only vouch for its domain and private ranges.
# Made only on the fleet's CA device (or where the fleet names none).
if [ ! -f "$ca/ca.key" ] && [ %d != 1 ] && [ -z "$acme" ]; then
  echo "error=$(hostname) has no certificate authority, and apply makes none on a device that is not the fleet's CA device"; exit 3
fi
if [ ! -f "$ca/ca.key" ]; then
  mkdir -p "$ca"; chmod 700 "$ca"
  ( umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
      -keyout "$ca/ca.key" -out "$ca/ca.crt" -days 3650 -subj "/O=%s/CN=%s private CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "nameConstraints=critical,permitted;DNS:%s,permitted;DNS:.%s,permitted;IP:10.0.0.0/255.0.0.0,permitted;IP:100.64.0.0/255.192.0.0,permitted;IP:192.168.0.0/255.255.0.0,permitted;IP:127.0.0.0/255.0.0.0" \
      2>/dev/null )
  echo "created=ca"
fi
# The device's addresses: tailnet, WireGuard, loopback.
ips="127.0.0.1"
for i in tailscale0 lmice0; do
  a=$(ip -4 -o addr show dev "$i" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
  [ -n "$a" ] && ips="$ips $a"
done
san="DNS:$host"; for a in $ips; do san="$san,IP:$a"; done
tls=/etc/lmice/tls
# The certificate and its names are world-readable, only the key is not, so
# lmice-root's callers read them as themselves.
[ "$lmr" = helper ] || { $s mkdir -p "$tls"; $s chmod 755 /etc/lmice; }
renew=0
if [ -n "$acme" ]; then
  [ -f "$tls/server.crt" ] || { echo "error=no certificate from Let's Encrypt here yet: lmice https acme"; exit 3; }
elif ! $s test -f "$tls/server.crt"; then renew=1
elif ! $s openssl x509 -in "$tls/server.crt" -noout -checkend $((30*86400)) >/dev/null; then renew=1
elif [ "$($s cat "$tls/san" 2>/dev/null)" != "$san" ]; then renew=1
fi
w=$(mktemp -d); trap 'rm -rf "$w"' 0
if [ "$renew" = 1 ]; then
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%%s\n' "$san" > "$w/ext"
  ( umask 077; openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 \
      -keyout "$w/server.key" -out "$w/server.csr" -subj "/CN=$host" 2>/dev/null )
  openssl x509 -req -sha256 -in "$w/server.csr" -CA "$ca/ca.crt" -CAkey "$ca/ca.key" -CAcreateserial \
      -days 90 -extfile "$w/ext" -out "$w/server.crt" 2>/dev/null
  printf '%%s' "$san" > "$w/san"
fi
if [ "$lmr" = helper ]; then
  cp "$ca/ca.crt" "$w/ca.crt"
  printf '%s' > "$w/sites"
  if [ -n "$acme" ]; then sed -i "1s/.*/host $host/" "$w/sites"; fi
  if grep -q 'http://tailnet:' "$w/sites"; then
    tn=$(ip -4 -o addr show dev tailscale0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1)
    [ -n "$tn" ] || { echo "error=a site forwards to the tailnet address, but $(hostname) is not on the tailnet"; exit 4; }
    sed -i "s#http://tailnet:#http://$tn:#" "$w/sites"
  fi
  set -- sites ca.crt
  [ "$renew" = 1 ] && set -- "$@" server.key server.crt san
  tar -cf - -C "$w" "$@" | $lmr_run https apply
  exit $?
fi
if [ "$renew" = 1 ]; then
  $s install -m 600 -o root -g root "$w/server.key" "$tls/server.key"
  $s install -m 644 -o root -g root "$w/server.crt" "$tls/server.crt"
  $s install -m 644 -o root -g root "$w/san" "$tls/san"
  echo "issued=$host"
fi
$s install -m 644 -o root -g root "$ca/ca.crt" "$tls/ca.crt"
# A port another program holds (tailscale serve, a service) is refused.
for p in %s; do
  if $s ss -ltnpH "sport = :$p" | grep -v '"nginx"' | grep -q .; then
    echo "error=port $p is already in use on $(hostname): $($s ss -ltnpH "sport = :$p" | grep -o 'users:(("[^"]*' | head -n 1 | cut -d'"' -f2)"; exit 4
  fi
done
# Site configs: written fresh, then swapped in only if nginx accepts them.
t=$(mktemp -d); trap 'rm -rf "$t" "$w"' 0
lmice_sites "$t" || exit 4
$s mkdir -p /etc/nginx/conf.d/lmice-previous
for f in /etc/nginx/conf.d/lmice-*.conf; do [ -f "$f" ] && $s mv "$f" /etc/nginx/conf.d/lmice-previous/; done
for f in "$t"/lmice-*.conf; do $s install -m 644 "$f" /etc/nginx/conf.d/; done
if ! $s nginx -t >/dev/null 2>"$t/test"; then
  $s rm -f /etc/nginx/conf.d/lmice-*.conf
  for f in /etc/nginx/conf.d/lmice-previous/lmice-*.conf; do [ -f "$f" ] && $s mv "$f" /etc/nginx/conf.d/; done
  $s rmdir /etc/nginx/conf.d/lmice-previous 2>/dev/null || true
  echo "error=nginx refused the configuration: $(grep -m 1 -E 'emerg|error' "$t/test" || tail -n 1 "$t/test")"; exit 4
fi
$s rm -rf /etc/nginx/conf.d/lmice-previous
$s systemctl enable --now nginx >/dev/null 2>&1 || true
$s systemctl reload nginx
%secho "applied=$(ls /etc/nginx/conf.d/lmice-*.conf 2>/dev/null | wc -l)"
`,
		lmiceroot.CallerScript,
		httpsSitesShell(host, sites),
		host,
		httpsAcmeFile, httpsAcmeFile, httpsAcmeFile,
		ownCAFlag,
		org, org, domain, domain,
		listed.String(),
		strings.Join(ports, " "),
		httpsFirewallScript(ports),
	)
}

func httpsApply(opts cli.Options, device string, alreadyApproved bool) (string, error) {
	if device == "" {
		device = httpsDeviceFunc()
	}
	file, err := httpsReadFile(opts.Config, device)
	if err != nil {
		return "", err
	}
	fleetCA, _ := httpsCADeviceFunc()
	_, read, err := httpsRunFunc(opts.Config, device, httpsUnchangedScript(device, file.Site), httpsTimeout)
	if err != nil {
		return "", err
	}
	hasCA, isAcme := false, false
	unchanged := ""
	for _, line := range strings.Split(read, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "ca=1" {
			hasCA = true
		}
		if trimmed == "acme=1" {
			isAcme = true
		}
		if val, ok := strings.CutPrefix(trimmed, "unchanged="); ok {
			unchanged = strings.TrimSpace(val)
		}
	}
	issuer, err := httpsCAPlan(device, fleetCA, hasCA, isAcme)
	if err != nil {
		return "", err
	}
	if unchanged != "" {
		return fmt.Sprintf("%s: unchanged: its certificate and %s site file(s) already match, with %s; nothing changed, no root asked", device, unchanged, issuer), nil
	}
	ownCA := fleetCA == "" || fleetCA == device
	question := fmt.Sprintf("Serve %d site(s) over HTTPS on %s with %s (installs nginx when missing)?", len(file.Site), device, issuer)
	if !alreadyApproved {
		if err := cli.Approve(opts, question); err != nil {
			return "", err
		}
	}
	ok, output, err := httpsRunFunc(opts.Config, device, httpsApplyScript(device, file.Site, ownCA), httpsTimeout)
	if !alreadyApproved {
		changes.RecordApproved("https.apply", question, err)
	}
	if err != nil {
		return "", err
	}
	var kv []string
	for _, line := range strings.Split(output, "\n") {
		if msg, found := strings.CutPrefix(line, "error="); found {
			return "", fmt.Errorf("%s: %s", device, msg)
		}
		if strings.Contains(line, "=") {
			kv = append(kv, strings.Replace(line, "=", ": ", 1))
		}
	}
	if !ok {
		last := "apply failed"
		lines := strings.Split(strings.TrimRight(output, "\n"), "\n")
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != "" {
			last = lines[len(lines)-1]
		}
		return "", fmt.Errorf("%s: %s", device, last)
	}
	return fmt.Sprintf("%s: %s", device, strings.Join(kv, ", ")), nil
}

func httpsAdd(opts cli.Options, device string, site HttpsSite) (string, error) {
	if device == "" {
		device = httpsDeviceFunc()
	}
	file, err := httpsReadFile(opts.Config, device)
	if err != nil {
		return "", err
	}
	kept := make([]HttpsSite, 0, len(file.Site)+1)
	for _, existing := range file.Site {
		if existing.Name != site.Name {
			kept = append(kept, existing)
		}
	}
	url := fmt.Sprintf("https://%s.%s:%d", device, httpsDomain(), site.Port)
	kept = append(kept, site)
	file.Site = kept
	if err := httpsValidate(file); err != nil {
		return "", err
	}
	question := fmt.Sprintf("Add %s to %s's HTTPS sites?", url, device)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	if err := httpsWriteFile(opts.Config, device, file); err != nil {
		changes.RecordApproved("https.add", question, err)
		return "", err
	}
	applied, err := httpsApply(opts, device, true)
	changes.RecordApproved("https.add", question, err)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s added; %s", url, applied), nil
}

func httpsRemovalProbe(name string) string {
	return fmt.Sprintf("%secho \"root=$lmr\"\nf=/etc/nginx/conf.d/lmice-%s.conf\nif [ -f \"$f\" ]; then echo \"conf_port=$(sed -n 's/^[[:space:]]*listen[[:space:]][[:space:]]*\\([0-9][0-9]*\\)[;[:space:]].*/\\1/p' \"$f\" | head -n 1)\"; fi\n",
		lmiceroot.CallerScript, name)
}

// httpsRemovalPort returns the port remove takes down (from https.toml, else
// the nginx site file), 0+false when neither has the site, or an error when
// the port cannot be read or the device cannot run root steps.
func httpsRemovalPort(file HttpsFile, name, probe, device string) (uint16, bool, error) {
	field := func(key string) (string, bool) {
		for _, line := range strings.Split(probe, "\n") {
			if val, ok := strings.CutPrefix(line, key); ok {
				return strings.TrimSpace(val), true
			}
		}
		return "", false
	}
	var port uint16
	found := false
	for _, s := range file.Site {
		if s.Name == name {
			port, found = s.Port, true
			break
		}
	}
	if !found {
		confPort, hasConf := field("conf_port=")
		if !hasConf {
			return 0, false, nil
		}
		parsed, err := strconv.ParseUint(confPort, 10, 16)
		if err != nil || parsed == 0 {
			return 0, false, fmt.Errorf("%s: /etc/nginx/conf.d/lmice-%s.conf names no port (lmice https writes `listen PORT ssl`) and https.toml has no %s, so its firewall rules cannot be found; nothing was changed", device, name, name)
		}
		port = uint16(parsed)
	}
	if root, _ := field("root="); root == "" {
		return 0, false, fmt.Errorf("%s: removing %s needs passwordless sudo (or lmice-root) there for nginx and the firewall; nothing was changed", device, name)
	}
	return port, true, nil
}

func httpsRemove(opts cli.Options, device, name string) (string, error) {
	if device == "" {
		device = httpsDeviceFunc()
	}
	if !httpsPlain(name) {
		return "", fmt.Errorf("site names are lowercase words: %s", name)
	}
	before, err := httpsReadFile(opts.Config, device)
	if err != nil {
		return "", err
	}
	_, probe, err := httpsRunFunc(opts.Config, device, httpsRemovalProbe(name), httpsTimeout)
	if err != nil {
		return "", err
	}
	port, hasPort, err := httpsRemovalPort(before, name, probe, device)
	if err != nil {
		return "", err
	}
	if !hasPort {
		return fmt.Sprintf("%s has no HTTPS site %s: nothing left to remove", device, name), nil
	}
	question := fmt.Sprintf("Stop serving %s (port %d) over HTTPS on %s? Its nginx site and firewall rules go; the service itself is not touched.", name, port, device)
	if err := cli.Approve(opts, question); err != nil {
		return "", err
	}
	after := HttpsFile{Site: make([]HttpsSite, 0, len(before.Site))}
	for _, s := range before.Site {
		if s.Name != name {
			after.Site = append(after.Site, s)
		}
	}
	listed := len(after.Site) != len(before.Site)
	if listed {
		if err := httpsWriteFile(opts.Config, device, after); err != nil {
			changes.RecordApproved("https.remove", question, err)
			return "", err
		}
	}
	done, err := httpsApply(opts, device, true)
	if err != nil && listed {
		_ = httpsWriteFile(opts.Config, device, before)
		err = fmt.Errorf("%w; %s is back in %s's https.toml, so `lmice https remove %s -d %s` tries again", err, name, device, name, device)
	}
	changes.RecordApproved("https.remove", question, err)
	if err != nil {
		return "", err
	}
	return done, nil
}

const httpsStatusScript = `export LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin"
days() { e=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2) || return; [ -n "$e" ] && echo $(( ( $(date -d "$e" +%s 2>/dev/null || date -j -f "%b %e %T %Y %Z" "$e" +%s) - $(date +%s) ) / 86400 )); }
ca="$HOME/.config/linuxmice/ca/ca.crt"
[ -f "$ca" ] && echo "ca_days=$(days "$ca")" && echo "ca_fp=$(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2)"
[ -f /etc/lmice/tls/server.crt ] && echo "cert_days=$(days /etc/lmice/tls/server.crt)" && echo "issuer=$(openssl x509 -in /etc/lmice/tls/server.crt -noout -issuer 2>/dev/null | sed 's/^issuer= *//')"
if command -v nginx >/dev/null; then echo "nginx=$(systemctl is-active nginx 2>/dev/null)"; else echo nginx=absent; fi
# A certificate from Let's Encrypt (` + "`lmice https acme`" + `): the sites answer
# under its name and are checked against the system's own trust store (a
# staging certificate is trusted by nothing, so it is checked without).
h=; c="--cacert $ca"
a=/etc/lmice/tls/acme
if [ -r "$a" ]; then
  sed -n -e 's/^names=/acme_names=/p' -e 's/^host=/acme_host=/p' -e 's/^staging=/acme_staging=/p' "$a"
  echo "renewal=$(systemctl is-active certbot.timer 2>/dev/null)"
  echo "renewal_result=$(systemctl show certbot.service -p Result --value 2>/dev/null)"
  h=$(sed -n 's/^host=//p' "$a" | head -n 1)
  case "$h" in *[!a-z0-9.-]*) h= ;; esac
  c=; [ "$(sed -n 's/^staging=//p' "$a")" = 1 ] && c=-k
fi
`

func httpsStatus(config, device string) (HttpsReport, error) {
	domain := httpsDomain()
	if device == "" {
		device = httpsDeviceFunc()
	}
	file, err := httpsReadFile(config, device)
	if err != nil {
		return HttpsReport{}, err
	}
	var script strings.Builder
	script.WriteString(httpsStatusScript)
	fmt.Fprintf(&script, "[ -n \"$h\" ] || h=%s.%s\n", device, domain)
	for _, site := range file.Site {
		fmt.Fprintf(&script, "code=$(curl -s -o /dev/null -w '%%{http_code}' --max-time 8 $c --resolve \"$h:%d:127.0.0.1\" \"https://$h:%d/\" 2>/dev/null); echo \"site=%s|$code\"\n",
			site.Port, site.Port, site.Name)
	}
	_, output, err := httpsRunFunc(config, device, script.String(), httpsTimeout)
	if err != nil {
		return HttpsReport{}, err
	}
	field := func(key string) string {
		prefix := key + "="
		for _, line := range strings.Split(output, "\n") {
			if val, ok := strings.CutPrefix(line, prefix); ok {
				return strings.TrimSpace(val)
			}
		}
		return ""
	}
	codes := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		if val, ok := strings.CutPrefix(line, "site="); ok {
			if name, code, has := strings.Cut(val, "|"); has {
				codes[name] = strings.TrimSpace(code)
			}
		}
	}
	acmeHost := field("acme_host")
	source := "fleet-ca"
	host := fmt.Sprintf("%s.%s", device, domain)
	if acmeHost != "" {
		source = "letsencrypt"
		host = acmeHost
	}
	sites := make([]HttpsSiteState, 0, len(file.Site))
	down := 0
	for _, site := range file.Site {
		code := codes[site.Name]
		ok := len(code) > 0 && (code[0] == '2' || code[0] == '3' || code[0] == '4')
		state := "down"
		if ok {
			state = "ok"
		} else if code == "" {
			state = "unknown"
		}
		if state != "ok" {
			down++
		}
		detail := "no answer over HTTPS"
		if code != "" && code != "000" {
			detail = "HTTP " + code
		}
		sites = append(sites, HttpsSiteState{
			Name:   site.Name,
			Port:   site.Port,
			URL:    fmt.Sprintf("https://%s:%d", host, site.Port),
			To:     site.To,
			State:  state,
			Detail: detail,
		})
	}
	parseInt := func(key string) *int64 {
		raw := field(key)
		if raw == "" {
			return nil
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil
		}
		return &n
	}
	caDays := parseInt("ca_days")
	certDays := parseInt("cert_days")
	staging := field("acme_staging") == "1"
	acmeNames := strings.Fields(field("acme_names"))
	if acmeNames == nil {
		acmeNames = []string{}
	}
	var detail string
	switch {
	case source == "fleet-ca" && caDays == nil:
		detail = "no certificate authority here yet: lmice https apply"
	case certDays == nil:
		detail = "no certificate yet: lmice https apply"
	default:
		suffix := ""
		if source == "letsencrypt" && staging {
			suffix = ", from Let's Encrypt's staging (trusted by nothing)"
		} else if source == "letsencrypt" {
			suffix = ", from Let's Encrypt"
		}
		detail = fmt.Sprintf("%d site(s), %d not answering; certificate valid %d more day(s)%s", len(sites), down, *certDays, suffix)
	}
	return HttpsReport{
		SchemaVersion: httpsSchema,
		Device:        device,
		Host:          host,
		CAFingerprint: field("ca_fp"),
		CADaysLeft:    caDays,
		CertDaysLeft:  certDays,
		Source:        source,
		Issuer:        field("issuer"),
		AcmeNames:     acmeNames,
		Staging:       staging,
		Renewal:       field("renewal"),
		RenewalResult: field("renewal_result"),
		Nginx:         field("nginx"),
		Sites:         sites,
		Detail:        detail,
	}, nil
}

func httpsTrust(config, from, device string) (string, error) {
	host := from
	if host == "" {
		var err error
		host, err = httpsCADeviceFunc()
		if err != nil {
			return "", err
		}
	}
	target := device
	if target == "" {
		target = httpsDeviceFunc()
	}
	_, ca, err := httpsRunFunc(config, host, `cat "$HOME/.config/linuxmice/ca/ca.crt"`, httpsTimeout)
	if err != nil {
		return "", err
	}
	if !strings.Contains(ca, "BEGIN CERTIFICATE") {
		return "", fmt.Errorf("%s has no certificate authority yet: lmice https apply --device %s", host, host)
	}
	file := httpsCAFile()
	script := fmt.Sprintf(`set -eu
d="$HOME/.config/linuxmice/ca"; f=%q; mkdir -p "$d"; cat > "$d/$f"
if [ "$(uname -s)" = Darwin ]; then
  if security verify-cert -c "$d/$f" >/dev/null 2>&1; then echo "trusted=already"; exit 0; fi
  echo "next=security add-trusted-cert -r trustRoot -k \"$HOME/Library/Keychains/login.keychain-db\" \"$d/$f\""
elif sudo -n true 2>/dev/null && command -v update-ca-certificates >/dev/null; then
  sudo -n install -m 644 "$d/$f" "/usr/local/share/ca-certificates/$f"
  sudo -n update-ca-certificates >/dev/null 2>&1 && echo "trusted=system"
elif command -v trust >/dev/null && sudo -n true 2>/dev/null; then
  sudo -n trust anchor --store "$d/$f" && echo "trusted=system"
else
  echo "next=sudo install -m 644 $d/$f /usr/local/share/ca-certificates/ && sudo update-ca-certificates"
fi
`, file)
	output, err := httpsFeedFunc(config, target, script, []byte(ca))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(output, "\n") {
		if next, ok := strings.CutPrefix(line, "next="); ok {
			return fmt.Sprintf("%s: the CA is at ~/.config/linuxmice/ca/%s; trusting it needs your password there:\n  %s", target, file, next), nil
		}
	}
	trusted := "done"
	for _, line := range strings.Split(output, "\n") {
		if val, ok := strings.CutPrefix(line, "trusted="); ok {
			trusted = val
			break
		}
	}
	return fmt.Sprintf("%s: the fleet's CA is trusted (%s)", target, trusted), nil
}

func httpsNames(config string, servers []string, device string) (string, error) {
	target := device
	if target == "" {
		target = httpsDeviceFunc()
	}
	domain := httpsDomain()
	if len(servers) == 0 {
		ca, err := httpsCADeviceFunc()
		if err != nil {
			return "", err
		}
		servers = []string{ca}
	}
	var block strings.Builder
	block.WriteString("# lmice https names (managed by `lmice https names`)\n")
	for _, server := range servers {
		_, output, err := httpsRunFunc(config, server,
			`for i in tailscale0 lmice0; do ip -4 -o addr show dev "$i" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1; done`,
			httpsTimeout)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(output, "\n") {
			addr := strings.TrimSpace(line)
			if ip, err := netip.ParseAddr(addr); err == nil && ip.Is4() {
				fmt.Fprintf(&block, "%s %s.%s\n", addr, server, domain)
			}
		}
	}
	block.WriteString("# end lmice https names\n")
	const script = `set -eu
new=$(mktemp); trap 'rm -f "$new"' 0
awk '/^# lmice https names/{skip=1} !skip{print} /^# end lmice https names/{skip=0}' /etc/hosts > "$new"
cat >> "$new"
if cmp -s "$new" /etc/hosts; then echo "names=unchanged"; exit 0; fi
if [ "$(uname -s)" = Darwin ]; then
  cp "$new" "$HOME/.config/linuxmice/hosts.lmice"
  echo "next=sudo cp /etc/hosts /etc/hosts.bak-lmice && sudo cp ~/.config/linuxmice/hosts.lmice /etc/hosts"
elif sudo -n true 2>/dev/null; then
  sudo -n cp -p /etc/hosts "/etc/hosts.bak-lmice-$(date +%Y%m%d)"
  sudo -n install -m 644 "$new" /etc/hosts
  echo "names=written"
else
  cp "$new" "$HOME/.config/linuxmice/hosts.lmice"
  echo "next=sudo cp /etc/hosts /etc/hosts.bak-lmice && sudo cp ~/.config/linuxmice/hosts.lmice /etc/hosts"
fi
`
	output, err := httpsFeedFunc(config, target, script, []byte(block.String()))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(output, "\n") {
		if next, ok := strings.CutPrefix(line, "next="); ok {
			return fmt.Sprintf("%s: the names are ready; writing /etc/hosts needs your password there:\n  %s", target, next), nil
		}
	}
	status := "done"
	for _, line := range strings.Split(output, "\n") {
		if val, ok := strings.CutPrefix(line, "names="); ok {
			status = val
			break
		}
	}
	return fmt.Sprintf("%s: %s", target, status), nil
}

func httpsSchedule(config, device string, on bool) (string, error) {
	if device == "" {
		device = httpsDeviceFunc()
	}
	var script string
	if on {
		service := ghmLmiceUnit(`"$d/lmice-https.service"`,
			"[Unit]\nDescription=LinuxMice: renew HTTPS certificates when due (lmice https apply)\n\n[Service]\nType=oneshot\nExecStart=@LMICE@ --yes https apply\n")
		script = fmt.Sprintf(`set -eu
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
d="$HOME/.config/systemd/user"; mkdir -p "$d"
%scat > "$d/lmice-https.timer" <<'EOF'
[Unit]
Description=LinuxMice: renew HTTPS certificates when due, daily

[Timer]
OnCalendar=*-*-* 05:10
RandomizedDelaySec=20m
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now lmice-https.timer >/dev/null
echo "certificates renew daily at about 05:10 on $(hostname)"
`, service)
	} else {
		script = `export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"; systemctl --user disable --now lmice-https.timer >/dev/null 2>&1 || true; echo 'daily renewal is off'` + "\n"
	}
	ok, output, err := httpsRunFunc(config, device, script, httpsTimeout)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("%s: %s", device, strings.TrimSpace(output))
	}
	return fmt.Sprintf("%s: %s", device, strings.TrimSpace(output)), nil
}

func httpsText(r HttpsReport) string {
	lines := []string{fmt.Sprintf("%s: %s", r.Device, r.Detail)}
	fp := "none"
	if r.CAFingerprint != "" {
		if len(r.CAFingerprint) > 23 {
			fp = r.CAFingerprint[:23]
		} else {
			fp = r.CAFingerprint
		}
	}
	caDays := "-"
	if r.CADaysLeft != nil {
		caDays = strconv.FormatInt(*r.CADaysLeft, 10)
	}
	lines = append(lines, fmt.Sprintf("  CA %s (%s days), nginx %s", fp, caDays, r.Nginx))
	if r.Source == "letsencrypt" {
		staging := ""
		if r.Staging {
			staging = " (staging)"
		}
		renewal := "-"
		if r.Renewal != "" {
			renewal = r.Renewal
		}
		result := "-"
		if r.RenewalResult != "" {
			result = r.RenewalResult
		}
		lines = append(lines, fmt.Sprintf("  certificate from Let's Encrypt%s for %s; renewal: certbot.timer %s, last run %s",
			staging, strings.Join(r.AcmeNames, " "), renewal, result))
	} else if r.Issuer != "" {
		lines = append(lines, "  certificate from the fleet's own authority")
	}
	for _, site := range r.Sites {
		mark := "DOWN"
		if site.State == "ok" {
			mark = "ok"
		}
		lines = append(lines, fmt.Sprintf("  %-4s %-44s -> %s (%s)", mark, site.URL, site.To, site.Detail))
	}
	return strings.Join(lines, "\n")
}

func httpsSay(opts cli.Options, out io.Writer, line string) error {
	if opts.JSON {
		return cli.WriteJSON(out, map[string]string{
			"schema_version": "linuxmice.message.v1",
			"detail":         line,
		})
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

func runHttps(opts cli.Options, out io.Writer) error {
	if opts.Fleet {
		return cli.UsageError("lmice https takes at most one -d DEVICE, not --fleet")
	}
	if len(opts.Devices) > 1 {
		return cli.UsageError("lmice https takes at most one -d DEVICE")
	}
	device := ""
	if len(opts.Devices) == 1 {
		device = opts.Devices[0]
	}
	rest := opts.Rest
	if len(rest) == 0 {
		report, err := httpsStatus(opts.Config, device)
		if err != nil {
			return err
		}
		if opts.JSON {
			return cli.WriteJSON(out, report)
		}
		_, err = fmt.Fprintln(out, httpsText(report))
		return err
	}
	sub, args := rest[0], rest[1:]
	switch sub {
	case "apply":
		if len(args) > 0 {
			return cli.UsageError(fmt.Sprintf("lmice https apply: unexpected %q", args[0]))
		}
		line, err := httpsApply(opts, device, false)
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	case "add":
		site, err := parseHttpsAddArgs(args)
		if err != nil {
			return err
		}
		line, err := httpsAdd(opts, device, site)
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	case "remove":
		if len(args) != 1 || strings.HasPrefix(args[0], "-") {
			return cli.UsageError("usage: lmice https remove NAME [-d DEVICE]")
		}
		line, err := httpsRemove(opts, device, args[0])
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	case "trust":
		from, err := parseHttpsTrustArgs(args)
		if err != nil {
			return err
		}
		label := "this device"
		if device != "" {
			label = device
		}
		question := fmt.Sprintf("Trust the fleet's CA on %s?", label)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		line, err := httpsTrust(opts.Config, from, device)
		changes.RecordApproved("https.trust", question, err)
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	case "schedule":
		if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
			return cli.UsageError("usage: lmice https schedule on|off [-d DEVICE]")
		}
		on := args[0] == "on"
		question := "Stop the daily certificate renewal?"
		if on {
			question = "Renew the certificates daily on the serving device?"
		}
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		line, err := httpsSchedule(opts.Config, device, on)
		changes.RecordApproved("https.schedule", question, err)
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	case "names":
		servers, err := parseHttpsNamesArgs(args)
		if err != nil {
			return err
		}
		label := "this device"
		if device != "" {
			label = device
		}
		question := fmt.Sprintf("Write the sites' names into /etc/hosts on %s?", label)
		if err := cli.Approve(opts, question); err != nil {
			return err
		}
		line, err := httpsNames(opts.Config, servers, device)
		changes.RecordApproved("https.names", question, err)
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	case "acme":
		req, off, err := parseHttpsAcmeArgs(args)
		if err != nil {
			return err
		}
		var line string
		if off {
			line, err = httpsAcmeOff(opts, device)
		} else {
			line, err = httpsAcme(opts, device, req)
		}
		if err != nil {
			return err
		}
		return httpsSay(opts, out, line)

	default:
		return cli.UsageError(fmt.Sprintf("lmice https: unknown subcommand %q (apply, add, remove, trust, schedule, acme, names)", sub))
	}
}

func parseHttpsAddArgs(args []string) (HttpsSite, error) {
	site := HttpsSite{MaxBodyMB: httpsDefaultBodyMB}
	var hasPort, hasTo bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		val := func(flag string) (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(flag + " needs a value")
			}
			i++
			return args[i], nil
		}
		switch {
		case arg == "--port" || strings.HasPrefix(arg, "--port="):
			v, ok := strings.CutPrefix(arg, "--port=")
			if !ok {
				var err error
				if v, err = val("--port"); err != nil {
					return site, err
				}
			}
			p, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				return site, cli.UsageError(fmt.Sprintf("--port: %q is not a port", v))
			}
			site.Port, hasPort = uint16(p), true
		case arg == "--to" || strings.HasPrefix(arg, "--to="):
			v, ok := strings.CutPrefix(arg, "--to=")
			if !ok {
				var err error
				if v, err = val("--to"); err != nil {
					return site, err
				}
			}
			site.To, hasTo = v, true
		case arg == "--max-body-mb" || strings.HasPrefix(arg, "--max-body-mb="):
			v, ok := strings.CutPrefix(arg, "--max-body-mb=")
			if !ok {
				var err error
				if v, err = val("--max-body-mb"); err != nil {
					return site, err
				}
			}
			mb, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return site, cli.UsageError(fmt.Sprintf("--max-body-mb: %q is not a number", v))
			}
			site.MaxBodyMB = uint32(mb)
		case strings.HasPrefix(arg, "-"):
			return site, cli.UsageError(fmt.Sprintf("lmice https add: unexpected %q", arg))
		case site.Name == "":
			site.Name = arg
		default:
			return site, cli.UsageError(fmt.Sprintf("lmice https add: unexpected %q", arg))
		}
	}
	if site.Name == "" || !hasPort || !hasTo {
		return site, cli.UsageError("usage: lmice https add NAME --port PORT --to URL [--max-body-mb MB]")
	}
	return site, nil
}

func parseHttpsTrustArgs(args []string) (string, error) {
	from := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--from":
			if i+1 >= len(args) {
				return "", cli.UsageError("--from needs a device name")
			}
			i++
			from = args[i]
		case strings.HasPrefix(arg, "--from="):
			from = strings.TrimPrefix(arg, "--from=")
		default:
			return "", cli.UsageError(fmt.Sprintf("lmice https trust: unexpected %q", arg))
		}
	}
	if from != "" && !cli.PlainName(from) {
		return "", cli.UsageError(fmt.Sprintf("--from: %q is not a device name", from))
	}
	return from, nil
}

func parseHttpsNamesArgs(args []string) ([]string, error) {
	var servers []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--server":
			if i+1 >= len(args) {
				return nil, cli.UsageError("--server needs a device name")
			}
			i++
			if !cli.PlainName(args[i]) {
				return nil, cli.UsageError(fmt.Sprintf("--server: %q is not a device name", args[i]))
			}
			servers = append(servers, args[i])
		case strings.HasPrefix(arg, "--server="):
			v := strings.TrimPrefix(arg, "--server=")
			if !cli.PlainName(v) {
				return nil, cli.UsageError(fmt.Sprintf("--server: %q is not a device name", v))
			}
			servers = append(servers, v)
		default:
			return nil, cli.UsageError(fmt.Sprintf("lmice https names: unexpected %q", arg))
		}
	}
	return servers, nil
}

func parseHttpsAcmeArgs(args []string) (httpsAcmeRequest, bool, error) {
	var req httpsAcmeRequest
	off := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		val := func(flag string) (string, error) {
			if i+1 >= len(args) {
				return "", cli.UsageError(flag + " needs a value")
			}
			i++
			return args[i], nil
		}
		switch {
		case arg == "--off":
			off = true
		case arg == "--staging":
			req.Staging = true
		case arg == "--email" || strings.HasPrefix(arg, "--email="):
			v, ok := strings.CutPrefix(arg, "--email=")
			if !ok {
				var err error
				if v, err = val("--email"); err != nil {
					return req, false, err
				}
			}
			req.Email = v
		case arg == "--token" || strings.HasPrefix(arg, "--token="):
			v, ok := strings.CutPrefix(arg, "--token=")
			if !ok {
				var err error
				if v, err = val("--token"); err != nil {
					return req, false, err
				}
			}
			req.Token = v
		case arg == "--host" || strings.HasPrefix(arg, "--host="):
			v, ok := strings.CutPrefix(arg, "--host=")
			if !ok {
				var err error
				if v, err = val("--host"); err != nil {
					return req, false, err
				}
			}
			req.Host = v
		case strings.HasPrefix(arg, "-"):
			return req, false, cli.UsageError(fmt.Sprintf("lmice https acme: unexpected %q", arg))
		default:
			req.Names = append(req.Names, arg)
		}
	}
	if off {
		if len(req.Names) > 0 || req.Email != "" || req.Token != "" || req.Host != "" || req.Staging {
			return req, false, cli.UsageError("lmice https acme: --off cannot be combined with names, --email, --token, --host or --staging")
		}
		return req, true, nil
	}
	if len(req.Names) == 0 || req.Email == "" || req.Token == "" {
		return req, false, cli.UsageError("usage: lmice https acme NAME... --email ADDRESS --token VAULT/NAME [--host NAME] [--staging] | --off")
	}
	return req, false, nil
}
