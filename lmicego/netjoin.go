package main

// lmice net join: a fleet device made a member of lmice's network (ADR
// 0073), as the Rust part's net.rs did it. The device makes its own key
// (root's, never moved); the hub gets the public key and an address; one
// preshared key, made here and carried over SSH on standard input, goes to
// both sides, the member's side staged first so a side that cannot be
// reached leaves both as they were. A Mac's side is its own lmice as root
// (`lmice net member`, netmember.go), through sudo.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"linuxmice/lmicego/internal/cli"
)

// netAnswerLost is in netJoinSteps' answer when the member took its key
// but the answer of its restart was lost.
const netAnswerLost = "answer_lost=1"

// netMacKeyLines is netKeyScript's macOS branch: os=macos and nothing
// else. A Mac's tunnel is root's (lmice net member), and lmice reaches root
// there only through sudo, so join asks its key through that.
const netMacKeyLines = `if [ "$(uname -s)" = Darwin ]; then echo os=macos; exit 0; fi`

// netKeyScript is a member's lines (run as a user with passwordless sudo)
// that install WireGuard's tools, make the key once and print
// public_key=, and psk_sum= (netMask's sum of the preshared key, or none).
func netKeyScript(iface string) string {
	return `set -eu
` + netMacKeyLines + `
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo on $(hostname)"; exit 3; }
if ! command -v wg >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools >/dev/null
  elif command -v pacman >/dev/null 2>&1; then sudo -n pacman -S --noconfirm --needed wireguard-tools >/dev/null
  elif command -v dnf >/dev/null 2>&1; then sudo -n dnf install -y -q wireguard-tools >/dev/null
  else echo "error=install wireguard-tools first"; exit 4; fi
fi
sudo -n install -d -m 700 ` + netWGDir + `
k=` + netWGDir + `/` + iface + `.key
sudo -n test -s "$k" || sudo -n sh -c "umask 077; wg genkey > $k"
echo "public_key=$(sudo -n cat "$k" | wg pubkey)"
if ip link show ` + iface + ` >/dev/null 2>&1; then echo "running_key=$(sudo -n wg show ` + iface + ` public-key 2>/dev/null)"; fi
p=` + netWGDir + `/` + iface + `.psk
if sudo -n test -s "$p"; then echo "psk_sum=$(sudo -n cat "$p" | sha256sum | cut -c1-16)"; else echo "psk_sum=none"; fi
`
}

// netKeyLookScript is the read-only netKeyScript that join -n runs: it
// installs nothing and makes no key. It prints public_key= when the device
// has its key and wg to read it, no_key=1 when the key is still to be
// made, and no_wg=1 when wireguard-tools is still to be installed; then
// the same running_key= and psk_sum= lines.
func netKeyLookScript(iface string) string {
	return `set -eu
` + netMacKeyLines + `
sudo -n true 2>/dev/null || { echo "error=needs passwordless sudo on $(hostname)"; exit 3; }
command -v wg >/dev/null 2>&1 || echo "no_wg=1"
k=` + netWGDir + `/` + iface + `.key
if sudo -n test -s "$k"; then
  if command -v wg >/dev/null 2>&1; then echo "public_key=$(sudo -n cat "$k" | wg pubkey)"; fi
else echo "no_key=1"; fi
if ip link show ` + iface + ` >/dev/null 2>&1; then echo "running_key=$(sudo -n wg show ` + iface + ` public-key 2>/dev/null)"; fi
p=` + netWGDir + `/` + iface + `.psk
if sudo -n test -s "$p"; then echo "psk_sum=$(sudo -n cat "$p" | sha256sum | cut -c1-16)"; else echo "psk_sum=none"; fi
`
}

// netJoinWork is what join does on a Linux device that is not a member
// yet: install says wireguard-tools is still to be installed, makeKey that
// the key is still to be made (else the key there is used).
func netJoinWork(device, name, iface string, install, makeKey bool) []string {
	var work []string
	if install {
		work = append(work, "install wireguard-tools on "+device)
	}
	key := netWGDir + "/" + iface + ".key"
	if makeKey {
		work = append(work, "make "+device+"'s WireGuard key in "+key+" (made there, never moved)")
	} else {
		work = append(work, "use "+device+"'s WireGuard key in "+key)
	}
	return append(work, "add it to the hub as "+name+" at the next free address", "give "+name+" and the hub one new preshared key", "write "+netWGDir+"/"+iface+".conf and bring "+iface+" up on "+device+" now and at every boot (wg-quick@"+iface+")")
}

// netNewMemberPlan is what join -n says when the device is not a member
// yet, or cannot say its key without wireguard-tools: nothing can be asked
// of the hub for a key that does not exist, so the plan is told.
func netNewMemberPlan(device, name, iface string, install, makeKey bool) string {
	return "dry run, would: " + strings.Join(netJoinWork(device, name, iface, install, makeKey), ", ") + "; nothing was installed or written"
}

// netNewMemberQuestion is join's one question before it installs
// wireguard-tools or makes the key on the device: the whole join, asked
// once.
func netNewMemberQuestion(device, name, iface string, install, makeKey bool) string {
	work := netJoinWork(device, name, iface, install, makeKey)
	n := len(work)
	work[n-3] = "add it to the hub as " + name + " unless it is there already"
	work[n-2] = "give " + name + " and the hub one new preshared key when theirs differ"
	text := strings.Join(work, ", ") + "?"
	return strings.ToUpper(text[:1]) + text[1:]
}

// netRewriteQuestion is join's question for a member that already shares
// its preshared key with the hub: its file is written again and its link
// restarted.
func netRewriteQuestion(device, name, address, iface string) string {
	return fmt.Sprintf("%s is a member as %s (%s) and shares a preshared key with the hub; write %s/%s.conf again (the old one kept as .bak-DATE when it differs) and restart wg-quick@%s there?", device, name, address, netWGDir, iface, iface)
}

// netStageScript is the member's lines that put a new preshared key beside
// its files as .IFACE.psk.new (root's, 0600), not in use until finish
// moves it in.
func netStageScript(dir, iface, psk string) string {
	return `set -eu
p='` + psk + `'
sudo -n install -d -m 700 ` + dir + `
t=$(sudo -n mktemp "` + dir + `/.` + iface + `.XXXXXX")
trap 'sudo -n rm -f "$t"' EXIT
printf '%s\n' "$p" | sudo -n tee "$t" >/dev/null
sudo -n mv -f "$t" ` + dir + `/.` + iface + `.psk.new
echo staged=1
`
}

// netPskNeeded: a new preshared key is due when the hub has none, the
// member has none, or theirs differ.
func netPskNeeded(hubSum, memberSum string) bool {
	return hubSum == "" || memberSum == "" || memberSum == "none" || hubSum != memberSum
}

// netKeySum is netMask's sum of a key: the first 16 hex digits of the
// SHA-256 of the key and a newline, as the member's IFACE.psk holds it.
func netKeySum(psk string) string { return netPskSum(psk) }

// netJoinSteps are the steps of join that touch the member or the hub (an
// interface: a test runs none).
type netJoinSteps interface {
	// stage puts the new preshared key beside the member's files, not yet
	// in use.
	stage(psk string) error
	// unstage removes a staged key that the hub did not take.
	unstage()
	hubSet(psk string) error
	hubClear() error
	// finish writes the member's file, moves a staged key in (psk_moved=1)
	// and restarts the member's interface; an error when no answer came
	// back, which says nothing of what happened there (the restart can cut
	// a session that runs over the interface itself).
	finish(staged bool) (string, error)
	// memberSum is the member's psk_sum (netMask's sum of its IFACE.psk, or
	// none), asked again a few times a few seconds apart, as its link may
	// be coming back; an error when it never answered.
	memberSum() (string, error)
}

// netLastLine is text's last line, as Rust's lines().last() gives it.
func netLastLine(text string) string {
	lines := netLines(text)
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

// netRunJoinSteps is the member's and the hub's sides of join. With need,
// one new preshared key goes to both: staged on the member first, unused;
// then the hub's, the staged key removed when the hub fails; then finish
// moves it in on the member and restarts its link. When finish says the
// member did not take it, the hub's is taken back. When no answer came,
// the member is asked for its key's sum: the new key's keeps the hub's
// (only the restart's answer was lost); another takes the hub's back; no
// answer leaves the hub as it is and says the state is unknown, which the
// next join settles, as it compares both sums first.
func netRunJoinSteps(steps netJoinSteps, need bool, make func() (string, error), device string) (string, error) {
	if !need {
		return steps.finish(false)
	}
	psk, err := make()
	if err != nil {
		return "", err
	}
	if err := steps.stage(psk); err != nil {
		return "", netFail("%s: %v; neither %s nor the hub has a new preshared key", device, err, device)
	}
	if err := steps.hubSet(psk); err != nil {
		steps.unstage()
		return "", netFail("%v; neither %s nor the hub has a new preshared key", err, device)
	}
	output, finishErr := steps.finish(true)
	var detail string
	switch {
	case finishErr == nil && netHasLine(output, "psk_moved=1"):
		return output, nil
	case finishErr == nil:
		detail = netLastLine(output)
	default:
		sum, again := steps.memberSum()
		switch {
		case again == nil && sum == netKeySum(psk):
			return "psk_moved=1\n" + netAnswerLost + "\n", nil
		case again == nil:
			detail = fmt.Sprintf("%v; asked again, it does not have the new key", finishErr)
		default:
			return "", netFail("the state is unknown: %s did not answer while it took its new preshared key (%v) nor when asked again (%v). The hub keeps the new key; %s may have it or not. Run lmice net join -d %s again once it answers: it compares both sides' keys first, changes nothing when they match and gives both a new one when they differ", device, finishErr, again, device, device)
		}
	}
	steps.unstage()
	if err := steps.hubClear(); err != nil {
		return "", netFail("%s did not take its new preshared key (%s) and the hub's could not be taken back (%v): run lmice net join -d %s again", device, detail, err, device)
	}
	return "", netFail("%s did not take its new preshared key (%s); the hub's was taken back, so neither has the new key", device, detail)
}

// netRemote is netJoinSteps over SSH: a Linux member through the fleet's
// transport (a script with a key on standard input), the hub through its
// alias. A Mac member's steps are its own lmice as root (lmice net member
// STEP), through sudo: with sudo's vault secret as its password, else where
// sudo asks none.
type netRemote struct {
	fleet              *toolsFleet
	device             string
	hub                netHub
	key, address, sudo string
	mac, yes           bool
}

func (r *netRemote) member(step string, extra []string, input string) (string, error) {
	return netMacMember(r.fleet, r.sudo, r.device, r.hub.Interface, step, extra, input, r.yes)
}

// netRootLmiceVar runs the device's own lmice as root (a variable for
// tests): ok and its output, stdout then stderr.
var netRootLmiceVar = netRootLmice

// netFindLmice finds the device's lmice wherever it was installed.
const netFindLmice = `lmice=
for l in "$HOME/.local/bin/lmice" "$(command -v lmice 2>/dev/null)" /opt/homebrew/bin/lmice /usr/local/bin/lmice; do
  if [ -n "$l" ] && [ -x "$l" ]; then lmice=$l; break; fi
done`

// netRootLmice is `lmice ARGS` as root on device: through lmice vault sudo
// with secret as sudo's password (input after the password, on lmice's
// standard input there), else through sudo -n with input on its standard
// input, refused where sudo asks a password.
func netRootLmice(fleet *toolsFleet, secret, device string, args []string, input string, yes bool) (bool, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), netTimeout)
	defer cancel()
	var cmd *exec.Cmd
	if secret != "" {
		self, err := frontDoorExe()
		if err != nil {
			return false, "", err
		}
		vault := []string{"vault", "sudo", secret, "-d", device, "--stdin"}
		if yes {
			vault = append(vault, "-y")
		}
		cmd = exec.CommandContext(ctx, self, append(append(vault, "--", "lmice"), args...)...)
	} else {
		words := make([]string, len(args))
		for i, a := range args {
			words[i] = shellQuote(a)
		}
		script := netFindLmice + "\n[ -n \"$lmice\" ] || { echo 'lmice is not installed there' >&2; exit 127; }\nPATH=\"$PATH:/usr/bin:/bin:/usr/sbin:/sbin\"; export PATH\ncommand -v sudo >/dev/null 2>&1 || { echo 'sudo is not installed there' >&2; exit 127; }\nsudo -n true </dev/null >/dev/null 2>&1 || { echo \"error=root on $(hostname) needs its password: give --sudo VAULT/NAME (its login password, kept with lmice vault add VAULT/NAME --uses sudo)\"; exit 3; }\nexec sudo -n -- \"$lmice\" " + strings.Join(words, " ") + "\n"
		shell, err := fleet.shellOn(device, script)
		if err != nil {
			return false, "", err
		}
		cmd = exec.CommandContext(ctx, shell.Path, shell.Args[1:]...)
	}
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return false, "", fmt.Errorf("%s did not answer in time", device)
	}
	if err != nil && !errors.As(err, new(*exec.ExitError)) {
		return false, "", err
	}
	text := stdout.String() + stderr.String()
	if secret != "" && err != nil {
		// lmice vault sudo's own last line, which says only the exit code.
		lines := netLines(text)
		if n := len(lines); n > 0 && strings.HasPrefix(lines[n-1], "lmice as root on "+device+" ended with exit ") {
			text = strings.Join(lines[:n-1], "\n") + "\n"
		}
	}
	return err == nil, text, nil
}

// netMacMember is `lmice net member STEP --interface I EXTRA -y` as root on
// a Mac.
func netMacMember(fleet *toolsFleet, secret, device, iface, step string, extra []string, input string, yes bool) (string, error) {
	args := append([]string{"net", "member", step, "--interface", iface}, extra...)
	args = append(args, "-y")
	ok, output, err := netRootLmiceVar(fleet, secret, device, args, input, yes)
	if err != nil {
		return "", err
	}
	if e, found := netLineValue(output, "error="); found {
		return "", errors.New(e)
	}
	if !ok {
		if strings.Contains(output, "unrecognized subcommand") {
			return "", fmt.Errorf("%s's lmice has no net member yet: update it first (lmice tools roll lmice)", device)
		}
		lines := netLines(output)
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.TrimSpace(lines[i]) != "" {
				return "", errors.New(lines[i])
			}
		}
		return "", errors.New("lmice net member failed")
	}
	return output, nil
}

// netRunStdin runs script on device with sh -s, the script on its standard
// input: a script that holds a secret (a preshared key) goes this way, as
// an argument would show in the process list.
var netRunStdin = func(fleet *toolsFleet, device, script string, timeout time.Duration) (bool, string, *toolsUnreached) {
	m, err := fleet.machine(device)
	if err != nil {
		return false, "", &toolsUnreached{"offline", err.Error()}
	}
	argv := []string{"sh", "-s"}
	if m.ID != fleet.this {
		if why := m.leftAlone(); why != "" {
			return false, "", &toolsUnreached{"offline", why}
		}
		if m.Windows {
			return false, "", &toolsUnreached{"not for Windows", m.ID + " is a Windows device (PowerShell over SSH, no Linux side): this lmice command needs Linux"}
		}
		argv = []string{"sh -s"}
	}
	r := runOn(m, fleet.this, argv, script, timeout)
	if !r.Started {
		detail := "could not start"
		if r.Err != nil {
			detail = r.Err.Error()
		}
		return false, "", &toolsUnreached{"offline", detail}
	}
	if m.ID != fleet.this && r.Code == 255 {
		detail := strings.TrimSpace(r.Stderr)
		if detail == "" {
			detail = sshDropped
		}
		return false, "", &toolsUnreached{"offline", detail}
	}
	return r.Err == nil && !r.TimedOut, r.Stdout + r.Stderr, nil
}

func (r *netRemote) stage(psk string) error {
	if r.mac {
		output, err := r.member("stage", nil, psk+"\n")
		if err != nil {
			return err
		}
		if !netHasLine(output, "staged=1") {
			return errors.New("the key could not be put there")
		}
		return nil
	}
	ok, output, unreached := netRunStdin(r.fleet, r.device, netStageScript(netWGDir, r.hub.Interface, psk), netTimeout)
	if unreached != nil {
		return errors.New(unreached.detail)
	}
	if !ok || !netHasLine(output, "staged=1") {
		return fmt.Errorf("the key could not be put there: %s", netLastLine(output))
	}
	return nil
}

func (r *netRemote) unstage() {
	if r.mac {
		_, _ = r.member("unstage", nil, "")
		return
	}
	r.fleet.run(r.device, "sudo -n rm -f "+netWGDir+"/."+r.hub.Interface+".psk.new\n", netTimeout)
}

func (r *netRemote) hubSet(psk string) error { return netHubSetPsk(r.hub, r.key, psk) }

func (r *netRemote) hubClear() error { return netHubClearPsk(r.hub, r.key) }

// netAskAgainWait is how long memberSum waits between its tries (a
// variable: tests wait for nothing).
var netAskAgainWait = 5 * time.Second

func (r *netRemote) memberSum() (string, error) {
	last := errors.New("not asked")
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			time.Sleep(netAskAgainWait)
		}
		var output string
		var err error
		if r.mac {
			output, err = r.member("key", nil, "")
		} else {
			_, said, unreached := r.fleet.run(r.device, netKeyLookScript(r.hub.Interface), 30*time.Second)
			if unreached != nil {
				err = errors.New(unreached.detail)
			}
			output = said
		}
		if err != nil {
			last = err
			continue
		}
		if sum, ok := netLineValue(output, "psk_sum="); ok {
			return strings.TrimSpace(sum), nil
		}
		last = errors.New(netLastLine(output))
	}
	return "", last
}

func (r *netRemote) finish(staged bool) (string, error) {
	if r.mac {
		args, err := netMacFinishArgs(r.hub, r.address, staged)
		if err != nil {
			return "", err
		}
		return r.member("finish", args, "")
	}
	_, output, unreached := r.fleet.run(r.device, netFinishScript(r.hub, r.address, staged), netTimeout)
	if unreached != nil {
		return "", errors.New(unreached.detail)
	}
	return output, nil
}

// netMacFinishArgs are lmice net member finish's arguments: the hub's
// public key, endpoint and address, the network and the member's address.
// None is secret.
func netMacFinishArgs(hub netHub, address string, staged bool) ([]string, error) {
	hubIP, base, prefix := netNetwork(hub.Address)
	if prefix == 0 {
		return nil, errors.New("the hub's address")
	}
	a, ok := netIPv4(address)
	if !ok {
		return nil, fmt.Errorf("the hub gave %s as the member's address: invalid IPv4 address syntax", address)
	}
	p := strconv.Itoa(prefix)
	args := []string{"--hub-key", hub.PublicKey, "--endpoint", hub.Endpoint, "--hub-ip", netIPText(hubIP), "--network", netIPText(base) + "/" + p, "--address", netIPText(a) + "/" + p}
	if staged {
		args = append(args, "--staged")
	}
	return args, nil
}

// netFinishScript is a Linux member's lines that write its file (the old
// one kept when it differs), move a staged preshared key in (the old one
// kept), and start its interface now and at every boot, then try the hub.
func netFinishScript(hub netHub, address string, staged bool) string {
	conf := base64.StdEncoding.EncodeToString([]byte(netMemberConf(hub, address)))
	hubIP, _, _ := strings.Cut(hub.Address, "/")
	i := hub.Interface
	psk := ""
	if staged {
		psk = "k=" + netWGDir + "/" + i + ".psk\nif sudo -n test -f \"$k\"; then sudo -n cp -p \"$k\" \"$k.bak-$(date +%Y%m%d-%H%M%S)\"; fi\nsudo -n mv -f " + netWGDir + "/." + i + ".psk.new \"$k\"\necho psk_moved=1\n"
	}
	return `set -eu
c=` + netWGDir + `/` + i + `.conf
t=$(mktemp)
printf '%s' '` + conf + `' | base64 -d > "$t"
if sudo -n test -f "$c" && ! sudo -n cmp -s "$t" "$c"; then sudo -n cp -p "$c" "$c.bak-$(date +%Y%m%d-%H%M%S)"; fi
sudo -n install -m 600 -o root -g root "$t" "$c"
rm -f "$t"
` + psk + `sudo -n systemctl enable wg-quick@` + i + ` >/dev/null 2>&1
sudo -n systemctl restart wg-quick@` + i + `
for _ in 1 2 3 4 5; do ping -c 1 -W 2 ` + hubIP + ` >/dev/null 2>&1 && { echo reach=1; exit 0; }; sleep 1; done
echo reach=0
`
}

// netJoin is lmice net join -d D: a Linux fleet device made a member, the
// network up there now and at every boot. The device and the hub share one
// preshared key (made here, carried over SSH, never shown); a member
// without one, or whose differs from the hub's, gets a new one, asked
// first. A Mac's side is its own lmice as root (lmice net member, through
// sudo, with sudo's vault secret as the password): its keys and file are
// root's, and its tunnel is brought up by hand, so a running one takes a
// new preshared key live and a stopped one stays stopped.
func netJoin(opts cli.Options, fleet *toolsFleet, device, name, sudo string) (string, error) {
	if name == "" {
		name = device
	}
	hub, err := readNetHub()
	if err != nil {
		return "", err
	}
	// The first read changes nothing on the device: it reads the key, never
	// installs wireguard-tools or makes one; that comes after a yes.
	read := func(script string) (string, error) {
		_, output, unreached := fleet.run(device, script, netTimeout)
		if unreached != nil {
			return "", netFail("%s: %s", device, unreached.detail)
		}
		if e, ok := netLineValue(output, "error="); ok {
			return "", netFail("%s: %s", device, e)
		}
		return output, nil
	}
	output, err := read(netKeyLookScript(hub.Interface))
	if err != nil {
		return "", err
	}
	mac := netHasLine(output, "os=macos")
	if !mac && sudo != "" {
		return "", netFail("--sudo is for a Mac member; %s joins with passwordless sudo, as its tunnel's files are root's", device)
	}
	if mac && opts.DryRun {
		return netMacPlan(device, name, hub.Interface, sudo), nil
	}
	yes := opts.Yes
	if mac {
		// One question before lmice net member key makes the key as root
		// there; the vault's sudo is asked here too, in this terminal: lmice
		// vault sudo gets its input on stdin, so it cannot ask there itself.
		root := "with sudo where it asks no password"
		if sudo != "" {
			root = "with " + sudo + " as sudo's password"
		}
		question := fmt.Sprintf("Join %s to lmice's network as root there (%s): make its WireGuard key once in %s/%s.key, move a key kept in the user's ~/.config/linuxmice/wireguard into that folder as a backup, and write %s/%s.conf?", device, root, netMacDir, hub.Interface, netMacDir, hub.Interface)
		if err := netApprove(opts, "net.join", question); err != nil {
			return "", err
		}
		yes = true
		if output, err = netMacMember(fleet, sudo, device, hub.Interface, "key", nil, "", yes); err != nil {
			return "", netFail("%s: %v", device, err)
		}
	} else {
		install, makeKey := netHasLine(output, "no_wg=1"), netHasLine(output, "no_key=1")
		if running, ok := netLineValue(output, "running_key="); ok && makeKey && strings.TrimSpace(running) != "" {
			return "", netFail("%s already runs %s with another key; leaving it alone", device, hub.Interface)
		}
		if opts.DryRun && !install && !makeKey {
			// A key the hub does not have yet: the whole join is the plan.
			key, _ := netLineValue(output, "public_key=")
			key = strings.TrimSpace(key)
			text, err := hub.run(netStatusScript(hub))
			if err != nil {
				return "", err
			}
			members := netParseStatus(hub, text).Members
			known := slices.ContainsFunc(members, func(m NetMember) bool { return m.PublicKey == key || m.Name == name })
			if netValidKey(key) && !known {
				return netNewMemberPlan(device, name, hub.Interface, false, false), nil
			}
		}
		if install || makeKey {
			if opts.DryRun {
				return netNewMemberPlan(device, name, hub.Interface, install, makeKey), nil
			}
			if err := netApprove(opts, "net.join", netNewMemberQuestion(device, name, hub.Interface, install, makeKey)); err != nil {
				return "", err
			}
			// The question named the whole join: the hub's steps are not
			// asked again.
			opts.Yes = true
			if output, err = read(netKeyScript(hub.Interface)); err != nil {
				return "", err
			}
		}
	}
	key, _ := netLineValue(output, "public_key=")
	if key = strings.TrimSpace(key); !netValidKey(key) {
		return "", netFail("%s: no WireGuard key came back", device)
	}
	if running, ok := netLineValue(output, "running_key="); ok && strings.TrimSpace(running) != "" && strings.TrimSpace(running) != key {
		if mac {
			return "", netFail("%s runs %s with another key than its own in %s; leaving it alone. Bring that tunnel down first with sudo wg-quick down and the file it came up with (a file an earlier lmice kept in ~/.config/linuxmice/wireguard is now %s/user-%s.conf.bak-DATE), then run lmice net join again", device, hub.Interface, netMacDir, netMacDir, hub.Interface)
		}
		return "", netFail("%s already runs %s with another key; leaving it alone", device, hub.Interface)
	}
	memberSum, _ := netLineValue(output, "psk_sum=")
	memberSum = strings.TrimSpace(memberSum)
	// A Mac's key is its root-owned one: a member of its name with another
	// key (one an earlier lmice kept in the user's folder) is replaced on
	// the hub, keeping its address.
	address := ""
	if mac {
		text, err := hub.run(netStatusScript(hub))
		if err != nil {
			return "", err
		}
		for _, old := range netParseStatus(hub, text).Members {
			if old.Name == name && old.PublicKey != key {
				if err := netApprove(opts, "net.join", fmt.Sprintf("%s is on the hub with another key than %s's own (root's, in %s); replace it, keeping %s? The old key stops working now; its lines stay in the hub's file, commented out.", name, device, netMacDir, old.Address)); err != nil {
					return "", err
				}
				if _, err := netRemoveByRewrite(hub, old); err != nil {
					return "", err
				}
				address = old.Address
				break
			}
		}
	}
	added, err := netAdd(opts, name, key, address, "")
	if err != nil {
		return "", err
	}
	text, err := hub.run(netStatusScript(hub))
	if err != nil {
		return "", err
	}
	hubSum := ""
	for _, m := range netParseStatus(hub, text).Members {
		if m.PublicKey == key {
			hubSum = m.pskSum
			break
		}
	}
	need := netPskNeeded(hubSum, memberSum)
	if need {
		// The plan (-n) is the question up to its first question mark: what
		// is done on the member is in that part.
		restart := fmt.Sprintf(", then write %s's %s/%s.conf again (the old one kept as .bak-DATE when it differs) and restart wg-quick@%s there once?", name, netWGDir, hub.Interface, hub.Interface)
		if mac {
			restart = fmt.Sprintf("? A running %s on %s takes it live; a stopped one stays stopped.", hub.Interface, name)
		}
		question := fmt.Sprintf("Give %s and the hub one new WireGuard preshared key (made here, carried over SSH, never shown), %s's side first and the hub's second, so a side that cannot be reached leaves both as they were%s", name, name, restart)
		if err := netApprove(opts, "net.join", question); err != nil {
			return "", err
		}
	} else if !mac {
		// A Mac's join question named its file already.
		if err := netApprove(opts, "net.join", netRewriteQuestion(device, added.Name, added.Address, hub.Interface)); err != nil {
			return "", err
		}
	}
	steps := &netRemote{fleet: fleet, device: device, hub: hub, key: key, address: added.Address, sudo: sudo, mac: mac, yes: yes}
	output, err = netRunJoinSteps(steps, need, netNewPsk, device)
	if err != nil {
		return "", err
	}
	if mac {
		return netMacOutcome(output, device, name, added.Address, hub.Interface)
	}
	switch {
	case netHasLine(output, netAnswerLost):
		return fmt.Sprintf("%s took its new preshared key and the hub has it too, as %s (%s); the answer of its restart was lost (lmice's SSH to it may run over %s itself), so whether it reaches the hub was not seen: lmice net shows its last handshake", device, name, added.Address, hub.Interface), nil
	case netHasLine(output, "reach=1"):
		return fmt.Sprintf("%s is on lmice's network as %s (%s), with a preshared key shared with the hub, also after restarts", device, name, added.Address), nil
	}
	return "", netFail("%s has its network set up as %s but cannot reach the hub yet: %s", device, added.Address, netLastLine(output))
}

// netMacPlan is what join -n says it would do on a Mac: its steps run as
// root there, so the plan is told without asking it anything.
func netMacPlan(device, name, iface, sudo string) string {
	root := "with sudo where it asks no password (else --sudo VAULT/NAME, the Mac's login password in the vault with --uses sudo)"
	if sudo != "" {
		root = "with " + sudo + " as sudo's password"
	}
	dir := netMacDir
	return device + " is a Mac. As root there (" + root + "), its own lmice (lmice net member) makes its key once in " + dir + "/" + iface + ".key (root:wheel, 0600, in a folder only root opens) and moves a key kept in the user's ~/.config/linuxmice/wireguard into that folder as a backup; only the public key comes back. The hub gets that key as " + name + " (a new key replaces its old one there, keeping the address); a new preshared key, made here, is staged on " + device + ", set on the hub, then written into " + dir + "/" + iface + ".conf. A running " + iface + " takes it live; a stopped one stays stopped (sudo wg-quick up " + dir + "/" + iface + ".conf brings it up)."
}

// netMacOutcome is what join says of a Mac, from its finish answer: its
// file is written, a running tunnel took the key live (live=1) and nothing
// was brought up or down, so the answer names the sudo wg-quick step that
// is left, when one is.
func netMacOutcome(output, device, name, address, iface string) (string, error) {
	has := func(wanted string) bool { return netHasLine(output, wanted) }
	file := netMacDir + "/" + iface + ".conf"
	member := fmt.Sprintf("%s is a member as %s (%s) with a preshared key shared with the hub, in %s (root's)", device, name, address, file)
	switch {
	case has(netAnswerLost):
		return fmt.Sprintf("%s; the answer of its last step was lost, but asked again it holds the new key. A running tunnel takes it with sudo wg-quick down %s, then sudo wg-quick up %s; a stopped one with the next sudo wg-quick up %s", member, file, file, file), nil
	case has("tunnel=up") && has("psk_moved=1") && !has("live=1"):
		return fmt.Sprintf("%s; its running tunnel did not take the new key live, and the hub no longer takes the old one: sudo wg-quick down %s, then sudo wg-quick up %s", member, file, file), nil
	case has("tunnel=up") && has("reach=1"):
		live := ""
		if has("live=1") {
			live = ", took the new key live,"
		}
		return fmt.Sprintf("%s; its tunnel runs%s and reaches the hub", member, live), nil
	case has("tunnel=up"):
		return "", netFail("%s has its network set up as %s and its tunnel runs, but it cannot reach the hub yet: %s", device, address, netLastLine(output))
	}
	return fmt.Sprintf("%s; its tunnel is down, as it was: sudo wg-quick up %s brings it up", member, file), nil
}
