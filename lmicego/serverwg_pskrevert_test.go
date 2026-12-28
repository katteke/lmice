package main

import (
	"encoding/json"
	"linuxmice/lmicego/internal/cli"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --revert-after and --confirm are psk's, for a key a member gave
// (--stdin); the time is 1m to 1h.
func TestServerPSKRevertArgs(t *testing.T) {
	a, err := parseServerMembersArgs([]string{"psk", "laptop", "--stdin", "--revert-after", "5m"})
	if err != nil || a.revert != 5*time.Minute {
		t.Errorf("%+v %v", a, err)
	}
	if a, err := parseServerMembersArgs([]string{"psk", "laptop", "--confirm"}); err != nil || !a.confirm {
		t.Errorf("%+v %v", a, err)
	}
	for _, args := range [][]string{
		{"psk", "laptop", "--revert-after", "5m"},
		{"psk", "laptop", "--stdin", "--revert-after", "10s"},
		{"psk", "laptop", "--stdin", "--revert-after", "2h"},
		{"psk", "laptop", "--stdin", "--revert-after", "soon"},
		{"psk", "laptop", "--stdin", "--revert-after", "90500ms"},
		{"psk", "laptop", "--confirm", "--stdin"},
		{"add", "laptop", "--key", testLaptopKey, "--revert-after", "5m"},
		{"remove", "laptop", "--confirm"},
	} {
		if _, err := parseServerMembersArgs(args); err == nil {
			t.Errorf("%v taken", args)
		}
	}
	// --confirm shows no key: an agent's shell or -o json may run it.
	for _, e := range cli.AgentEnv {
		t.Setenv(e.Name, "")
	}
	var out strings.Builder
	err = serverMembersRun(cli.Options{JSON: true}, []string{"psk", "laptop", "--confirm"}, &out)
	if err != nil && (strings.Contains(err.Error(), "outside the agent") || strings.Contains(err.Error(), "looking at")) {
		t.Errorf("--confirm refused as if it showed a key: %v", err)
	}
	// A failure with -o json is one answer, its status refused: nothing
	// changed before the hub was read.
	var status ServerPSKStatus
	if err == nil || json.Unmarshal([]byte(out.String()), &status) != nil || status.Status != "refused" || status.Member != "laptop" || status.Error == "" {
		t.Errorf("%v: %q", err, out.String())
	}
	// The help says so, which lmice server join reads.
	for _, c := range commands {
		if c.Name == "server" && !strings.Contains(c.Details+c.Example, "--revert-after") {
			t.Error("lmice help server does not name --revert-after")
		}
	}
}

// revertHub runs the server script's member modes with sudo, wg, ip,
// systemd-run, systemctl and logger standing in, /etc/wireguard being a
// folder of the test's; it reads and sets the member's last handshake.
type revertHub struct {
	t                    *testing.T
	dir, bin, wgdir, log string
}

func newRevertHub(t *testing.T, conf string) *revertHub {
	t.Helper()
	needsPOSIXShell(t)
	if os.Getuid() == 0 {
		t.Skip("as root the script runs its commands without sudo")
	}
	h := &revertHub{t: t, dir: t.TempDir()}
	h.bin, h.wgdir, h.log = filepath.Join(h.dir, "bin"), filepath.Join(h.dir, "wg"), filepath.Join(h.dir, "log")
	os.Mkdir(h.bin, 0o755)
	os.Mkdir(h.wgdir, 0o700)
	os.WriteFile(filepath.Join(h.wgdir, "lmice0.conf"), []byte(conf), 0o600)
	h.handshake(0)
	sudo := `#!/bin/sh
[ "$1" = -n ] && shift
echo "$*" >> "` + h.log + `"
case "$1" in dd) exit 0 ;; esac
cmd=$1; shift
for a in "$@"; do shift; set -- "$@" "$(printf '%s' "$a" | sed "s#/etc/wireguard#` + h.wgdir + `#g")"; done
# install's owner is root's, which a test cannot give.
if [ "$cmd" = install ]; then exec mkdir -p "$(eval echo \${$#})"; fi
exec "$cmd" "$@"
`
	os.WriteFile(filepath.Join(h.bin, "sudo"), []byte(sudo), 0o755)
	os.WriteFile(filepath.Join(h.bin, "ip"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	os.WriteFile(filepath.Join(h.bin, "wg"), []byte(`#!/bin/sh
echo "wg $*" >> "`+h.log+`"
if [ "$1" = show ]; then printf '%s\t%s\n' "`+testLaptopKey+`" "$(cat "`+h.dir+`/hs")"; fi
exit 0
`), 0o755)
	for _, name := range []string{"systemd-run", "systemctl", "logger"} {
		body := "#!/bin/sh\necho \"" + name + " $*\" >> \"" + h.log + "\"\n"
		if name == "systemctl" {
			body += "[ \"$1\" = list-units ] && cat \"" + h.dir + "/timers\" 2>/dev/null\n"
		}
		os.WriteFile(filepath.Join(h.bin, name), []byte(body+"exit 0\n"), 0o755)
	}
	return h
}

// timers sets what systemctl list-units says of the hub's timers.
func (h *revertHub) timers(lines ...string) {
	text := ""
	for _, l := range lines {
		text += l + "\n"
	}
	os.WriteFile(filepath.Join(h.dir, "timers"), []byte(text), 0o600)
}

func (h *revertHub) handshake(at int64) {
	os.WriteFile(filepath.Join(h.dir, "hs"), []byte(strconv.FormatInt(at, 10)), 0o600)
}

func (h *revertHub) run(mode string, extra ...string) string {
	h.t.Helper()
	os.Remove(h.log)
	vars := serverVars(mode, "lmice0", "", "2026-12-08", nil, append([]string{"MEMBER=laptop", "KEY=" + testLaptopKey}, extra...)...)
	cmd := exec.Command("sh", "-c", vars+serverSetupScript+"\npsk_drop")
	cmd.Env = []string{"PATH=" + h.bin + ":/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func (h *revertHub) calls() string {
	b, _ := os.ReadFile(h.log)
	return string(b)
}

func (h *revertHub) file(name string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(h.wgdir, name))
	return string(b), err == nil
}

// timer runs the script the timer would, as root runs it: /etc/wireguard
// is the test's folder.
func (h *revertHub) timer() {
	h.t.Helper()
	text, ok := h.file(".lmice-revert/lmice0.laptop.sh")
	if !ok {
		h.t.Fatal("no revert script")
	}
	os.Remove(h.log)
	cmd := exec.Command("sh", "-c", strings.ReplaceAll(text, "/etc/wireguard", h.wgdir))
	cmd.Env = []string{"PATH=" + h.bin + ":/usr/bin:/bin"}
	if out, err := cmd.CombinedOutput(); err != nil {
		h.t.Fatalf("%v: %s", err, out)
	}
}

func TestServerPSKRevertAfter(t *testing.T) {
	conf := "[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nPresharedKey = " + testOtherPSK + "\nAllowedIPs = 10.78.0.2/32\n"
	h := newRevertHub(t, conf)
	out := h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	calls := h.calls()
	if !strings.Contains(out, "psk_set=laptop") || !strings.Contains(out, "revert=lmice-psk-revert-lmice0-laptop-") || strings.Contains(out, testPSK) || strings.Contains(out, testOtherPSK) {
		t.Fatalf("output:\n%s\ncalls:\n%s", out, calls)
	}
	// The timer is armed before the hub's file changes, its script beside
	// the old key, nothing secret on a command line.
	if !strings.Contains(calls, "systemd-run --quiet --collect --unit=lmice-psk-revert-lmice0-laptop-") || !strings.Contains(calls, "--on-active=300 /bin/sh "+h.wgdir+"/.lmice-revert/lmice0.laptop.sh") || strings.Contains(calls, testPSK) || strings.Contains(calls, testOtherPSK) {
		t.Errorf("calls:\n%s", calls)
	}
	if change := strings.Index(calls, "mv -f /etc/wireguard/lmice0.conf.new"); change < 0 || strings.Index(calls, "systemd-run") > change {
		t.Errorf("the timer came after the change:\n%s", calls)
	}
	if old, _ := h.file(".lmice-revert/lmice0.laptop.old"); old != testOtherPSK+"\n" {
		t.Errorf("the old key kept: %q", old)
	}
	at, ok := h.file(".lmice-revert/lmice0.laptop.at")
	n, _ := strconv.ParseInt(strings.TrimSpace(at), 10, 64)
	if !ok || n < time.Now().Unix()-60 {
		t.Errorf("the change's time: %q", at)
	}
	// Run again before the timer: the old key stays the first one's.
	h.timers("lmice-psk-revert-lmice0-laptop-1.timer loaded active waiting x")
	out = h.run("member-psk", "PSK_GIVEN="+testOtherPSK[:43]+"=", "REVERT=300")
	if old, _ := h.file(".lmice-revert/lmice0.laptop.old"); old != testOtherPSK+"\n" || !strings.Contains(out, "psk_set=laptop") {
		t.Errorf("a second run: %q\n%s", old, out)
	}
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	// No handshake since: the timer puts the old key back, in the file
	// and live, and forgets it.
	h.timer()
	got, _ := h.file("lmice0.conf")
	if got != conf {
		t.Errorf("after the timer:\n%s", got)
	}
	if calls := h.calls(); !strings.Contains(calls, "wg set lmice0 peer "+testLaptopKey+" preshared-key "+h.wgdir+"/.lmice-revert/lmice0.laptop.old") || !strings.Contains(calls, "is back") {
		t.Errorf("calls:\n%s", calls)
	}
	for _, f := range []string{"old", "at", "sh"} {
		if _, ok := h.file(".lmice-revert/lmice0.laptop." + f); ok {
			t.Errorf("%s left", f)
		}
	}
	// A handshake after the change: the timer keeps the new key.
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	h.handshake(time.Now().Unix() + 5)
	h.timer()
	if got, _ := h.file("lmice0.conf"); !strings.Contains(got, "PresharedKey = "+testPSK) || !strings.Contains(h.calls(), "kept") {
		t.Errorf("after a handshake:\n%s\n%s", got, h.calls())
	}
	if _, ok := h.file(".lmice-revert/lmice0.laptop.old"); ok {
		t.Error("the old key kept after the handshake")
	}
}

// A member that had no preshared key has none again after the timer.
func TestServerPSKRevertToNone(t *testing.T) {
	conf := "[Interface]\nAddress = 10.78.0.1/24\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nAllowedIPs = 10.78.0.2/32\n"
	h := newRevertHub(t, conf)
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	if old, _ := h.file(".lmice-revert/lmice0.laptop.old"); old != "\n" {
		t.Errorf("old: %q", old)
	}
	h.timer()
	if got, _ := h.file("lmice0.conf"); got != conf || !strings.Contains(h.calls(), "preshared-key /dev/null") {
		t.Errorf("%s\n%s", got, h.calls())
	}
}

// --confirm stops the timer once the hub has seen the handshake, and not
// before.
func TestServerPSKConfirm(t *testing.T) {
	conf := "[Interface]\nAddress = 10.78.0.1/24\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nAllowedIPs = 10.78.0.2/32\n"
	h := newRevertHub(t, conf)
	if out := h.run("member-psk-confirm"); !strings.Contains(out, "confirm=none") {
		t.Errorf("nothing waiting: %s", out)
	}
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	os.WriteFile(filepath.Join(h.dir, "timers"), []byte("lmice-psk-revert-lmice0-laptop-1.timer loaded active waiting x\n"), 0o600)
	if out := h.run("member-psk-confirm"); !strings.Contains(out, "error=no handshake with laptop's new preshared key yet") || strings.Contains(h.calls(), "systemctl stop lmice-psk-revert-") {
		t.Errorf("before the handshake: %s\n%s", out, h.calls())
	}
	h.handshake(time.Now().Unix() + 5)
	out := h.run("member-psk-confirm")
	if !strings.Contains(out, "confirmed=laptop") || !strings.Contains(h.calls(), "systemctl stop lmice-psk-revert-lmice0-laptop-1.timer") {
		t.Errorf("%s\n%s", out, h.calls())
	}
	if _, ok := h.file(".lmice-revert/lmice0.laptop.old"); ok {
		t.Error("the old key kept after --confirm")
	}
	if got, _ := h.file("lmice0.conf"); !strings.Contains(got, "PresharedKey = "+testPSK) {
		t.Errorf("%s", got)
	}
}

// A member's revert timers are its own by their exact name: pc's never
// stops pc-2's (lmice-psk-revert-lmice0-laptop-2-SECONDS.timer here),
// whether a new run arms its way back or --confirm stops it.
func TestServerPSKRevertTimersAreTheMembersOwn(t *testing.T) {
	conf := "[Interface]\nAddress = 10.78.0.1/24\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nAllowedIPs = 10.78.0.2/32\n"
	h := newRevertHub(t, conf)
	h.timers("lmice-psk-revert-lmice0-laptop-1765000000.timer loaded active waiting x",
		"lmice-psk-revert-lmice0-laptop-2-1765000001.timer loaded active waiting y",
		"lmice-psk-revert-lmice0-laptop-x.timer loaded active waiting z")
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	calls := h.calls()
	if !strings.Contains(calls, "systemctl stop lmice-psk-revert-lmice0-laptop-1765000000.timer") || strings.Contains(calls, "laptop-2-1765000001.timer\n") || strings.Contains(calls, "stop lmice-psk-revert-lmice0-laptop-x") {
		t.Errorf("arming:\n%s", calls)
	}
	h.handshake(time.Now().Unix() + 5)
	out := h.run("member-psk-confirm")
	calls = h.calls()
	if !strings.Contains(out, "confirmed=laptop") || !strings.Contains(calls, "systemctl stop lmice-psk-revert-lmice0-laptop-1765000000.timer") || strings.Contains(calls, "systemctl stop lmice-psk-revert-lmice0-laptop-2-") || strings.Contains(calls, "stop lmice-psk-revert-lmice0-laptop-x") {
		t.Errorf("confirming:\n%s\n%s", out, calls)
	}
	// With nothing waiting, likewise.
	out = h.run("member-psk-confirm")
	if calls := h.calls(); !strings.Contains(out, "confirm=kept") || strings.Contains(calls, "systemctl stop lmice-psk-revert-lmice0-laptop-2-") {
		t.Errorf("nothing waiting:\n%s\n%s", out, calls)
	}
}

// An old key kept with no timer waiting is stale (a reboot of the hub
// ends systemd-run's timers): the next run says so and keeps the key the
// member has now as the way back, never the stale one.
func TestServerPSKRevertStaleOldKey(t *testing.T) {
	conf := "[Interface]\nAddress = 10.78.0.1/24\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nPresharedKey = " + testOtherPSK + "\nAllowedIPs = 10.78.0.2/32\n"
	h := newRevertHub(t, conf)
	os.MkdirAll(filepath.Join(h.wgdir, ".lmice-revert"), 0o700)
	stale := strings.Repeat("A", 43) + "=\n"
	os.WriteFile(filepath.Join(h.wgdir, ".lmice-revert", "lmice0.laptop.old"), []byte(stale), 0o600)
	// A timer of another member's, and one of this member's that ran.
	h.timers("lmice-psk-revert-lmice0-laptop-2-1765000001.timer loaded active waiting y",
		"lmice-psk-revert-lmice0-laptop-1765000000.timer loaded active elapsed x")
	out := h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	if !strings.Contains(out, "revert_stale=laptop") || !strings.Contains(out, "psk_set=laptop") {
		t.Fatalf("%s\n%s", out, h.calls())
	}
	if old, _ := h.file(".lmice-revert/lmice0.laptop.old"); old != testOtherPSK+"\n" {
		t.Errorf("the way back: %q", old)
	}
	// With its timer waiting, the old key is not stale.
	h.timers("lmice-psk-revert-lmice0-laptop-1765000000.timer loaded active waiting x")
	out = h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	if old, _ := h.file(".lmice-revert/lmice0.laptop.old"); strings.Contains(out, "revert_stale") || old != testOtherPSK+"\n" {
		t.Errorf("a live way back: %q\n%s", old, out)
	}
}

// The timer and --confirm take one lock in turn, and --confirm after the
// timer says what the timer did; the timer keeps its 5 newest copies of
// the hub's file.
func TestServerPSKRevertLockAndCopies(t *testing.T) {
	conf := "[Interface]\nAddress = 10.78.0.1/24\n\n[Peer]\nPublicKey = " + testLaptopKey + "\nAllowedIPs = 10.78.0.2/32\n"
	h := newRevertHub(t, conf)
	for i := 1; i <= 7; i++ {
		os.WriteFile(filepath.Join(h.wgdir, "lmice0.conf.bak-revert-2026-01-0"+strconv.Itoa(i)+"-120000"), nil, 0o600)
	}
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	script, _ := h.file(".lmice-revert/lmice0.laptop.sh")
	if !strings.Contains(script, `exec 9>>"$rv.lock"`) || !strings.Contains(script, "flock -w 60 9") {
		t.Errorf("the timer's script takes no lock:\n%s", script)
	}
	h.handshake(0)
	h.timer()
	if got, _ := h.file("lmice0.conf"); got != conf {
		t.Errorf("not reverted:\n%s", got)
	}
	copies, _ := filepath.Glob(filepath.Join(h.wgdir, "lmice0.conf.bak-revert-*"))
	if len(copies) != 5 {
		t.Errorf("copies kept: %v", copies)
	}
	for _, gone := range []string{"01", "02", "03"} {
		if _, ok := h.file("lmice0.conf.bak-revert-2026-01-" + gone + "-120000"); ok {
			t.Errorf("an old copy %s kept", gone)
		}
	}
	if _, ok := h.file("lmice0.conf.bak-revert-2026-01-07-120000"); !ok {
		t.Error("a newer copy removed")
	}
	// --confirm after the timer reverted says so, under the same lock.
	h.handshake(time.Now().Unix() + 5)
	out := h.run("member-psk-confirm")
	if !strings.Contains(out, "confirm=reverted") || !strings.Contains(h.calls(), "flock -w 60 /etc/wireguard/.lmice-revert/lmice0.laptop.lock sh -c") {
		t.Errorf("%s\n%s", out, h.calls())
	}
	// A new run forgets what the last timer did.
	h.run("member-psk", "PSK_GIVEN="+testPSK, "REVERT=300")
	if _, ok := h.file(".lmice-revert/lmice0.laptop.done"); ok {
		t.Error("done kept after a new run")
	}
	h.timer()
	if out := h.run("member-psk-confirm"); !strings.Contains(out, "confirm=kept") {
		t.Errorf("after the timer kept it: %s", out)
	}
}

// members psk --confirm's answer as lmice server join reads it: reverted
// is a problem (the hub's timer ran first), kept is the key in place.
func TestServerJoinPSKConfirmAnswers(t *testing.T) {
	ssh, wait := serverJoinSSH, serverJoinWait
	t.Cleanup(func() { serverJoinSSH, serverJoinWait = ssh, wait })
	serverJoinWait = 10 * time.Millisecond
	for status, ok := range map[string]bool{"reverted": false, "kept": true, "confirmed": true, "none": true} {
		asked := 0
		serverJoinSSH = func(serverJoinRequest, string, string, time.Duration) (string, error) {
			asked++
			return `{"device":"vps","member":"laptop","status":"` + status + `"}`, nil
		}
		var res ServerJoinResult
		serverJoinPSKConfirm(serverJoinRequest{Target: "admin@vps", Name: "laptop", Private: "lmice0"}, false, &res)
		if res.Confirmed != ok || (status == "reverted") != (len(res.Problems) == 1) || asked != 1 {
			t.Errorf("%s: %+v, asked %d", status, res, asked)
		}
	}
}
