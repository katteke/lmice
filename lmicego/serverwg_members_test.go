package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// serverScriptFuncs is the server script's shell functions of these names,
// each as the script writes it, for a test to run without the script's
// own start.
func serverScriptFuncs(t *testing.T, names ...string) string {
	t.Helper()
	var b strings.Builder
	for _, name := range names {
		_, rest, ok := strings.Cut(serverSetupScript, "\n"+name+"() {\n")
		if !ok {
			t.Fatalf("no %s() in the server script", name)
		}
		body, _, ok := strings.Cut(rest, "\n}\n")
		if !ok {
			t.Fatalf("%s() does not end", name)
		}
		b.WriteString(name + "() {\n" + body + "\n}\n")
	}
	return b.String()
}

// membersHub runs wg_members_write with sudo, id and stat standing in:
// /etc/linuxmice and /etc/wireguard are folders of the test's, chown and
// chmod are only logged, and stat says what the test set.
type membersHub struct {
	t                     *testing.T
	dir, bin, etc, log    string
	statSays, groupOfHead string
}

func newMembersHub(t *testing.T) *membersHub {
	t.Helper()
	needsPOSIXShell(t)
	h := &membersHub{t: t, dir: t.TempDir(), groupOfHead: "lmice"}
	h.bin, h.etc, h.log = filepath.Join(h.dir, "bin"), filepath.Join(h.dir, "etc"), filepath.Join(h.dir, "log")
	wg := filepath.Join(h.dir, "wg")
	for _, d := range []string{h.bin, h.etc, wg} {
		os.MkdirAll(d, 0o755)
	}
	conf := "[Interface]\nAddress = 10.78.0.1/24\nListenPort = 51820\nPrivateKey = " + testOtherPSK + "\n\n# laptop (admin)\n[Peer]\nPublicKey = " + testLaptopKey + "\nPresharedKey = " + testOtherPSK + "\nAllowedIPs = 10.78.0.2/32\n"
	os.WriteFile(filepath.Join(wg, "lmice0.conf"), []byte(conf), 0o600)
	sudo := `#!/bin/sh
[ "$1" = -n ] && shift
cmd=$1; shift
for a in "$@"; do shift; set -- "$@" "$(printf '%s' "$a" | sed -e "s#/etc/wireguard#` + wg + `#g" -e "s#/etc/linuxmice#` + h.etc + `#g")"; done
case "$cmd" in
chown|chmod) echo "$cmd $*" >> "` + h.log + `"; exit 0 ;;
stat) cat "` + h.dir + `/stat" 2>/dev/null; exit 0 ;;
install) exec mkdir -p "$(eval echo \${$#})" ;;
esac
exec "$cmd" "$@"
`
	os.WriteFile(filepath.Join(h.bin, "sudo"), []byte(sudo), 0o755)
	os.WriteFile(filepath.Join(h.bin, "id"), []byte("#!/bin/sh\n[ \"$1\" = -gn ] && [ \"$2\" = lmice ] && cat \""+h.dir+"/group\" && exit 0\nexit 1\n"), 0o755)
	return h
}

// run writes the list with these settings (HEAD=lmice and the like) and
// says what the script printed and what chown and chmod were asked.
func (h *membersHub) run(vars ...string) (out, calls string) {
	h.t.Helper()
	os.Remove(h.log)
	os.WriteFile(filepath.Join(h.dir, "stat"), []byte(h.statSays+"\n"), 0o600)
	os.WriteFile(filepath.Join(h.dir, "group"), []byte(h.groupOfHead+"\n"), 0o600)
	script := "s=\"sudo -n\"; PRIVATE=lmice0\n" + strings.Join(vars, "\n") + "\nmembers_list_awk='" + serverScriptAwk(h.t, "members_list_awk") + "'\n" +
		serverScriptFuncs(h.t, "wg_members_text", "wg_members_group", "wg_members_write") + "wg_members_write\n"
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + h.bin + ":/usr/bin:/bin"}
	b, err := cmd.CombinedOutput()
	if err != nil {
		h.t.Fatalf("%v: %s", err, b)
	}
	c, _ := os.ReadFile(h.log)
	return string(b), string(c)
}

// The members list says which members have no preshared key, so on a head
// only root and the head's own account read it: root:GROUP 0640, GROUP the
// head account's, named by HEAD or by /etc/linuxmice/head.
func TestMembersListIsTheHeadsGroupOnly(t *testing.T) {
	h := newMembersHub(t)
	out, calls := h.run("HEAD=lmice")
	if !strings.Contains(out, "wrote=") || !strings.Contains(calls, "chown root:lmice ") || !strings.Contains(calls, "chmod 640 ") {
		t.Fatalf("HEAD=lmice: out %q, calls %q", out, calls)
	}
	list, err := os.ReadFile(filepath.Join(h.etc, "lmice0.members"))
	if err != nil || !strings.Contains(string(list), "Preshared = yes") || strings.Contains(string(list), testOtherPSK) || strings.Contains(string(list), testLaptopKey) {
		t.Fatalf("the list: %q %v", list, err)
	}

	// members add and the like run without HEAD: the head file names it.
	os.Remove(filepath.Join(h.etc, "lmice0.members"))
	os.WriteFile(filepath.Join(h.etc, "head"), []byte("lmice\n"), 0o644)
	if _, calls = h.run(); !strings.Contains(calls, "chown root:lmice ") || !strings.Contains(calls, "chmod 640 ") {
		t.Fatalf("from /etc/linuxmice/head: calls %q", calls)
	}

	// The same list with its rights is left as it is; with other rights (a
	// head's list from before, root:root 0644) it is written again.
	h.statSays = "640 root:lmice"
	if out, _ = h.run("HEAD=lmice"); strings.Contains(out, "wrote=") {
		t.Fatalf("a list as it should be was written again: %q", out)
	}
	h.statSays = "644 root:root"
	if out, calls = h.run("HEAD=lmice"); !strings.Contains(out, "wrote=") || !strings.Contains(calls, "chmod 640 ") {
		t.Fatalf("a 0644 list was left: out %q, calls %q", out, calls)
	}
}

// A hub with no head keeps the list as before, root:root 0644; a head name
// or group that is no plain name is not used.
func TestMembersListWithoutAHead(t *testing.T) {
	h := newMembersHub(t)
	if _, calls := h.run(); !strings.Contains(calls, "chown root:root ") || !strings.Contains(calls, "chmod 644 ") {
		t.Fatalf("no head: calls %q", calls)
	}
	for _, v := range []string{"HEAD='lm;ice'", "HEAD=root", "HEAD='$(id)'"} {
		if _, calls := h.run(v); !strings.Contains(calls, "chown root:root ") || !strings.Contains(calls, "chmod 644 ") {
			t.Errorf("%s: calls %q", v, calls)
		}
	}
	h.groupOfHead = "lm ice"
	if _, calls := h.run("HEAD=lmice"); !strings.Contains(calls, "chown root:root ") {
		t.Errorf("a group with a space was used: calls %q", calls)
	}
	h.groupOfHead = "root"
	if _, calls := h.run("HEAD=lmice"); !strings.Contains(calls, "chmod 644 ") {
		t.Errorf("root as the head's group: calls %q", calls)
	}
}
