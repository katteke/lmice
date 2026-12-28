//go:build !windows

package lmiceroot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A hub's made-up file: a member, a member with a preshared key, a removed
// member whose commented-out preshared key stays in the file, CRLF and
// blank lines, and no newline at the end.
const hubConf = "[Interface]\n# lmice server setup, 2026-11-17\nAddress = 10.78.0.1/24\nListenPort = 51820\n  privatekey=SECRETPRIVATEKEYhub=\nPostUp = wg set %i private-key /etc/wireguard/%i.key\n\n" +
	"# laptop (admin, lmice server members add, 2026-11-18)\n[Peer]\nPublicKey = cGVlcmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\nAllowedIPs = 10.78.0.2/32\r\n\n" +
	"# phone (person, lmice server members add, 2026-11-19)\n[Peer]\nPublicKey=cGVlcmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=\n\tPresharedKey = SECRETPSKphone=\nAllowedIPs = 10.78.0.3/32\n\n" +
	"# removed 2026-11-20: # old (person, lmice server members add, 2026-11-10)\n# removed 2026-11-20: [Peer]\n# removed 2026-11-20: PublicKey = b2xkb2xkb2xkb2xkb2xkb2xkb2xkb2xkb2xkb2xkb2w=\n# removed 2026-11-20: PresharedKey = SECRETPSKold=\n# removed 2026-11-20: AllowedIPs = 10.78.0.4/32"

// wg show lmice0 dump, recorded: the interface's line (its private key
// first), then each peer's (its preshared key second).
const hubDump = "SECRETPRIVATEKEYhub=\taHViaHViaHViaHViaHViaHViaHViaHViaHViaHViaHU=\t51820\toff\n" +
	"cGVlcmFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=\t(none)\t198.51.100.7:40000\t10.78.0.2/32\t1765000000\t1000\t2000\toff\n" +
	"cGVlcmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=\tSECRETPSKphone=\t(none)\t10.78.0.3/32\t0\t0\t0\t25\n"

// The snapshot's lines for a WireGuard file are the lines server-setup.sh's
// wg_facts prints as root for it (its own grep, awk, sed and sha256sum run
// here on the same file, and its awk on the same dump), with an interface's
// name before each; a removed member's commented-out preshared key is the
// one line it does not copy, and no key is in it. A link that is down
// gives the public half of its key file; a file whose name is no interface
// name is left out; a wg that fails leaves no file.
func TestTheSnapshotTakesEachWireGuardFileAsTheHubReadPrintsIt(t *testing.T) {
	for _, p := range []string{"grep", "awk", "sed", "sha256sum", "cut", "tail"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs " + p)
		}
	}
	oldDir, oldNet, oldRead := wireguardDir, sysClassNet, snapshotRead
	t.Cleanup(func() { wireguardDir, sysClassNet, snapshotRead = oldDir, oldNet, oldRead })
	wireguardDir, sysClassNet = t.TempDir(), t.TempDir()
	standInWG(t)
	c := filepath.Join(wireguardDir, "lmice0.conf")
	os.WriteFile(c, []byte(hubConf), 0o600)
	os.WriteFile(filepath.Join(wireguardDir, "lmice0.rules"), []byte("*filter\n:lmice-forward - [0:0]\nCOMMIT\n"), 0o600)
	// A second network that is down: its key file's public half.
	os.WriteFile(filepath.Join(wireguardDir, "office.conf"), []byte("[Interface]\nListenPort = 51821\n"), 0o600)
	os.WriteFile(filepath.Join(wireguardDir, "office.key"), []byte("XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=\n"), 0o600)
	os.WriteFile(filepath.Join(wireguardDir, "not an interface.conf"), []byte("[Interface]\nPrivateKey = SECRETother=\n"), 0o600)
	os.MkdirAll(filepath.Join(sysClassNet, "lmice0"), 0o755)
	var asked []string
	snapshotRead = func(_ context.Context, argv []string) ([]byte, error) {
		asked = append(asked, strings.Join(argv, " "))
		switch strings.Join(argv, " ") {
		case "wg show lmice0 public-key":
			return []byte("aHViaHViaHViaHViaHViaHViaHViaHViaHViaHViaHU=\n"), nil
		case "wg show lmice0 dump":
			return []byte(hubDump), nil
		}
		return nil, errors.New("not a read of this test: " + strings.Join(argv, " "))
	}
	text, err := takeWireGuardConfs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "SECRET") {
		t.Fatalf("a key left:\n%s", text)
	}
	if strings.Join(asked, ",") != "wg show lmice0 public-key,wg show lmice0 dump" {
		t.Fatalf("asked %q", asked)
	}

	// server-setup.sh's own commands for lmice0, run here as this account.
	script, err := os.ReadFile("../server-setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	awk := regexp.MustCompile(`(?s)\npsk_list_awk='(.*?)'\n`).FindSubmatch(script)
	if awk == nil {
		t.Fatal("server-setup.sh has no psk_list_awk")
	}
	dump := filepath.Join(t.TempDir(), "dump")
	os.WriteFile(dump, []byte(hubDump), 0o600)
	sh := `c=$1
echo "wg_file=yes"
grep -qiE '^[[:space:]]*PrivateKey' "$c" && echo "wg_secret=yes"
grep -viE '^[[:space:]]*(PrivateKey|PresharedKey)' "$c" | sed 's/^/wg_conf=/'
awk "$psk_list_awk" "$c" | sed 's/^/wg_psk=/'
echo "wg_sum=$(sha256sum "$c" | cut -d' ' -f1)"
echo "wg_pub=aHViaHViaHViaHViaHViaHViaHViaHViaHViaHViaHU="
tail -n +2 "$2" | awk -F '\t' '{ print "wg_live=" $1 "|" $3 "|" $4 "|" $5 "|" $6 "|" $7 }'
sed 's/^/wg_rules=/' "$3"
`
	cmd := exec.Command("sh", "-c", sh, "sh", c, dump, filepath.Join(wireguardDir, "lmice0.rules"))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "psk_list_awk=" + string(awk[1])}
	live, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range strings.Split(strings.TrimSuffix(string(live), "\n"), "\n") {
		// The one line the snapshot does not copy.
		if l == "wg_conf=# removed 2026-11-20: PresharedKey = SECRETPSKold=" {
			continue
		}
		want = append(want, "lmice0 "+l)
	}
	want = append(want,
		"office wg_file=yes",
		"office wg_conf=[Interface]",
		"office wg_conf=ListenPort = 51821",
		fmt.Sprintf("office wg_sum=%x", sha256.Sum256([]byte("[Interface]\nListenPort = 51821\n"))),
		// wg pubkey of the key file (RFC 7748's test vector, Bob's).
		"office wg_pub=3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=")
	got := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	snapshotRead = func(context.Context, []string) ([]byte, error) { return nil, errors.New("Operation not permitted") }
	if _, err := takeWireGuardConfs(context.Background()); err == nil {
		t.Fatal("a wg that fails must not leave a file its readers trust")
	}
}
