//go:build !windows

package lmiceroot

// The snapshot's read of each WireGuard file (ADR 0123 part a), for lmice
// server members' read-only callers: lmice intrusion naming a login from
// the fleet's WireGuard network (Attention every run, the GUI every hour)
// and lmice ports kex. Each such read asked sudo 18 commands before
// (server-setup.sh's wg_facts and ufw_facts): about 3,000 a day on a
// server, the most of any lmice read.
//
// No key leaves: of a file its lines without a PrivateKey or PresharedKey
// (a removed member's commented-out one included), of wg the public key
// and the dump's columns without the preshared key.

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// WireGuardConfsFile is the read, one fact a line, "IFACE KEY=VALUE", the
// lines server-setup.sh's wg_facts prints as root for a file in
// /etc/wireguard: wg_file, wg_secret, wg_conf, wg_psk, wg_sum, wg_pub,
// wg_live and wg_rules. A file whose name is no interface name is left out.
const WireGuardConfsFile = "wireguard-confs"

// takeWireGuardConfs reads it now. A wg that fails is an error, so the file
// goes and its readers ask sudo -n as before.
func takeWireGuardConfs(ctx context.Context) (string, error) {
	var b strings.Builder
	confs, _ := filepath.Glob(filepath.Join(wireguardDir, "*.conf"))
	sort.Strings(confs)
	wg := program("wg") != ""
	for _, c := range confs {
		name := strings.TrimSuffix(filepath.Base(c), ".conf")
		if !plainWord(name, 15) {
			continue
		}
		raw, err := os.ReadFile(c)
		if err != nil {
			return "", err
		}
		say := func(key, value string) { fmt.Fprintf(&b, "%s %s=%s\n", name, key, value) }
		say("wg_file", "yes")
		text := fileLines(string(raw))
		for _, l := range text {
			if keyWord(strings.TrimLeft(l, " \t\r\v\f"), "privatekey") {
				say("wg_secret", "yes")
				break
			}
		}
		for _, l := range text {
			if !holdsKey(l) {
				say("wg_conf", l)
			}
		}
		for _, k := range presharedPeers(text) {
			say("wg_psk", k)
		}
		sum := sha256.Sum256(raw)
		say("wg_sum", hex.EncodeToString(sum[:]))
		if wg {
			if _, err := os.Stat(filepath.Join(sysClassNet, name)); err == nil {
				pub, err := wgRead(ctx, name, "public-key")
				if err != nil {
					return "", err
				}
				say("wg_pub", strings.TrimRight(pub, "\n"))
				dump, err := wgRead(ctx, name, "dump")
				if err != nil {
					return "", err
				}
				// The first line is the interface's own, with its private
				// key; each peer's second column is its preshared key.
				for i, l := range strings.Split(strings.TrimSuffix(dump, "\n"), "\n") {
					if i == 0 {
						continue
					}
					f := append(strings.Split(l, "\t"), make([]string, 7)...)
					say("wg_live", strings.Join([]string{f[0], f[2], f[3], f[4], f[5], f[6]}, "|"))
				}
			} else if key, err := os.ReadFile(filepath.Join(wireguardDir, name+".key")); err == nil && len(key) > 0 {
				say("wg_pub", wgPublicKey(key))
			}
		}
		if info, err := os.Stat(filepath.Join(wireguardDir, name+".rules")); err == nil && info.Mode().IsRegular() {
			rules, err := os.ReadFile(filepath.Join(wireguardDir, name+".rules"))
			if err != nil {
				return "", err
			}
			for _, l := range fileLines(string(rules)) {
				say("wg_rules", l)
			}
		}
	}
	return b.String(), nil
}

// wgRead is `wg show IFACE WHAT`.
func wgRead(ctx context.Context, iface, what string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := snapshotRead(ctx, []string{"wg", "show", iface, what})
	if err != nil {
		return "", fmt.Errorf("wg show %s %s: %v", iface, what, err)
	}
	return string(out), nil
}

// fileLines are a file's lines as grep and sed see them: the last one
// without its newline too, none after a final newline.
func fileLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// keyWord: line l (its leading blanks gone) starts with word, case aside.
func keyWord(l, word string) bool {
	return len(l) >= len(word) && strings.EqualFold(l[:len(word)], word)
}

// holdsKey: the line is a PrivateKey or PresharedKey line, also as a
// removed member's comment ("# removed DATE: PresharedKey = ...").
func holdsKey(l string) bool {
	l = strings.TrimLeft(l, " \t\r\v\f")
	if rest, ok := strings.CutPrefix(l, "# removed "); ok {
		if _, after, ok := strings.Cut(rest, ": "); ok {
			l = strings.TrimLeft(after, " \t\r\v\f")
		}
	}
	return keyWord(l, "privatekey") || keyWord(l, "presharedkey")
}

// assigns: l is "WORD = ..." for word, case aside.
func assigns(l, word string) bool {
	if !keyWord(l, word) {
		return false
	}
	return strings.HasPrefix(strings.TrimLeft(l[len(word):], " \t"), "=")
}

// presharedPeers are the public keys of the peers with a PresharedKey, as
// server-setup.sh's psk_list_awk prints them.
func presharedPeers(text []string) []string {
	var out []string
	k, p := "", false
	flush := func() {
		if k != "" && p {
			out = append(out, k)
		}
		k, p = "", false
	}
	for _, l := range text {
		l = strings.TrimRight(strings.TrimLeft(l, " \t"), " \t\r")
		switch {
		case strings.HasPrefix(l, "["):
			flush()
		case assigns(l, "publickey"):
			_, v, _ := strings.Cut(l, "=")
			k = strings.TrimLeft(v, " \t")
		case assigns(l, "presharedkey"):
			p = true
		}
	}
	flush()
	return out
}

// wgPublicKey is `wg pubkey` of a private key file's text, "" for one that
// is not a key.
func wgPublicKey(key []byte) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(key)))
	if err != nil || len(raw) != 32 {
		return ""
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}
