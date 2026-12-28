package main

// lmice tools signing: a Mac keeps its permissions for lmice's programs
// across updates.
//
// macOS remembers a privacy grant (Documents, Screen Recording,
// Accessibility) against a program's designated requirement. A Go binary
// carries only the linker's ad-hoc signature, whose requirement is the
// cdhash of that one build ("a.out", cdhash H"..."), so every release is a
// stranger to macOS and it asks again; a background job even waits in
// open() for the answer (a daily update hung for seven hours on
// ~/Documents). Apps signed by their maker keep one identity across
// updates, so macOS asks once (other Mac apps do not ask for permission
// after every update). This gives lmice's programs on a Mac that:
// an identity made on the Mac itself (lean rule 6: the key never moves), in a
// keychain of its own so signing works over SSH and from launchd without the
// login keychain, trusted for code signing only, after one macOS password
// dialog on the Mac's screen (the platform's own consent; trust settings
// cannot be changed without it). Its sign script signs what it is given;
// `lmice tools install` runs it on every release it unpacks on a Mac
// (releases.rs), so each update keeps the requirement `identifier
// "com.linuxmice.NAME" and certificate leaf = H"..."`, and macOS asks once
// per program, not per build.

import (
	"cmp"
	"fmt"
	"io"
	"linuxmice/lmicego/internal/changes"
	"linuxmice/lmicego/internal/cli"
	"linuxmice/lmicego/internal/probe"
	"sort"
	"strings"
	"time"
)

// macSigningCommon: where the identity lives (the sign script and
// releases.rs's unpack script use the same paths).
const macSigningCommon = `set -u
[ "$(uname -s)" = Darwin ] || { echo "error=notmac"; exit 0; }
s="$HOME/.config/linuxmice/macos-signing"; kc="$HOME/Library/Keychains/lmice-signing.keychain-db"
ident() { [ -s "$s/identity" ] && [ -f "$kc" ] && cat "$s/identity"; }
# macOS lists an identity it does not trust too, marked CSSMERR_TP_NOT_TRUSTED:
# trusted means its line is there without that mark (when the mark was not
# read, the trust dialog was never shown and every release stayed ad hoc).
trusted() { fp=$(ident) && security find-identity -v -p codesigning "$kc" 2>/dev/null | grep "$fp" | grep -qv CSSMERR; }
tools() {
  for l in "$HOME"/.local/bin/*; do
    [ -L "$l" ] || continue
    t=$(readlink "$l")
    case "$t" in "$HOME"/.local/opt/*) ;; *) continue ;; esac
    case $(od -An -N4 -tx1 "$t" 2>/dev/null | tr -d ' \n') in cffaedfe|cafebabe) echo "$t" ;; esac
  done
}
`

// macSignScript is installed as macos-signing/sign: it signs each Mach-O
// file it is given with this Mac's lmice identity, through a copy renamed
// over the original (a running program keeps its old file).
const macSignScript = `#!/bin/sh
# Written by lmice tools signing (lmicego/macsigning.go): signs the Mach-O
# files given with this Mac's lmice identity, so macOS keeps their
# permissions across updates. lmice tools install runs it on every release.
s="$HOME/.config/linuxmice/macos-signing"; kc="$HOME/Library/Keychains/lmice-signing.keychain-db"
fp=$(cat "$s/identity" 2>/dev/null) || exit 0
if ! security find-identity -v -p codesigning "$kc" 2>/dev/null | grep "$fp" | grep -qv CSSMERR; then
  for f; do echo "unsigned=${f##*/}: lmice's signing identity is not trusted yet (lmice tools signing -y)"; done
  exit 0
fi
security unlock-keychain -p "$(cat "$s/password")" "$kc" >/dev/null 2>&1
# codesign finds an identity only in a keychain on the user's search list
# ("no identity found" with --keychain alone). The keychain is
# added once, after the ones there, which are read one per line and kept as
# they were (a copy of the list before is kept); if the login keychain is no
# longer listed afterwards, the list before is put back.
listed() { security list-keychains -d user | sed 's/^[[:space:]]*"//; s/"[[:space:]]*$//'; }
if ! listed | grep -qxF "$kc"; then
  listed > "$s/keychains.before"
  ( set --; while IFS= read -r k; do [ -n "$k" ] && set -- "$@" "$k"; done < "$s/keychains.before"
    security list-keychains -d user -s "$@" "$kc" )
  if grep -qxF "$HOME/Library/Keychains/login.keychain-db" "$s/keychains.before" && ! listed | grep -qxF "$HOME/Library/Keychains/login.keychain-db"; then
    ( set --; while IFS= read -r k; do [ -n "$k" ] && set -- "$@" "$k"; done < "$s/keychains.before"; security list-keychains -d user -s "$@" )
    for f; do echo "unsigned=${f##*/}: the keychain search list could not take lmice's keychain; left as it was"; done
    exit 0
  fi
fi
for f; do
  case $(od -An -N4 -tx1 "$f" 2>/dev/null | tr -d ' \n') in cffaedfe|cafebabe) ;; *) continue ;; esac
  n=${f##*/}
  if cp -p "$f" "$f.lmice-sign" && codesign --force --keychain "$kc" -s "$fp" -i "com.linuxmice.$n" "$f.lmice-sign" >/dev/null 2>"$s/sign.err" && mv -f "$f.lmice-sign" "$f"; then
    echo "signed=$n"
  else
    rm -f "$f.lmice-sign"; echo "unsigned=$n: $(head -1 "$s/sign.err")"
  fi
done
exit 0
`

// macSigningStep is the script for one step: status, make, trust or sign.
func macSigningStep(step string) string {
	body := map[string]string{
		"status": `fp=$(ident) || fp=""
echo "identity=${fp:-none}"
if [ -n "$fp" ] && trusted; then echo "trusted=yes"; else echo "trusted=no"; fi
[ -x "$s/sign" ] && echo "script=yes" || echo "script=no"
tools | while IFS= read -r t; do
  if codesign -dvv "$t" 2>&1 | grep -q '^Authority=lmice code signing'; then echo "tool=${t##*/} signed"; else echo "tool=${t##*/} unsigned"; fi
done
`,
		// The key is made here and stays in its own keychain, not
		// extractable; the keychain's random password is in a file only
		// this account reads, so signing needs no person.
		"make": `umask 077
mkdir -p "$s"
cat > "$s/sign.new" <<'SIGN'
` + macSignScript + `SIGN
chmod 700 "$s/sign.new" && mv -f "$s/sign.new" "$s/sign"
if ident >/dev/null; then echo "made=already"; exit 0; fi
t=$(mktemp -d "${TMPDIR:-/tmp}/lmice-sign.XXXXXX"); trap 'rm -rf "$t"' 0
name="lmice code signing ($(scutil --get LocalHostName 2>/dev/null || hostname -s))"
printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=%s\n[ext]\nbasicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,codeSigning\n' "$name" > "$t/c.cnf"
/usr/bin/openssl req -x509 -newkey rsa:3072 -nodes -keyout "$t/k.pem" -out "$t/c.pem" -days 3650 -config "$t/c.cnf" >/dev/null 2>&1 || { echo "error=openssl req failed"; exit 0; }
/usr/bin/openssl rand -hex 32 > "$s/password.new" && mv -f "$s/password.new" "$s/password"
P=$(cat "$s/password"); export P
/usr/bin/openssl pkcs12 -export -inkey "$t/k.pem" -in "$t/c.pem" -out "$t/id.p12" -passout env:P >/dev/null 2>&1 || { echo "error=openssl pkcs12 failed"; exit 0; }
[ -e "$kc" ] && mv "$kc" "$kc.bak-$(date +%Y%m%d-%H%M%S)"
security create-keychain -p "$P" "$kc" >/dev/null 2>&1 || { echo "error=security create-keychain failed"; exit 0; }
security set-keychain-settings "$kc" >/dev/null 2>&1
security unlock-keychain -p "$P" "$kc" >/dev/null 2>&1
security import "$t/id.p12" -k "$kc" -P "$P" -x -T /usr/bin/codesign >/dev/null 2>&1 || { echo "error=security import failed"; exit 0; }
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$P" "$kc" >/dev/null 2>&1 || { echo "error=security set-key-partition-list failed"; exit 0; }
cp "$t/c.pem" "$s/cert.pem"
/usr/bin/openssl x509 -in "$t/c.pem" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d : > "$s/identity"
echo "made=$(cat "$s/identity")"
`,
		// Trust settings change only with the person's consent: a one-shot
		// LaunchAgent in the signed-in session runs security, macOS shows
		// its password dialog on the Mac's screen, and this waits for it.
		"trust": `fp=$(ident) || { echo "error=no identity yet"; exit 0; }
if trusted; then echo "trusted=already"; exit 0; fi
u=$(id -u)
launchctl print "gui/$u" >/dev/null 2>&1 || { echo "trusted=nobody"; exit 0; }
p="$s/trust.plist"; : > "$s/trust.log"
cat > "$p" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.linuxmice.signing-trust</string>
<key>ProgramArguments</key><array><string>/usr/bin/security</string><string>add-trusted-cert</string><string>-r</string><string>trustRoot</string><string>-p</string><string>codeSign</string><string>-k</string><string>$kc</string><string>$s/cert.pem</string></array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>$s/trust.log</string>
<key>StandardErrorPath</key><string>$s/trust.log</string>
</dict></plist>
PLIST
launchctl bootout "gui/$u/com.linuxmice.signing-trust" 2>/dev/null
launchctl bootstrap "gui/$u" "$p" 2>/dev/null || { echo "error=launchctl bootstrap failed"; exit 0; }
i=0
while [ $i -lt 180 ]; do trusted && break; sleep 2; i=$((i+2)); done
launchctl bootout "gui/$u/com.linuxmice.signing-trust" 2>/dev/null
if trusted; then echo "trusted=yes"; else echo "trusted=no"; echo "said=$(tail -1 "$s/trust.log" | tr -d '\n')"; fi
`,
		"sign": `trusted || { echo "error=not trusted"; exit 0; }
tools | while IFS= read -r t; do
  if codesign -dvv "$t" 2>&1 | grep -q '^Authority=lmice code signing'; then echo "signed=${t##*/}"; else "$s/sign" "$t"; fi
done
`,
	}[step]
	return macSigningCommon + body
}

// macSigning is what a status run read.
type macSigning struct {
	Identity string            `json:"identity"`
	Trusted  bool              `json:"trusted"`
	Tools    map[string]string `json:"tools"`
}

func parseMacSigning(output string) macSigning {
	got := macSigning{Tools: map[string]string{}}
	for _, kv := range probe.TrimmedLinesWithBareKeys(output) {
		key, value := kv.Key, kv.Value
		switch key {
		case "identity":
			if value != "none" {
				got.Identity = value
			}
		case "trusted":
			got.Trusted = value == "yes"
		case "tool":
			name, state, _ := strings.Cut(value, " ")
			got.Tools[name] = state
		}
	}
	return got
}

func (m macSigning) unsigned() []string {
	var out []string
	for name, state := range m.Tools {
		if state != "signed" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// signingMachine is the Mac -d names (a variable: tests never read the
// fleet).
var signingMachine = oneMachine

// macSigningRun runs one step on the machine (a variable: tests answer).
var macSigningRun = func(m Machine, this, step string) (string, error) {
	timeout := 60 * time.Second
	if step == "trust" {
		timeout = 240 * time.Second
	}
	output, _, err := scriptOn(m, this, macSigningStep(step), "", timeout)
	return output, err
}

func runSigning(opts cli.Options, words []string, out io.Writer) (err error) {
	if len(words) > 0 {
		return cli.UsageError(fmt.Sprintf("lmice tools signing: unexpected %q (lmice tools signing [-d MAC] [-y|-n] [-o json])", words[0]))
	}
	this, m, err := signingMachine(opts)
	if err != nil {
		return err
	}
	read, err := macSigningRun(m, this, "status")
	if err != nil {
		return err
	}
	if lineValues(read)["error"] == "notmac" {
		return cli.UsageError(fmt.Sprintf("lmice tools signing is for a Mac; %s is not one (Linux and Windows remember no permission per build)", m.ID))
	}
	before := parseMacSigning(read)
	todo := before.unsigned()
	if before.Identity != "" && before.Trusted && len(todo) == 0 {
		if opts.JSON {
			return cli.WriteJSON(out, map[string]any{"device": m.ID, "identity": before.Identity, "trusted": true, "tools": before.Tools, "changed": false})
		}
		fmt.Fprintf(out, "%s: lmice's programs are signed with its own identity (%s); macOS keeps their permissions across updates\n", m.ID, before.Identity)
		return nil
	}
	steps := []string{}
	if before.Identity == "" {
		steps = append(steps, "make lmice's code-signing identity there (a key of its own in ~/Library/Keychains/lmice-signing.keychain-db, never leaving the Mac)")
	}
	if !before.Trusted {
		steps = append(steps, "ask macOS to trust it for code signing only: a password dialog on its screen, once (this waits up to 3 minutes for it)")
	}
	steps = append(steps, fmt.Sprintf("sign %s with it", cmp.Or(strings.Join(todo, ", "), "its programs")))
	question := fmt.Sprintf("On %s: %s, so macOS asks for a permission once per program instead of after every update?", m.ID, strings.Join(steps, "; "))
	if err := cli.Approve(opts, question); err != nil {
		return err
	}
	defer func() { changes.RecordApproved("tools.signing", question, err) }()
	made, err := macSigningRun(m, this, "make")
	if err != nil {
		return err
	}
	if e := lineValues(made)["error"]; e != "" {
		return fmt.Errorf("%s: %s; nothing was signed", m.ID, e)
	}
	identity := lineValues(made)["made"]
	if identity == "already" {
		identity = before.Identity
	}
	if !before.Trusted {
		fmt.Fprintf(out, "%s: macOS shows a password dialog on its screen now (security wants to change your certificate trust settings): enter the Mac's password there\n", m.ID)
		trust, err := macSigningRun(m, this, "trust")
		if err != nil {
			return err
		}
		values := lineValues(trust)
		switch {
		case values["error"] != "":
			return fmt.Errorf("%s: %s", m.ID, values["error"])
		case values["trusted"] == "nobody":
			return fmt.Errorf("%s: nobody is signed in there, so macOS cannot show its dialog: run this again while someone is (the identity is made; nothing was signed)", m.ID)
		case values["trusted"] == "no":
			return fmt.Errorf("%s: the dialog was not confirmed within 3 minutes (%s): run lmice tools signing -d %s -y again; nothing was signed", m.ID, cmp.Or(values["said"], "no answer"), m.ID)
		}
	}
	signed, err := macSigningRun(m, this, "sign")
	if err != nil {
		return err
	}
	var ok, failed []string
	for _, kv := range probe.TrimmedLinesWithBareKeys(signed) {
		key, value := kv.Key, kv.Value
		switch key {
		case "signed":
			ok = append(ok, value)
		case "unsigned":
			failed = append(failed, value)
		}
	}
	t := Tweak{
		Name:  "macos-code-signing",
		What:  fmt.Sprintf("lmice's own code-signing identity %s (a self-signed certificate made on the Mac, key not extractable, in ~/Library/Keychains/lmice-signing.keychain-db, its password in ~/.config/linuxmice/macos-signing/password), trusted for code signing only; lmice tools install signs every release it unpacks here with it (macos-signing/sign)", identity),
		Why:   "macOS remembers a permission (Documents, Screen Recording, Accessibility) per code signature; Go's ad-hoc signature is one build's, so it asked again after every update and a background job waited for the answer",
		Since: backupDate(),
		Paths: []string{"~/Library/Keychains/lmice-signing.keychain-db", "~/.config/linuxmice/macos-signing"},
		Undo:  "security remove-trusted-cert ~/.config/linuxmice/macos-signing/cert.pem; move the keychain and the folder aside; programs keep working with the signature they have, and the next install signs ad hoc again",
	}
	saved := saveTweak(m.ID, t, "lmice tools signing", true)
	if opts.JSON {
		return cli.WriteJSON(out, map[string]any{"device": m.ID, "identity": identity, "trusted": true, "signed": ok, "failed": failed, "tweak": t.Name, "recorded": saved, "changed": true})
	}
	fmt.Fprintf(out, "%s: lmice's identity %s is trusted for code signing; signed: %s", m.ID, identity, cmp.Or(strings.Join(ok, ", "), "none"))
	if len(failed) > 0 {
		fmt.Fprintf(out, "; not signed: %s", strings.Join(failed, "; "))
	}
	fmt.Fprintf(out, "\nmacOS asks once more for each permission (the new signature), then not after updates; tweak %s %s\n", t.Name, saved)
	return nil
}
