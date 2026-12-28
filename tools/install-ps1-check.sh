#!/bin/sh
# install.ps1 (lmice.exe on Windows, natively) inside the PowerShell 7.4
# image, run by tools/install-sh-test.sh when that image is on this machine.
# Not Windows: it shows the script's own logic against sites micedale serves
# (download, checksum, the minisign check with a real minisign where the
# host's is mounted, tar, the folders, the version check, the join and
# standalone endings, the products beside lmice, refusals, Constrained
# Language Mode), with stand-ins
# for what only Windows has: Get-NetIPAddress (the tailnet address),
# Start-Process -Verb RunAs (UAC: it records the steps' .ps1 file and answers
# as windows-ssh.ps1 does; without -Verb it is the real Start-Process),
# ssh-keygen.exe and ssh.exe (the image's OpenSSH client under Windows'
# names) and lmice.exe (a shell script that answers --version and health). Windows PowerShell 5.1, UAC, Windows' OpenSSH
# server, tar.exe, the user's PATH in the registry and the real lmice.exe
# are not tested here. Then lmice.exe's space reader (space-windows.ps1), in
# both modes, on a made-up profile.
#
#   install-ps1-check.sh SITES MICEDALE [STANDIN CODE TAKEN]   (inside the container, as root)
#
# SITES holds good/ (signed with the test key, with fleet.pub), swapped/ (an
# archive that does not match its checksum) and real/ (install.ps1 with
# lmice's release key, the build signed with the test key); each is served
# by its own micedale. With STANDIN and CODE, join/ (good's build, its
# install.ps1 built for port 7351) is served by a micedale on 7350 holding
# the join code CODE, behind the stand-in for POST /install/join on 7351
# (tools/install-sh-test.sh builds it; it answers TAKEN as micedale answers
# a fleet device's name), and the join code's line is checked.
set -u
sites=$1 micedale=$2 standin=${3:-} join_code=${4:-} taken_code=${5:-}
line() { printf '%s|%s|%s\n' "$1" "$2" "$3"; }
port=7347
for s in good swapped real; do
    # Each its own home: micedale makes its state there when it starts.
    mkdir -p /tmp/home-$s
    HOME=/tmp/home-$s MICEDALE_INSTALL_DIR=$sites/$s MICEDALE_LISTEN=127.0.0.1:$port "$micedale" serve >/tmp/micedale-$s.log 2>&1 &
    port=$((port + 1))
done
joining=
if [ -n "$standin" ] && [ -x "$standin" ] && [ -d "$sites/join" ] && [ -n "$join_code" ]; then
    joining=yes
    mkdir -p /tmp/home-join/.local/state/linuxmice/join-codes
    printf '{"code":"%s","created":"%s","expires":"%s"}\n' "$join_code" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ)" >"/tmp/home-join/.local/state/linuxmice/join-codes/$join_code.json"
    HOME=/tmp/home-join MICEDALE_INSTALL_DIR=$sites/join MICEDALE_LISTEN=127.0.0.1:7350 "$micedale" serve >/tmp/micedale-join.log 2>&1 &
    "$standin" 127.0.0.1:7351 http://127.0.0.1:7350 "$join_code" "$(head -n 1 "$sites/join/fleet.pub")" /tmp/asks.jsonl winlaptop-1 "$taken_code" >/tmp/standin.log 2>&1 &
fi
sleep 1

mkdir -p /fake
# minisign: the host's, through the host's own loader (its C library is
# newer than this image's), when it is mounted.
have_minisign=
if [ -x /hostbin/minisign ]; then
    printf '#!/bin/sh\nexec /hostlib/ld-linux-x86-64.so.2 --library-path /hostlib /hostbin/minisign "$@"\n' >/fake/minisign-real
    chmod 755 /fake/minisign-real
    /fake/minisign-real -v >/dev/null 2>&1 && have_minisign=yes
fi

# The stand-ins for Windows, as PowerShell functions (a function wins over
# a cmdlet of the same name), and the person's environment.
cat >/tmp/stand-ins.ps1 <<'PS'
$env:TEMP = '/tmp'
$env:LOCALAPPDATA = '/tmp/lad'
$env:ProgramData = '/tmp/pd'
# Windows always sets SystemRoot; install.ps1 looks for its own tar.exe
# there, and takes the image's tar when it is not.
$env:SystemRoot = '/tmp/windows'
$env:PROCESSOR_ARCHITECTURE = 'AMD64'
$env:COMPUTERNAME = 'WINLAPTOP'
$env:USERNAME = 'alex'
function Get-NetIPAddress {
  foreach ($a in @(Get-Content /tmp/addresses -ErrorAction SilentlyContinue)) { [pscustomobject]@{ IPAddress = $a } }
}
function Start-Process {
  [CmdletBinding()]
  param($FilePath, $Verb, [switch]$Wait, [switch]$PassThru, $WindowStyle, $ArgumentList, [switch]$NoNewWindow, $RedirectStandardOutput, $RedirectStandardError)
  if ($Verb -ne 'RunAs') {
    # Not an administrator step: the real one (the reach ending's ssh-keygen,
    # and its check whether the key has a passphrase, read by its exit code).
    "$FilePath|$ArgumentList" | Set-Content /tmp/keygen.call
    $more = @{}
    if ($RedirectStandardOutput) { $more.RedirectStandardOutput = $RedirectStandardOutput }
    if ($RedirectStandardError) { $more.RedirectStandardError = $RedirectStandardError }
    $p = Microsoft.PowerShell.Management\Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -NoNewWindow -Wait -PassThru @more
    if ($PassThru) { $p }
    return
  }
  "$FilePath|$Verb|$PassThru|$($ArgumentList[0..4] -join ' ')" | Set-Content /tmp/uac.call
  if (Test-Path /tmp/uac.declined) { throw 'The operation was canceled by the user.' }
  "$($ArgumentList[-1])".Trim('"') | Set-Content /tmp/uac.file
  New-Item -ItemType Directory -Force (Join-Path $env:ProgramData 'LinuxMice') | Out-Null
  'ok=alex' | Set-Content (Join-Path $env:ProgramData 'LinuxMice/ssh-setup.txt')
  # The administrator step's own process, which the line waits for while it
  # shows the step's progress.
  if ($PassThru) { Microsoft.PowerShell.Management\Start-Process -FilePath sleep -ArgumentList 1 -PassThru }
}
PS
# ps MODE PORT [PRE]: the one line, in full or Constrained Language Mode.
ps() {
    mode=$1 at=$2 pre=${3:-}
    lang=
    [ "$mode" = constrained ] && lang='$ExecutionContext.SessionState.LanguageMode = "ConstrainedLanguage"; '
    # Windows always sets USERPROFILE, the profile folder lmice.exe reads.
    USERPROFILE=$HOME PATH=/fake:$PATH pwsh -NoProfile -NonInteractive -Command ". /tmp/stand-ins.ps1; $pre $lang irm http://127.0.0.1:$at/install/install.ps1 | iex" 2>&1
}
# psurl MODE URL [PRE]: a line by its whole address (a join code's).
psurl() {
    mode=$1 url=$2 pre=${3:-}
    lang=
    [ "$mode" = constrained ] && lang='$ExecutionContext.SessionState.LanguageMode = "ConstrainedLanguage"; '
    USERPROFILE=$HOME PATH=/fake:$PATH pwsh -NoProfile -NonInteractive -Command ". /tmp/stand-ins.ps1; $pre $lang irm $url | iex" 2>&1
}
reset() {
    rm -rf /tmp/lad /tmp/pd /tmp/uac.* /tmp/keygen.call /tmp/addresses /fake/minisign "$HOME/.config/linuxmice" "$HOME/.local/state/linuxmice"
    printf '192.168.1.5\n100.101.102.103\n' >/tmp/addresses
    # Windows' OpenSSH client, under its Windows names.
    printf '#!/bin/sh\nexec ssh-keygen "$@"\n' >/fake/ssh-keygen.exe
    printf '#!/bin/sh\nexec ssh "$@"\n' >/fake/ssh.exe
    chmod 755 /fake/ssh-keygen.exe /fake/ssh.exe
}
reach_key=$HOME/.local/state/linuxmice/fleet/id_ed25519
installed() { [ -x /tmp/lad/lmice/lmice.exe ] && [ -n "$(ls /tmp/lad/lmice/versions 2>/dev/null)" ]; }
# The administrator step's file, as the install line wrote it.
step() { cat "$(cat /tmp/uac.file)"; }

reset
out=$(ps full 7347)
# What the person sees, kept in the run's pwsh.stderr.
printf '%s\n' "--- the join run" "$out" >&2
if installed && [ ! -e /tmp/lad/lmice/widget.exe ] && [ -f /tmp/lad/lmice/share/linuxmice/components/exampleviewer.toml ] && printf '%s' "$out" | grep -q "Signature and checksum checked (lmice's release key, by this PowerShell)" &&
    printf '%s' "$out" | grep -q 'stand-in lmice health' && printf '%s' "$out" | grep -q 'lmice fleet join winlaptop --target alex@100.101.102.103 -y' &&
    grep -q '^powershell.exe|RunAs|True|-NoProfile -NonInteractive -ExecutionPolicy Bypass -File' /tmp/uac.call &&
    step | grep -q "foreach (\$k in @('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRlc3R0ZXN0dGVzdHRlc3R0ZXN0dGVzdHRlc3R0ZXN0 linuxmice-fleet@device'))" &&
    step | grep -q "100.64.0.0/10"; then
    line PASS "ps1 join" "installed in LOCALAPPDATA\\lmice with the components beside it, its signature checked by the script's own PowerShell, health ran, the SSH steps went as a .ps1 file run with -File by one administrator PowerShell, with fleet.pub's key, the join command printed"
else line FAIL "ps1 join" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi

before=$(find /tmp/lad -printf '%p %s %T@\n' | sort)
out=$(ps full 7347)
after=$(find /tmp/lad -printf '%p %s %T@\n' | sort)
if [ "$before" = "$after" ] && printf '%s' "$out" | grep -q 'is already installed here (windows-x86_64); nothing changed' && printf '%s' "$out" | grep -q 'lmice fleet join winlaptop'; then
    line PASS "ps1 second run" "nothing changed ($(printf '%s\n' "$after" | wc -l) entries the same); the join steps run again and change nothing"
else line FAIL "ps1 second run" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

# A join code's line (lmice fleet code): micedale serves install.ps1 with the
# code written in; after the SSH steps the PC asks the GUI it came from to
# join (the stand-in answers as micedale does for an ask it takes) instead of
# printing the command for the controller.
if [ -n "$joining" ]; then
    reset; : >/tmp/asks.jsonl
    out=$(psurl full "http://127.0.0.1:7351/install/join/$join_code.ps1")
    printf '%s\n' "--- the join code run" "$out" >&2
    want="{\"code\":\"$join_code\",\"os\":\"windows\",\"user\":\"alex\"}"
    if installed && [ -e /tmp/uac.call ] && [ "$(tail -n 1 /tmp/asks.jsonl)" = "$want" ] && printf '%s' "$out" | grep -q 'Asked to join as winlaptop-1' &&
        printf '%s' "$out" | grep -q 'lmice fleet asked let-in winlaptop-1 -y' && ! printf '%s' "$out" | grep -q 'lmice fleet join winlaptop --target'; then
        line PASS "ps1 join code" "the line micedale served with its code: installed, the SSH steps with fleet.pub's key, then asked once (windows, alex) with the code; the GUI's name for it (winlaptop-1) printed"
    else line FAIL "ps1 join code" "ask $(tail -n 1 /tmp/asks.jsonl): $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi

    reset
    out=$(ps full 7351 "\$env:LMICE_JOIN = \"$taken_code\";")
    if installed && printf '%s' "$out" | grep -q "homeserver is a fleet device's name already" && ! printf '%s' "$out" | grep -q 'Asked to join as'; then
        line PASS "ps1 join, fleet name" "the GUI's words shown (its 409), no ask"
    else line FAIL "ps1 join, fleet name" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

    reset
    out=$(ps full 7347 '$env:LMICE_JOIN = "ZZZZ-ZZZZ";')
    if installed && [ -e /tmp/uac.call ] && printf '%s' "$out" | grep -q 'did not take the ask' && ! printf '%s' "$out" | grep -q 'Asked to join as'; then
        line PASS "ps1 join refused" "micedale refused an unknown code (its 403), said so"
    else line FAIL "ps1 join refused" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

    reset
    out=$(ps full 7347 '$env:LMICE_JOIN = "nope";')
    if ! installed && printf '%s' "$out" | grep -q 'not a join code'; then
        line PASS "ps1 join bad code" "refused before anything was installed"
    else line FAIL "ps1 join bad code" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi
fi

# The products beside lmice ($env:LMICE_WITH): widget, with a Windows build,
# beside lmice.exe; gadget, with a Linux build only, skipped with one line;
# nope, not on the site, the same. Again: nothing changed.
reset
out=$(ps full 7347 '$env:LMICE_STANDALONE = "1"; $env:LMICE_WITH = "widget,gadget,nope";')
printf '%s\n' "--- the product run" "$out" >&2
if installed && [ -x /tmp/lad/lmice/widget.exe ] && [ -n "$(ls /tmp/lad/lmice/products/widget 2>/dev/null)" ] && printf '%s' "$out" | grep -q 'Installed: widget ' &&
    printf '%s' "$out" | grep -q 'gadget has no build for windows-x86_64, only for: linux-x86_64; skipped' &&
    printf '%s' "$out" | grep -q 'nope is not offered on this install site (it offers: widget, gadget, odd); skipped'; then
    line PASS "ps1 product" "widget installed beside lmice.exe, gadget (no Windows build) and nope (not on the site) skipped with a line each"
else line FAIL "ps1 product" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi

before=$(find /tmp/lad -printf '%p %s %T@\n' | sort)
out=$(ps full 7347 '$env:LMICE_STANDALONE = "1"; $env:LMICE_WITH = "widget";')
after=$(find /tmp/lad -printf '%p %s %T@\n' | sort)
if [ "$before" = "$after" ] && printf '%s' "$out" | grep -q 'widget [^ ]* is already installed here (windows-x86_64); nothing changed'; then
    line PASS "ps1 product again" "nothing changed"
else line FAIL "ps1 product again" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

# Constrained Language Mode cannot check a signature in PowerShell: with
# minisign.exe it installs, without it nothing is installed.
if [ -n "$have_minisign" ]; then
    reset; ln -s /fake/minisign-real /fake/minisign
    out=$(ps constrained 7347 '$env:LMICE_STANDALONE = "1"; $env:LMICE_WITH = "widget";')
    if installed && [ -x /tmp/lad/lmice/widget.exe ]; then
        line PASS "ps1 product constrained" "a product installs in Constrained Language Mode too, minisign checking"
    else line FAIL "ps1 product constrained" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
fi
reset
out=$(ps constrained 7347 '$env:LMICE_STANDALONE = "1";')
if ! installed && printf '%s' "$out" | grep -q 'could not be checked on this PC' && printf '%s' "$out" | grep -q 'nothing was installed'; then
    line PASS "ps1 constrained unchecked" "no checker in Constrained Language Mode: refused, nothing installed"
else line FAIL "ps1 constrained unchecked" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

if [ -n "$have_minisign" ]; then
    # odd is signed with another key: refused, lmice stays, the line goes on.
    reset; ln -s /fake/minisign-real /fake/minisign
    out=$(ps full 7347 '$env:LMICE_STANDALONE = "1"; $env:LMICE_WITH = "odd,widget";')
    if installed && [ ! -e /tmp/lad/lmice/odd.exe ] && [ -x /tmp/lad/lmice/widget.exe ] && printf '%s' "$out" | grep -q "odd was not installed (lmice is)" &&
        printf '%s' "$out" | grep -q 'lmice is installed; not installed: odd' && printf '%s' "$out" | grep -q 'lmice fleet standalone'; then
        line PASS "ps1 product other key" "odd refused by minisign, widget and lmice installed, the line went on"
    else line FAIL "ps1 product other key" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
fi

if [ -n "$have_minisign" ]; then
    reset; ln -s /fake/minisign-real /fake/minisign
    out=$(ps full 7347)
    if installed && printf '%s' "$out" | grep -q "Signature and checksum checked (lmice's release key"; then
        line PASS "ps1 minisign" "the signature checked with a real minisign"
    else line FAIL "ps1 minisign" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi
else
    line SKIP "ps1 minisign" "no host minisign mounted"
fi
# The script as published (the real release key), no minisign: its own
# PowerShell check refuses the test build.
reset
out=$(ps full 7349)
if ! installed && printf '%s' "$out" | grep -q "is not lmice's release key's (signed with another key" && printf '%s' "$out" | grep -q 'nothing was installed'; then
    line PASS "ps1 real key" "the script as published refuses the test build in its own PowerShell"
else line FAIL "ps1 real key" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

reset
out=$(ps full 7348)
if ! installed && printf '%s' "$out" | grep -q 'does not match its checksum; nothing was installed'; then
    line PASS "ps1 swapped" "refused, nothing installed"
else line FAIL "ps1 swapped" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

reset
out=$(ps full 7347 '$env:LMICE_STANDALONE = "1";')
if installed && [ ! -e /tmp/uac.call ] && printf '%s' "$out" | grep -q 'lmice fleet standalone --local -y'; then
    line PASS "ps1 standalone" "installed, no administrator step, the standalone command printed"
else line FAIL "ps1 standalone" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

# The reach ending: this PC reaches the fleet one way. No administrator
# step, a key made here with ssh-keygen and no passphrase, the reach list
# and the host keys written, the one command for the fleet printed.
reset
out=$(ps full 7347 '$env:LMICE_REACH = "1";')
printf '%s\n' "--- the reach run" "$out" "--- reach.toml" "$(cat "$HOME/.config/linuxmice/reach.toml" 2>&1)" >&2
pub=$(cat "$reach_key.pub" 2>/dev/null)
if installed && [ ! -e /tmp/uac.call ] && [ -n "$pub" ] && ssh-keygen -y -P '' -f "$reach_key" >/dev/null 2>&1 &&
    printf '%s' "$out" | grep -qF "lmice fleet reach winlaptop --key '$pub' --from 100.101.102.103 -y" &&
    printf '%s' "$pub" | grep -q '^ssh-ed25519 [A-Za-z0-9+/]* lmice-reach@winlaptop$' &&
    grep -qx 'name = "homeserver"' "$HOME/.config/linuxmice/reach.toml" && grep -qx 'ssh = "alex@100.64.0.1"' "$HOME/.config/linuxmice/reach.toml" &&
    grep -qx 'homeserver ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILvIPru4suMX6dVw0PP+yD3q5g2kLjtfmV8csLmGd00N' "$HOME/.local/state/linuxmice/fleet/known_hosts"; then
    line PASS "ps1 reach" "installed, no administrator step, a key without passphrase made with ssh-keygen, reach.toml and known_hosts written, the fleet reach command printed"
else line FAIL "ps1 reach" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi

first=$(ssh-keygen -lf "$reach_key.pub" 2>/dev/null)
out=$(ps full 7347 '$env:LMICE_REACH = "1";')
if [ -n "$first" ] && [ "$first" = "$(ssh-keygen -lf "$reach_key.pub" 2>/dev/null)" ] && printf '%s' "$out" | grep -q 'lmice fleet reach winlaptop'; then
    line PASS "ps1 reach again" "the same key kept, the command printed again"
else line FAIL "ps1 reach again" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

reset
out=$(ps constrained 7347 '$env:LMICE_REACH = "1";')
if installed && [ ! -e /tmp/uac.call ] && [ -s "$reach_key" ] && printf '%s' "$out" | grep -q 'lmice fleet reach winlaptop --key'; then
    line PASS "ps1 reach constrained" "the reach ending works in Constrained Language Mode"
else line FAIL "ps1 reach constrained" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi

reset; rm -f /fake/ssh-keygen.exe
out=$(ps full 7347 '$env:LMICE_REACH = "1";')
if installed && [ ! -e "$reach_key" ] && printf '%s' "$out" | grep -q "OpenSSH client (ssh.exe and ssh-keygen.exe) is not on this PC"; then
    line PASS "ps1 reach no OpenSSH" "says which Windows feature to add; no key, nothing else changed"
else line FAIL "ps1 reach no OpenSSH" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

reset; printf '192.168.1.5\n' >/tmp/addresses
out=$(ps full 7347 '$env:LMICE_REACH = "1";')
if installed && [ ! -e "$reach_key" ] && printf '%s' "$out" | grep -q 'this PC is not on the tailnet'; then
    line PASS "ps1 reach off tailnet" "refused clearly before making a key"
else line FAIL "ps1 reach off tailnet" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

# A PC an organisation manages (LMICE_MANAGED stands in for its Intune
# enrollment) gets lmice like any other: said, and joined as usual.
reset
out=$(ps full 7347 '$env:LMICE_MANAGED = "1";')
if installed && [ -e /tmp/uac.call ] && printf '%s' "$out" | grep -q 'lmice works alongside it' && printf '%s' "$out" | grep -q 'lmice fleet join winlaptop --target'; then
    line PASS "ps1 managed PC" "installed, said to work alongside the organisation's management, joined as any PC"
else line FAIL "ps1 managed PC" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-200)"; fi

reset; printf '192.168.1.5\n' >/tmp/addresses
out=$(ps full 7347)
if installed && [ ! -e /tmp/uac.call ] && printf '%s' "$out" | grep -q 'this PC is not on the tailnet'; then
    line PASS "ps1 off tailnet" "installed; joining refused clearly, no administrator step"
else line FAIL "ps1 off tailnet" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

reset; touch /tmp/uac.declined
out=$(ps full 7347)
if installed && printf '%s' "$out" | grep -q 'Windows did not get administrator rights' && ! printf '%s' "$out" | grep -q 'lmice fleet join winlaptop'; then
    line PASS "ps1 UAC declined" "says nothing was changed for joining, prints no join command"
else line FAIL "ps1 UAC declined" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"; fi

reset
out=$(ps constrained 7347)
if installed && [ ! -e /tmp/uac.call ] && printf '%s' "$out" | grep -q 'held to Constrained Language Mode' && printf '%s' "$out" | grep -q 'stand-in lmice health'; then
    line PASS "ps1 constrained" "installs and runs lmice in Constrained Language Mode; the join ending says why it cannot start its administrator step"
else line FAIL "ps1 constrained" "$(printf '%s' "$out" | tail -n 3 | tr '\n' ' ' | cut -c1-300)"; fi

# lmice.exe's space reader (lmicego/space-windows.ps1), in both modes, on a
# made-up profile: a link is not followed, sizes in KiB.
if [ -r /space-windows.ps1 ]; then
    mkdir -p /h/a/b /h/c
    head -c 2048000 /dev/zero >/h/a/b/f
    ln -s /h/a /h/link
    for mode in full constrained; do
        lang=
        [ "$mode" = constrained ] && lang='$ExecutionContext.SessionState.LanguageMode = "ConstrainedLanguage"; '
        out=$(env HOME=/h pwsh -NoProfile -NonInteractive -Command "$lang Invoke-Expression (Get-Content -Raw /space-windows.ps1)" 2>&1)
        if printf '%s\n' "$out" | grep -q '^disk=[0-9]*|[0-9]*|[0-9]*$' && printf '%s\n' "$out" | grep -q '^home=2000|a$' && ! printf '%s' "$out" | grep -q 'link'; then
            line PASS "space reader ($mode)" "disk and profile facts as lmice space reads them; the link not followed"
        else line FAIL "space reader ($mode)" "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"; fi
    done
fi
