# Installs lmice-root on this machine (ADR 0108), as root:
#   sh install.sh SOURCE ACCOUNT...
# SOURCE is the lmice-root to install (the one beside lmice-go), or the
# installed path itself when a package put it there. Each ACCOUNT may then
# run it, and nothing else, as root without a password. What it replaces is
# kept as .bak-DATE; run twice, it changes nothing the second time.
set -eu
export LC_ALL=C PATH="/usr/sbin:/usr/bin:/sbin:/bin"
dest=/usr/libexec/linuxmice/lmice-root
rule=/etc/sudoers.d/linuxmice-root
logs=/var/log/linuxmice
src=${1:-}
[ "$#" -ge 2 ] || { echo "error=usage: install.sh SOURCE ACCOUNT..."; exit 2; }
shift
[ "$(id -u)" = 0 ] || { echo "error=installing lmice-root needs root"; exit 3; }
[ "$(uname -s)" = Linux ] || { echo "error=lmice-root is for Linux"; exit 3; }
command -v visudo >/dev/null 2>&1 || { echo "error=sudo is not installed here"; exit 3; }
for a in "$@"; do
	case "$a" in "" | -* | *[!a-z0-9_-]*) echo "error=not an account name: $a"; exit 2 ;; esac
	id -u "$a" >/dev/null 2>&1 || { echo "error=there is no account $a here"; exit 2; }
done
day=$(date +%Y%m%d)
install -d -m 755 -o root -g root /usr/libexec/linuxmice
if [ "$src" != "$dest" ]; then
	[ -f "$src" ] && [ ! -L "$src" ] || { echo "error=no lmice-root at $src (lmice tools roll lmice puts one beside lmice-go)"; exit 3; }
	if [ -e "$dest" ] && ! cmp -s "$src" "$dest"; then cp -p "$dest" "$dest.bak-$day"; fi
	install -m 755 -o root -g root "$src" "$dest.new"
	mv -f "$dest.new" "$dest"
fi
[ -f "$dest" ] && [ "$(stat -c '%u %a' "$dest")" = "0 755" ] || { echo "error=$dest is not root's 0755 file"; exit 3; }
# Files with a dot in their name are skipped by sudo, so the new rule and the
# kept old one never count while they wait.
{
	echo "# LinuxMice (ADR 0108): these accounts may run lmice-root as root without a"
	echo "# password, and nothing else through this file. Written by lmice root install."
	for a in "$@"; do echo "$a ALL=(root) NOPASSWD: $dest"; done
} >"$rule.new"
chmod 440 "$rule.new"
chown root:root "$rule.new"
visudo -cqf "$rule.new" || { rm -f "$rule.new"; echo "error=visudo refused the rule"; exit 1; }
if [ -e "$rule" ] && ! cmp -s "$rule.new" "$rule"; then cp -p "$rule" "$rule.bak-$day"; fi
mv -f "$rule.new" "$rule"
install -d -m 755 -o root -g root "$logs"
echo "installed=$dest"
echo "sha256=$(sha256sum "$dest" | cut -d' ' -f1)"
echo "rule=$rule"
for a in "$@"; do echo "for=$a"; done
