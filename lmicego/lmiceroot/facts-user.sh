# One account's own files for lmice describe: its SSH keys (counted, with
# their comments), the names of what its shell start files add (aliases,
# exports, functions; never a value) and its own scripts in ~/.local/bin.
# lmice-root runs it as that account (ADR 0108), so it reads only what the
# account itself could; a link to another account's file reads as nothing.
#   sh -c "$(cat facts-user.sh)" sh NAME UID HOME SHELL
exec </dev/null
export LC_ALL=C
t() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }
u=$1 uid=$2 home=$3 shell=$4
keys=$(cat "$home/.ssh/authorized_keys" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
n=$(printf '%s' "$keys" | grep -c .)
names=$(printf '%s\n' "$keys" | awk 'NF { c=$NF; if (c ~ /^AAAA/) c="(no comment)"; if ($0 ~ /command=/) c="forced:" c; printf "%s%s", (n++ ? ", " : ""), c }')
groups=$(id -nG "$u" 2>/dev/null | tr ' ' '\n' | grep -xE 'sudo|admin|wheel|docker|adm' | paste -sd, -)
t access user "$u	$uid	${shell##*/}	$n	$groups	$names"
# What people added to their shell start files, compared with /etc/skel:
# only the names, never their values. And their own scripts.
case "$shell" in */nologin | */false) exit 0 ;; esac
# People's accounts start at 1000 on Linux; describe on a Mac says 501.
[ "$uid" -eq 0 ] || { [ "$uid" -ge "${FIRST_UID:-1000}" ] && [ "$uid" -lt 65534 ]; } || exit 0
for f in .bashrc .bash_aliases .bash_profile .profile .zshrc .zprofile; do
	[ -r "$home/$f" ] || continue
	if [ -r "/etc/skel/$f" ]; then grep -vxF -f "/etc/skel/$f" "$home/$f"; else cat "$home/$f"; fi 2>/dev/null |
		sed -n -E 's/^[[:space:]]*alias[[:space:]]+([A-Za-z0-9_.:-]+)=.*/alias \1/p; s/^[[:space:]]*export[[:space:]]+([A-Za-z_][A-Za-z0-9_]*)=.*/export \1/p; s/^[[:space:]]*(function[[:space:]]+)?([A-Za-z_][A-Za-z0-9_-]*)[[:space:]]*\(\)[[:space:]]*\{?[[:space:]]*$/function \2/p' |
		sort -u | while read -r kind name; do t custom shell "$u	~/$f	$kind	$name"; done
done
find "$home/.local/bin" -maxdepth 1 -type f 2>/dev/null | sort | while read -r p; do
	# Backups, and the entry points pip and uv write, are not someone's script.
	case "$p" in *.bak* | *.orig | *~) continue ;; esac
	[ "$(head -c2 "$p" 2>/dev/null)" = '#!' ] || continue
	grep -q 'sys.exit(main())' "$p" 2>/dev/null && continue
	t custom user_program "$p"
done
true
