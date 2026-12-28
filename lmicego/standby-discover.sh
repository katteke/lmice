n=
for line in $(docker ps --format '{{.Names}}={{.Image}}' 2>/dev/null); do
  case "${line#*=}" in *forgejo*) n="${line%%=*}"; break ;; esac
done
if [ -n "$n" ]; then
  d=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$n" 2>/dev/null)
  echo "container=$n"
  echo "data=$d"
  if [ -n "$d" ] && [ -r "$d/gitea/conf/app.ini" ]; then
    sed -n '/^\[database\]/,/^\[/p' "$d/gitea/conf/app.ini" | sed -n 's/^ *DB_TYPE *= *\(.*\)$/db_type=\1/p; s/^ *PATH *= *\(.*\)$/db_path=\1/p'
  fi
  command -v sqlite3 >/dev/null 2>&1 && echo sqlite3=yes
fi
ip -4 -o addr show scope global 2>/dev/null | awk '{print "addr=" $2 " " $4}'
