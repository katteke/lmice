n=
for line in $(docker ps --format '{{.Names}}={{.Image}}' 2>/dev/null); do
  case "${line#*=}" in *forgejo*) n="${line%%=*}"; break ;; esac
done
[ -n "$n" ] || { echo "nothing=no Forgejo container runs"; exit 0; }
d=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$n" 2>/dev/null)
[ -r "$d/gitea/conf/app.ini" ] || { echo "nothing=its app.ini cannot be read"; exit 0; }
sed -n 's/^ *SSH_DOMAIN *= *\(.*\)$/ssh_domain=\1/p; s/^ *SSH_PORT *= *\(.*\)$/ssh_port=\1/p' "$d/gitea/conf/app.ini"
