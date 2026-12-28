# Pending apt updates, as lines for aptpending.go, which judges them:
# each line apt list --upgradable names (apt_up), the sources of each
# one's candidate (apt_cand, apt_phased, apt_deferred), every source's
# release and origin lines (apt_release), the candidate's download address
# (apt_uri), its source package and version (apt_source), each index's
# date (apt_reldate), and what unattended-upgrades takes (apt_uu,
# apt_uu_allowed, apt_uu_pattern, apt_distro). Only apt's lists and
# settings are read.
if command -v apt-cache >/dev/null 2>&1 && command -v apt >/dev/null 2>&1; then
  ap_up=$(LC_ALL=C apt list --upgradable 2>/dev/null | sed -n '/\[upgradable from: /p')
  if [ -n "$ap_up" ]; then
    printf '%s\n' "$ap_up" | sed 's/^/apt_up=/'
    ap_names=$(printf '%s\n' "$ap_up" | sed 's|/.*||' | sort -u)
    LC_ALL=C apt-cache policy 2>/dev/null | awk '
      function out() { if (src != "") print "apt_release=" src "|" rel "|" site; src = ""; rel = ""; site = "" }
      /^ *-?[0-9]+ / { out(); src = $0; sub(/^ *-?[0-9]+ /, "", src); next }
      /^ +release / { rel = $0; sub(/^ +release /, "", rel); next }
      /^ +origin / { site = $2; next }
      /^[^ ]/ { out() }
      END { out() }'
    # shellcheck disable=SC2086
    ap_policy=$(LC_ALL=C apt-cache policy $ap_names 2>/dev/null | awk '
      /^[^ ].*:$/ { pkg = substr($0, 1, length($0) - 1); cand = ""; inv = 0; seen_cand = 0; seen_inst = 0; alt = ""; alt_n = 0; next }
      /^  Candidate: / { cand = $2; next }
      /^        / {
        s = $0; sub(/^ *-?[0-9]+ /, "", s)
        if (inv) print "apt_cand=" pkg "|" s
        else if (alt != "" && s != "/var/lib/dpkg/status") print "apt_alt=" pkg "|" alt "|" s
        next
      }
      /^ [ *][ *][ *] / {
        v = ($1 == "***") ? $2 : $1
        inv = (v == cand)
        if (inv) {
          seen_cand = 1
          alt = ""
          if (match($0, /phased [0-9]+%/)) print "apt_phased=" pkg "|" substr($0, RSTART + 7, RLENGTH - 8)
        } else if ($1 == "***") {
          seen_inst = 1
          alt = ""
        } else if (seen_cand && !seen_inst && alt_n < 5) {
          alt = v
          alt_n++
        } else {
          alt = ""
        }
      }')
    [ -n "$ap_policy" ] && printf '%s\n' "$ap_policy"
    # With ap_phasing set (lmice deps updates), the phased updates apt
    # itself defers on this machine: a simulated upgrade, nothing locked or
    # changed, seconds on a machine with many updates, so health skips it.
    if [ -n "${ap_phasing:-}" ]; then
      echo apt_phasing_read=1
      LC_ALL=C apt-get -s upgrade 2>/dev/null | awk '/deferred due to phasing:$/ { on = 1; next } on && /^  / { for (i = 1; i <= NF; i++) print "apt_deferred=" $i; next } { on = 0 }'
    fi
    # shellcheck disable=SC2086
    LC_ALL=C apt-get download --print-uris $ap_names 2>/dev/null | awk '{ u = $1; gsub(/'"'"'/, "", u); print "apt_uri=" $2 "|" u }'
    ap_alts=$(printf '%s\n' "$ap_policy" | awk -F'|' '$1 ~ /^apt_alt=/ { sub(/^apt_alt=/, "", $1); print $1 "=" $2 }' | sort -u)
    if [ -n "$ap_alts" ]; then
      # shellcheck disable=SC2086
      LC_ALL=C apt-get download --print-uris $ap_alts 2>/dev/null | awk '{ u = $1; gsub(/'"'"'/, "", u); print "apt_alt_uri=" $2 "|" u }'
    fi
    # Each candidate's source package and its version (apt-cache show's
    # Source field; without one, the package itself).
    # shellcheck disable=SC2086
    LC_ALL=C apt-cache show --no-all-versions $ap_names 2>/dev/null | awk '
      function out() { if (p != "") print "apt_source=" p "|" s "|" (sv != "" ? sv : v); p = "" }
      /^Package: / { out(); p = $2; s = $2; sv = ""; v = "" }
      /^Source: / { s = $2; if ($3 != "") { sv = $3; gsub(/[()]/, "", sv) } }
      /^Version: / { v = $2 }
      END { out() }'
    # When each source's index was last written (its Release file's Date):
    # a package in it was published then or before.
    for ap_f in /var/lib/apt/lists/*_InRelease /var/lib/apt/lists/*_Release; do
      [ -r "$ap_f" ] && printf 'apt_reldate=%s|%s\n' "${ap_f##*/}" "$(sed -n 's/^Date: //p' "$ap_f" | head -n 1)"
    done
  fi
  ap_uu=absent
  [ -e /usr/bin/unattended-upgrade ] && ap_uu=installed
  echo "apt_uu=$ap_uu|$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/\1/p' | tail -n 1)"
  apt-config dump Unattended-Upgrade::Allowed-Origins 2>/dev/null | sed -n 's/^Unattended-Upgrade::Allowed-Origins:: "\(..*\)";$/apt_uu_allowed=\1/p'
  apt-config dump Unattended-Upgrade::Origins-Pattern 2>/dev/null | sed -n 's/^Unattended-Upgrade::Origins-Pattern:: "\(..*\)";$/apt_uu_pattern=\1/p'
  ap_id=$(lsb_release -is 2>/dev/null) || ap_id=
  ap_code=$(lsb_release -cs 2>/dev/null) || ap_code=
  if [ -z "$ap_id" ] && [ -r /etc/os-release ]; then
    ap_id=$(. /etc/os-release && printf '%s' "${NAME%% *}")
    ap_code=$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")
  fi
  echo "apt_distro=$ap_id|$ap_code"
fi
