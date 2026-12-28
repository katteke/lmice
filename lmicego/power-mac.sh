# A Mac's power settings (powermac.go), read with macOS's own pmset, ioreg
# and sysadminctl, without root, in well under a second: whether sleep is off
# altogether (pmset's disablesleep: then closing the lid does not sleep it
# either) and whether the lid is closed now; each power source's settings
# (pmset -g custom); the source it draws from; what keeps it awake now
# (pmset -g assertions, one line per process and kind); and how soon the
# screen locks once it goes off. health's shell probe runs it on a Mac, and
# lmice power reads it again after a change.
ioreg -r -n IOPMrootDomain -d 1 2>/dev/null | awk -F'"' '$2 == "SleepDisabled" || $2 == "AppleClamshellState" {v = $3; gsub(/[ =]/, "", v); print ($2 == "SleepDisabled" ? "mac_sleep_disabled=" : "mac_lid_closed=") v}'
if [ -f /Library/LaunchDaemons/com.linuxmice.lid-ac.plist ] && launchctl print system/com.linuxmice.lid-ac >/dev/null 2>&1; then echo "mac_lid_ac_only=Yes"; fi
pmset -g custom 2>/dev/null | awk '/^[A-Za-z].*:$/ {s = tolower($1); next} s != "" && NF >= 2 {v = $NF; k = $0; sub(/[ \t]+[^ \t]+[ \t]*$/, "", k); sub(/^[ \t]+/, "", k); print "pmset=" s "|" k "|" v}'
pmset -g batt 2>/dev/null | sed -n "s/^Now drawing from '\(.*\)'.*/power_source=\1/p"
pmset -g assertions 2>/dev/null | sed -n 's/^ *pid [0-9]*(\(.*\)): \[[^]]*\] *\([0-9:]*\) *\([A-Za-z]*\) named: "\(.*\)" *$/awake=\1|\3|\2|\4/p'
# A configuration profile (the organisation's MDM) that sets Energy Saver:
# macOS takes its values over pmset's, so lmice shows them and changes none.
for f in "/Library/Managed Preferences"/*.plist; do
  if [ -f "$f" ] && grep -qai -e energysaver -e powermanagement "$f"; then echo "mac_power_managed=${f##*/}"; fi
done
l=$(sysadminctl -screenLock status 2>&1 </dev/null | sed -n 's/.*screenLock \(.*\)$/\1/p')
if [ -n "$l" ]; then echo "screen_lock=$l"; fi
