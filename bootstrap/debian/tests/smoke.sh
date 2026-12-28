#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

PROFILE="$TMPDIR/profile"
cat >"$PROFILE" <<'EOF'
schema 1
role workstation
role development
role laptop
repo-root ~/Documents/github
external mise
external opencode
external pi
external codex
external hermes
pin nemo.desktop
pin org.gnome.Terminal.desktop
pin clip-tool.desktop
pin shot-tool.desktop
repo example/project
repo gitlab/example/project
repo forgejo/example/project
forgejo-url ssh://git@forgejo.example.org:2222
component plugroot
component notes-app
component fluttairbar
component clip-tool
component gitdcy
component mobailmux
component sync-tool
component shot-tool
autostart fluttairbar.desktop
panel-height 64
group-windows false
window-title-display application
panel-icon-size 48
shell-path ~/.local/bin
data ~/Documents/example-data
EOF

plan="$("$ROOT/linuxmice-bootstrap" plan "$PROFILE")"
grep -q 'Roles: workstation development laptop' <<<"$plan"
grep -q 'example/project' <<<"$plan"
grep -q 'Documents/gitlab' <<<"$plan"
grep -q 'Documents/forgejo' <<<"$plan"
grep -q '^Forgejo: ssh://git@forgejo.example.org:2222$' <<<"$plan"
grep -q 'example-data' <<<"$plan"
grep -q 'opencode pi' <<<"$plan"
grep -q 'codex' <<<"$plan"
grep -q 'hermes' <<<"$plan"
grep -q 'sync-tool' <<<"$plan"
grep -q 'Pinned applications: nemo.desktop org.gnome.Terminal.desktop clip-tool.desktop shot-tool.desktop' <<<"$plan"
grep -q 'Terminal launcher override:' <<<"$plan"
grep -q 'Autostart applications: fluttairbar.desktop' <<<"$plan"
grep -q 'Panel height: 64' <<<"$plan"
grep -q 'Group windows: false' <<<"$plan"
grep -q 'Window title display: application' <<<"$plan"
grep -q 'Panel icon size: 48' <<<"$plan"
grep -q 'Shell PATH additions: ~/.local/bin' <<<"$plan"

tool_home="$TMPDIR/tool-home"
tool_bin="$TMPDIR/tool-bin"
tool_target="$TMPDIR/toolchain"
tool_os="$TMPDIR/tool-os-release"
tool_profile="$TMPDIR/tool-profile"
mkdir -p "$tool_home" "$tool_bin" "$tool_target"
cat >"$tool_os" <<'EOF'
ID=linuxmint
UBUNTU_CODENAME=noble
PRETTY_NAME="Linux Mint 22.3 (Zena)"
EOF
for mise_command in node npm npx python python3 pip pip3 go gofmt bun bunx cargo cargo-clippy cargo-fmt rustc rustdoc rustfmt clippy-driver rustup flutter dart uv; do
  printf '#!/usr/bin/env sh\nexit 0\n' >"$tool_target/$mise_command"
  chmod 755 "$tool_target/$mise_command"
done
cat >"$tool_bin/sudo" <<'EOF'
#!/usr/bin/env sh
exec "$@"
EOF
cat >"$tool_bin/apt-get" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
cat >"$tool_bin/extrepo" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
cat >"$tool_bin/mise" <<'EOF'
#!/usr/bin/env sh
case "$1" in
  trust|install) exit 0 ;;
  which) printf '%s/%s\n' "$LINUXMICE_TEST_MISE_TARGET" "$2" ;;
  *) exit 0 ;;
esac
EOF
cat >"$tool_bin/hermes" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
chmod 755 "$tool_bin"/*
cat >"$tool_profile" <<'EOF'
schema 1
role development
external mise
external hermes
shell-path ~/.local/bin
EOF
HOME="$tool_home" PATH="$tool_bin:/usr/bin:/bin" \
  LINUXMICE_OS_RELEASE_FILE="$tool_os" \
  LINUXMICE_TEST_MISE_TARGET="$tool_target" \
  "$ROOT/linuxmice-bootstrap" apply "$tool_profile" --yes --phase tools >/dev/null
for mise_command in node npm npx python python3 pip pip3 go gofmt bun bunx cargo cargo-clippy cargo-fmt rustc rustdoc rustfmt clippy-driver rustup flutter dart uv; do
  [[ -L "$tool_home/.local/bin/$mise_command" ]]
  [[ "$(readlink -f "$tool_home/.local/bin/$mise_command")" == "$tool_target/$mise_command" ]]
  [[ -f "$tool_home/.local/bin/$mise_command.linuxmice" ]]
done
HOME="$tool_home" PATH="$tool_bin:/usr/bin:/bin" \
  LINUXMICE_OS_RELEASE_FILE="$tool_os" \
  LINUXMICE_TEST_MISE_TARGET="$tool_target" \
  "$ROOT/linuxmice-bootstrap" apply "$tool_profile" --yes --phase tools >/dev/null

# Components: a tool lmice releases is installed through lmice, one with its
# own install.sh by that, anything else is skipped with the reason.
component_home="$TMPDIR/component-home"
component_bin="$TMPDIR/component-bin"
mkdir -p "$component_bin" "$component_home/Documents/github/local-tool"
cat >"$component_bin/lmice" <<'EOF'
#!/usr/bin/env sh
case "$*" in
  "tools install released-tool -n") exit 0 ;;
  "--yes tools install released-tool") echo released-tool >>"$HOME/installed" ;;
  *) exit 1 ;;
esac
EOF
cat >"$component_home/Documents/github/local-tool/install.sh" <<'EOF'
#!/usr/bin/env sh
echo local-tool >>"$HOME/installed"
EOF
chmod 755 "$component_bin/lmice" "$component_home/Documents/github/local-tool/install.sh"
component_profile="$TMPDIR/components.profile"
printf 'schema 1\nrole development\ncomponent released-tool\ncomponent local-tool\ncomponent unknown-tool\n' >"$component_profile"
component_log="$(HOME="$component_home" PATH="$component_bin:/usr/bin:/bin" \
  LINUXMICE_OS_RELEASE_FILE="$tool_os" \
  "$ROOT/linuxmice-bootstrap" apply "$component_profile" --yes --phase components 2>&1)"
[[ "$(cat "$component_home/installed")" == $'released-tool\nlocal-tool' ]]
grep -q 'SKIP component unknown-tool: lmice has no release of it' <<<"$component_log"
printf 'schema 1\nrole development\ncomponent Bad;name\n' >"$component_profile"
if refused="$("$ROOT/linuxmice-bootstrap" plan "$component_profile" 2>&1)"; then
  echo "a component that is not a plain name was accepted" >&2
  exit 1
fi
grep -q "a component is a tool's plain name" <<<"$refused"

service_home="$TMPDIR/service-home"
service_source="$service_home/Documents/example-service"
service_bin="$TMPDIR/service-bin"
service_os="$TMPDIR/service-os-release"
service_manifest="$TMPDIR/example-service.profile"
mkdir -p "$service_source" "$service_bin"
cat >"$service_os" <<'EOF'
ID=linuxmint
UBUNTU_CODENAME=noble
PRETTY_NAME="Linux Mint 22.3 (Zena)"
EOF
printf '1.0.0\n' >"$service_source/VERSION"
for service_file in example preflight health; do
  printf '#!/usr/bin/env bash\nexit 0\n' >"$service_source/$service_file"
  chmod 700 "$service_source/$service_file"
done
cat >"$service_manifest" <<EOF
schema 1
id example-service
description Example user service
service example.service
source-root $service_source
working-directory $service_source
exec-start $service_source/example
exec-start-pre $service_source/preflight
health-command $service_source/health
version-file $service_source/VERSION
state-root $service_home/.local/share/example-service
stdout journal
syslog-identifier example-service
network-online false
desired-state running
EOF
cat >"$service_bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *is-enabled*) printf 'disabled\n'; exit 1 ;;
  *is-active*) printf 'inactive\n'; exit 3 ;;
  *) exit 0 ;;
esac
EOF
chmod 755 "$service_bin/systemctl"
service_plan="$(HOME="$service_home" PATH="$service_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$service_os" \
  LINUXMICE_SERVICE_ROOT="$service_home/.config/systemd/user" \
  "$ROOT/linuxmice-user-service" --manifest "$service_manifest" plan)"
grep -q '^Workload: example-service$' <<<"$service_plan"
grep -q '^Supported base: yes$' <<<"$service_plan"
grep -q '^Version: 1.0.0$' <<<"$service_plan"
grep -q 'apply --yes will create' <<<"$service_plan"
if HOME="$service_home" PATH="$service_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$service_os" \
  LINUXMICE_SERVICE_ROOT="$service_home/.config/systemd/user" \
  "$ROOT/linuxmice-user-service" --manifest "$service_manifest" apply \
  >/dev/null 2>&1; then
  echo "generic service apply without --yes unexpectedly succeeded" >&2
  exit 1
fi

mirror_home="$TMPDIR/mirror-home"
mirror_bin="$mirror_home/bin"
mirror_script="$mirror_bin/example-mirror-pull"
mirror_manifest="$TMPDIR/example-mirror.profile"
mirror_crontab="$TMPDIR/mirror-crontab"
mkdir -p "$mirror_bin"
cat >"$mirror_script" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$LINUXMICE_WORKSPACE_MIRROR_DELETION_POLICY" == "backup" ]]
mkdir -p "$LINUXMICE_WORKSPACE_MIRROR_DESTINATION"
printf 'snapshot\n' >"$LINUXMICE_WORKSPACE_MIRROR_DESTINATION/state.txt"
printf '%s\n' "$LINUXMICE_WORKSPACE_MIRROR_MODE" >"$LINUXMICE_WORKSPACE_MIRROR_DESTINATION/mode.txt"
printf '%s ok\n' "$(date '+%Y-%m-%d %H:%M:%S')" >>"$LINUXMICE_WORKSPACE_MIRROR_LOG_FILE"
EOF
chmod 700 "$mirror_script"
cat >"$mirror_crontab" <<EOF
12 * * * * $mirror_script
EOF
cat >"$mirror_bin/crontab" <<'EOF'
#!/usr/bin/env bash
cat "$LINUXMICE_TEST_CRONTAB"
EOF
chmod 700 "$mirror_bin/crontab"
cat >"$mirror_manifest" <<EOF
schema 1
id example-mirror
description Example workspace mirror
mode mirror
source-label example-peer
destination $mirror_home/Backups/example-mirror
sync-script $mirror_script
log-file $mirror_home/Backups/example-mirror.log
scheduler cron
schedule hourly
deletion-policy backup
desired-state enabled
EOF
mirror_env=(
  HOME="$mirror_home"
  PATH="$mirror_bin:$PATH"
  LINUXMICE_TEST_CRONTAB="$mirror_crontab"
  LINUXMICE_WORKSPACE_MIRROR_CONTROL_ROOT="$mirror_home/.local/state/linuxmice/workspace-mirrors"
)
mirror_plan="$(env "${mirror_env[@]}" \
  "$ROOT/linuxmice-workspace-mirror" --manifest "$mirror_manifest" plan)"
grep -q '^Mirror: example-mirror$' <<<"$mirror_plan"
grep -q '^Scheduler: cron (hourly; configured)$' <<<"$mirror_plan"
if env "${mirror_env[@]}" "$ROOT/linuxmice-workspace-mirror" \
  --manifest "$mirror_manifest" run >/dev/null 2>&1; then
  echo "workspace mirror run without --yes unexpectedly succeeded" >&2
  exit 1
fi
if env "${mirror_env[@]}" "$ROOT/linuxmice-workspace-mirror" \
  --manifest "$mirror_manifest" set-mode push >/dev/null 2>&1; then
  echo "workspace mirror set-mode without --yes unexpectedly succeeded" >&2
  exit 1
else
  [[ "$?" -eq 3 ]]
fi
env "${mirror_env[@]}" "$ROOT/linuxmice-workspace-mirror" \
  --manifest "$mirror_manifest" set-mode push --yes >/dev/null
env "${mirror_env[@]}" "$ROOT/linuxmice-workspace-mirror" \
  --manifest "$mirror_manifest" run --yes >/dev/null
[[ "$(<"$mirror_home/Backups/example-mirror/mode.txt")" == "push" ]]
mirror_status="$(env "${mirror_env[@]}" \
  "$ROOT/linuxmice-workspace-mirror" --manifest "$mirror_manifest" status)"
grep -q '^Mode: push$' <<<"$mirror_status"
grep -q '^Last result: ok ' <<<"$mirror_status"
grep -q '^Health: declared mirror is trackable$' <<<"$mirror_status"
[[ -f "$mirror_home/Backups/example-mirror/state.txt" ]]

env "${mirror_env[@]}" "$ROOT/linuxmice-workspace-mirror" \
  --manifest "$mirror_manifest" set-mode paused --yes >/dev/null
printf 'sentinel\n' >"$mirror_home/Backups/example-mirror/mode.txt"
env "${mirror_env[@]}" "$ROOT/linuxmice-workspace-mirror" \
  --manifest "$mirror_manifest" run --yes >/dev/null
[[ "$(<"$mirror_home/Backups/example-mirror/mode.txt")" == "sentinel" ]]
mirror_paused_status="$(env "${mirror_env[@]}" \
  "$ROOT/linuxmice-workspace-mirror" --manifest "$mirror_manifest" status)"
grep -q '^Mode: paused$' <<<"$mirror_paused_status"
grep -q '^Last result: skipped ' <<<"$mirror_paused_status"

leading_zero_profile="$TMPDIR/leading-zero-profile"
printf 'schema 1\nrole workstation\npanel-height 080\n' >"$leading_zero_profile"
leading_zero_plan="$("$ROOT/linuxmice-bootstrap" plan "$leading_zero_profile")"
grep -q 'Panel height: 80' <<<"$leading_zero_plan"
grep -q 'fluttairbar.*mobailmux.*shot-tool' <<<"$plan"

for role in workstation development server laptop; do
  [[ -f "$ROOT/roles/$role.packages" ]] || {
    echo "missing role file $role.packages" >&2
    exit 1
  }
done

inventory="$({
  PATH="$PATH" "$ROOT/linuxmice-bootstrap" inventory
})"
grep -q '^schema 1$' <<<"$inventory"
grep -q '^role workstation$' <<<"$inventory"
grep -q '^external opencode$' <<<"$inventory"
grep -q '^external pi$' <<<"$inventory"

inventory_bin="$TMPDIR/inventory-bin"
mkdir -p "$inventory_bin"
for command in bash sh dirname id git jq find sort cut grep; do
  ln -s "$(command -v "$command")" "$inventory_bin/$command"
done
cat >"$inventory_bin/dpkg-query" <<'EOF'
#!/usr/bin/env sh
case "$*" in
  *task-cinnamon-desktop*|*cinnamon-desktop-environment*|*lightdm*|*network-manager*|*network-manager-gnome*|*pipewire-audio*|*wireplumber*|*blueman*|*fonts-noto*|*fonts-noto-color-emoji*|*flatpak*|*ffmpeg*|*vlc*|*file-roller*|*nemo*|*libreoffice*|*timeshift*|*jq*|*xdg-utils*|*openssh-client*|*openssh-server*|*unattended-upgrades*|*ufw*)
    printf 'install ok installed'
    ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$inventory_bin/dpkg-query"
cat >"$inventory_bin/gsettings" <<'EOF'
#!/usr/bin/env sh
exit 1
EOF
chmod +x "$inventory_bin/gsettings"
mkdir -p "$TMPDIR/inventory-home/Documents"
minimal_inventory="$(HOME="$TMPDIR/inventory-home" PATH="$inventory_bin" \
  "$ROOT/linuxmice-bootstrap" inventory)"
grep -q '^role workstation$' <<<"$minimal_inventory"
if grep -q '^role development$' <<<"$minimal_inventory"; then
  echo "minimal inventory invented the development role" >&2
  exit 1
fi
if grep -q '^external ' <<<"$minimal_inventory"; then
  echo "minimal inventory invented external tools" >&2
  exit 1
fi

agent_plan="$("$ROOT/../agents/linuxmice-agent-tools" plan)"
grep -q 'opencode-ai' <<<"$agent_plan"
grep -q '@earendil-works/pi-coding-agent' <<<"$agent_plan"
codex_agent_plan="$("$ROOT/../agents/linuxmice-agent-tools" plan codex)"
grep -q '@openai/codex' <<<"$codex_agent_plan"

if command -v node >/dev/null 2>&1; then
  agent_home="$TMPDIR/agent-home"
  mkdir -p "$agent_home/.config/opencode" "$agent_home/.pi/agent"
  cat >"$agent_home/.config/opencode/opencode.json" <<'EOF'
{"custom":"keep-me","share":"enabled"}
EOF
  cat >"$agent_home/.pi/agent/settings.json" <<'EOF'
{"custom":"keep-me"}
EOF
  HOME="$agent_home" node "$ROOT/../agents/merge-agent-config.mjs"
  jq -e '.custom == "keep-me" and .share == "disabled"' \
    "$agent_home/.config/opencode/opencode.json" >/dev/null
  jq -e '.custom == "keep-me" and .enableInstallTelemetry == false' \
    "$agent_home/.pi/agent/settings.json" >/dev/null
  printf '{not-json\n' >"$agent_home/.pi/agent/settings.json"
  if HOME="$agent_home" node "$ROOT/../agents/merge-agent-config.mjs" \
    >/dev/null 2>&1; then
    echo "malformed agent config was overwritten" >&2
    exit 1
  fi
  grep -Fqx '{not-json' "$agent_home/.pi/agent/settings.json"
fi

mkdir -p "$TMPDIR/home/Documents/example-data"
printf 'example\n' >"$TMPDIR/home/Documents/example-data/note.txt"
data_profile="$TMPDIR/data-profile"
cat >"$data_profile" <<EOF
schema 1
role workstation
data $TMPDIR/home/Documents/example-data
EOF
HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" data-check "$data_profile" >/dev/null
HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-sync "$data_profile" "$TMPDIR/backup" --yes >/dev/null
cmp "$TMPDIR/home/Documents/example-data/note.txt" \
  "$TMPDIR/backup/Documents/example-data/note.txt"
rm -rf "$TMPDIR/home/Documents/example-data"
HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-restore "$data_profile" "$TMPDIR/backup" --yes >/dev/null
cmp "$TMPDIR/home/Documents/example-data/note.txt" \
  "$TMPDIR/backup/Documents/example-data/note.txt"
printf 'target-newer\n' >"$TMPDIR/home/Documents/example-data/note.txt"
if HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-restore "$data_profile" "$TMPDIR/backup" --yes >/dev/null 2>&1; then
  echo "conflicting restore unexpectedly succeeded" >&2
  exit 1
fi
grep -q '^target-newer$' "$TMPDIR/home/Documents/example-data/note.txt"

rm -rf "$TMPDIR/home/Documents/example-data"
preflight="$(HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-restore "$data_profile" "$TMPDIR/backup")"
grep -q '^==> Restore preflight passed for 1 declared paths$' <<<"$preflight"
grep -q '^==> Restore preflight complete; no files were changed\.$' <<<"$preflight"
[[ ! -e "$TMPDIR/home/Documents/example-data/note.txt" ]]

if HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-sync "$data_profile" "$TMPDIR/home/Documents/example-data/backup" --yes \
  >/dev/null 2>&1; then
  echo "overlapping backup destination unexpectedly succeeded" >&2
  exit 1
fi

outside="$TMPDIR/outside"
mkdir -p "$outside"
rm -rf "$TMPDIR/home/Documents/example-data"
ln -s "$outside" "$TMPDIR/home/Documents/example-data"
if HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-restore "$data_profile" "$TMPDIR/backup" --yes >/dev/null 2>&1; then
  echo "symlink target restore unexpectedly succeeded" >&2
  exit 1
fi
[[ ! -e "$outside/note.txt" ]]

rm "$TMPDIR/home/Documents/example-data"
mkdir -p "$TMPDIR/home/Documents/example-data" "$TMPDIR/backup-link-parent"
ln -s "$TMPDIR/backup-link-parent" "$TMPDIR/backup-link"
if HOME="$TMPDIR/home" "$ROOT/linuxmice-bootstrap" \
  data-sync "$data_profile" "$TMPDIR/backup-link/new" --yes >/dev/null 2>&1; then
  echo "symlink backup destination unexpectedly succeeded" >&2
  exit 1
fi
[[ ! -e "$TMPDIR/backup-link-parent/new" ]]

if "$ROOT/linuxmice-bootstrap" apply "$PROFILE" >/dev/null 2>&1; then
  echo "apply without --yes unexpectedly succeeded" >&2
  exit 1
fi

bad="$TMPDIR/bad"
printf 'schema 1\nrole nope\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unknown role unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\npin ../unsafe.desktop\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unsafe pin unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nrepo forgejo/example/project\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "forgejo repository without forgejo-url unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nforgejo-url ssh://git@host;reboot\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unsafe forgejo-url unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nautostart unknown-app.desktop\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unknown autostart unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nwindow-title-display verbose\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unknown window title display unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nautostart-disabled unknown-app.desktop\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unknown disabled autostart unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nautostart fluttairbar.desktop\nautostart-disabled fluttairbar.desktop\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "conflicting autostart declarations unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\nshell-path /etc\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unknown shell path unexpectedly succeeded" >&2
  exit 1
fi

printf 'schema 1\nrole workstation\ngtk-theme proprietary\n' >"$bad"
if "$ROOT/linuxmice-bootstrap" plan "$bad" >/dev/null 2>&1; then
  echo "unknown GTK theme unexpectedly succeeded" >&2
  exit 1
fi

# Mint mode: os-release override must be accepted (apply --yes path checked
# implicitly by doctor + require_supported through the OS gate).
mint_os="$TMPDIR/mint-os-release"
cat >"$mint_os" <<'EOF'
ID=linuxmint
ID_LIKE="ubuntu debian"
VERSION_CODENAME=zena
UBUNTU_CODENAME=noble
PRETTY_NAME="Linux Mint 22.3 (Zena)"
EOF

desktop_home="$TMPDIR/desktop-home"
desktop_bin="$TMPDIR/desktop-bin"
panel_dir="$desktop_home/.config/cinnamon/spices/grouped-window-list@cinnamon.org"
mkdir -p "$desktop_bin" "$desktop_home/.local/bin" \
  "$desktop_home/.local/opt/fluttairbar" \
  "$desktop_home/.local/share/applications" \
  "$desktop_home/.local/share/icons/hicolor/256x256/apps" \
  "$desktop_home/Documents/github/fluttAIrbar/.git" "$panel_dir"
cat >"$desktop_bin/gsettings" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "get" ]]; then
  case "${*:3}" in
    panels-height) printf "['1:64']\n" ;;
    favorite-apps) printf "['unmanaged.desktop', 'clip-tool.desktop', 'shot-tool.desktop', 'org.gnome.Terminal.desktop']\n" ;;
    panel-zone-icon-sizes)
      if [[ -f "$HOME/panel-zone-icon-sizes" ]]; then
        printf "'%s'\n" "$(<"$HOME/panel-zone-icon-sizes")"
      else
        printf "'[{\"panelId\": 1, \"left\": 32, \"center\": 32, \"right\": 22}]'\n"
      fi
      ;;
    *gtk-theme) printf "'Adwaita'\n" ;;
    *) printf "'Mint-Y'\n" ;;
  esac
else
  if [[ "$2" == "org.cinnamon" && "$3" == "panel-zone-icon-sizes" ]]; then
    printf '%s\n' "$4" >"$HOME/panel-zone-icon-sizes"
  fi
  printf '%s\n' "$*" >>"$HOME/gsettings-set"
fi
EOF
chmod +x "$desktop_bin/gsettings"
cat >"$desktop_bin/gdbus" <<'EOF'
#!/usr/bin/env sh
printf '%s\n' "$*" >>"$HOME/gdbus-calls"
exit 0
EOF
chmod +x "$desktop_bin/gdbus"
mkdir -p "$desktop_home/.bun/bin" "$desktop_home/.grok/bin" \
  "$desktop_home/.config/cinnamon"
cat >"$desktop_bin/dpkg-query" <<'EOF'
#!/usr/bin/env sh
printf 'install ok installed\n'
EOF
chmod +x "$desktop_bin/dpkg-query"
cat >"$desktop_home/.local/opt/fluttairbar/fluttairbar" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
chmod +x "$desktop_home/.local/opt/fluttairbar/fluttairbar"
ln -s "$desktop_home/.local/opt/fluttairbar/fluttairbar" \
  "$desktop_home/.local/bin/fluttairbar"
for launcher in clip-tool.desktop shot-tool.desktop; do
  printf '[Desktop Entry]\nName=Test\nExec=true\nType=Application\n' \
    >"$desktop_home/.local/share/applications/$launcher"
done
cat >"$desktop_home/.local/share/applications/org.gnome.Terminal.desktop" <<'EOF'
# Managed by LinuxMice; edit the workstation profile instead.
[Desktop Entry]
Name=Terminal
TryExec=/usr/bin/gnome-terminal
Exec=/usr/bin/gnome-terminal
Type=Application
StartupNotify=true
Actions=new-window;

[Desktop Action new-window]
Name=New Window
Exec=/usr/bin/gnome-terminal --window
EOF
cat >"$desktop_home/.local/share/applications/fluttairbar.desktop" <<EOF
[Desktop Entry]
Name=fluttAIrbar
Exec="$desktop_home/.local/bin/fluttairbar"
Type=Application
EOF
printf 'icon\n' \
  >"$desktop_home/.local/share/icons/hicolor/256x256/apps/fluttairbar.png"
cat >"$panel_dir/1.json" <<'EOF'
{"pinned-apps":{"value":["old.desktop"]},"group-apps":{"value":true},"unrelated":{"value":true}}
EOF
desktop_profile="$TMPDIR/desktop-profile"
cat >"$desktop_profile" <<'EOF'
schema 1
role workstation
pin org.gnome.Terminal.desktop
pin clip-tool.desktop
pin shot-tool.desktop
autostart fluttairbar.desktop
panel-height 64
group-windows false
window-title-display application
panel-icon-size 48
shell-path ~/.local/bin
shell-path ~/.bun/bin
gtk-theme Adwaita
gtk-icon-theme Mint-Y
EOF
HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/linuxmice-test-bus \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$desktop_profile" --yes --phase desktop >/dev/null
[[ -f "$desktop_home/.config/autostart/fluttairbar.desktop" ]]
[[ -f "$desktop_home/gsettings-set" ]]
[[ ! -e "$desktop_home/gdbus-calls" ]]
grep -Fqx 'StartupNotify=false' \
  "$desktop_home/.local/share/applications/org.gnome.Terminal.desktop"
grep -Fqx \
  'Exec=/usr/bin/env --unset=GNOME_TERMINAL_SCREEN --unset=GNOME_TERMINAL_SERVICE /usr/bin/gnome-terminal' \
  "$desktop_home/.local/share/applications/org.gnome.Terminal.desktop"
grep -Fqx \
  'Exec=/usr/bin/env --unset=GNOME_TERMINAL_SCREEN --unset=GNOME_TERMINAL_SERVICE /usr/bin/gnome-terminal --window' \
  "$desktop_home/.local/share/applications/org.gnome.Terminal.desktop"
jq -e '."pinned-apps".value == ["old.desktop", "org.gnome.Terminal.desktop", "clip-tool.desktop", "shot-tool.desktop"]' \
  "$panel_dir/1.json" >/dev/null
jq -e '.unrelated.value == true' "$panel_dir/1.json" >/dev/null
jq -e '."group-apps".value == false' "$panel_dir/1.json" >/dev/null
jq -e '."title-display".value == 2' "$panel_dir/1.json" >/dev/null
[[ -f "$panel_dir/1.json.linuxmice" ]]
grep -Fq \
  "set org.cinnamon favorite-apps ['unmanaged.desktop', 'clip-tool.desktop', 'shot-tool.desktop', 'org.gnome.Terminal.desktop']" \
  "$desktop_home/gsettings-set"
grep -Fq 'set org.cinnamon panel-zone-icon-sizes [{"panelId":1,"left":48,"center":48,"right":22}]' \
  "$desktop_home/gsettings-set"
[[ -f "$desktop_home/.config/profile.d/linuxmice.sh" ]]
bash -c 'HOME="$1"; . "$HOME/.config/profile.d/linuxmice.sh"; [[ ":$PATH:" == *":$HOME/.local/bin:"* && ":$PATH:" == *":$HOME/.bun/bin:"* ]]' _ "$desktop_home"
doctor="$(HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" doctor "$desktop_profile")"
grep -q 'OK pin org.gnome.Terminal.desktop' <<<"$doctor"
grep -q 'OK pin clip-tool.desktop' <<<"$doctor"
grep -q 'OK pin shot-tool.desktop' <<<"$doctor"
grep -q 'OK terminal launcher startup handoff' <<<"$doctor"
grep -q 'OK autostart fluttairbar.desktop' <<<"$doctor"
grep -q 'OK panel height 64' <<<"$doctor"
grep -q 'OK group windows false' <<<"$doctor"
grep -q 'OK window title display application' <<<"$doctor"
grep -q 'OK panel icon size 48' <<<"$doctor"
grep -q 'OK GTK theme Adwaita' <<<"$doctor"
grep -q 'OK GTK icon theme Mint-Y' <<<"$doctor"
git init -q "$desktop_home/Documents/forgejo/project"
git -C "$desktop_home/Documents/forgejo/project" remote add origin \
  ssh://git@forgejo.example.org:2222/example/project.git
inventory="$(HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  "$ROOT/linuxmice-bootstrap" inventory)"
grep -q '^forgejo-url ssh://git@forgejo.example.org:2222$' <<<"$inventory"
grep -q '^repo forgejo/example/project$' <<<"$inventory"
grep -q '^component fluttairbar$' <<<"$inventory"
grep -q '^pin org.gnome.Terminal.desktop$' <<<"$inventory"
grep -q '^pin clip-tool.desktop$' <<<"$inventory"
grep -q '^autostart fluttairbar.desktop$' <<<"$inventory"
grep -q '^panel-height 64$' <<<"$inventory"
grep -q '^group-windows false$' <<<"$inventory"
grep -q '^window-title-display application$' <<<"$inventory"
grep -q '^panel-icon-size 48$' <<<"$inventory"
grep -q '^shell-path ~/.local/bin$' <<<"$inventory"
grep -q '^shell-path ~/.bun/bin$' <<<"$inventory"
grep -q '^gtk-theme Adwaita$' <<<"$inventory"
grep -q '^gtk-icon-theme Mint-Y$' <<<"$inventory"

disable_profile="$TMPDIR/desktop-disable-profile"
cat >"$disable_profile" <<'EOF'
schema 1
role workstation
panel-height 64
group-windows false
window-title-display application
autostart-disabled fluttairbar.desktop
panel-icon-size auto
shell-path ~/.grok/bin
gtk-theme Adwaita
EOF
HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$disable_profile" --yes --phase desktop >/dev/null
[[ -f "$desktop_home/.config/autostart/fluttairbar.desktop" ]]
grep -Fqx 'Hidden=true' "$desktop_home/.config/autostart/fluttairbar.desktop"
grep -Fqx 'X-GNOME-Autostart-enabled=false' \
  "$desktop_home/.config/autostart/fluttairbar.desktop"
disable_doctor="$(HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" doctor "$disable_profile")"
grep -q 'OK disabled autostart fluttairbar.desktop' <<<"$disable_doctor"
grep -q 'OK panel icon size auto' <<<"$disable_doctor"
bash -c 'HOME="$1"; [[ ! "$(grep ~/.bun/bin "$HOME/.config/profile.d/linuxmice.sh")" ]]' _ "$desktop_home"
disabled_inventory="$(HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  "$ROOT/linuxmice-bootstrap" inventory)"
if grep -q '^autostart fluttairbar.desktop$' <<<"$disabled_inventory"; then
  echo "disabled autostart was inventoried as enabled" >&2
  exit 1
fi
grep -q '^panel-icon-size auto$' <<<"$disabled_inventory"
grep -q '^autostart-disabled fluttairbar.desktop$' <<<"$disabled_inventory"

shell_before="$TMPDIR/shell-before"
cp "$desktop_home/.config/profile.d/linuxmice.sh" "$shell_before"
no_path_profile="$TMPDIR/no-path-profile"
cat >"$no_path_profile" <<'EOF'
schema 1
role workstation
EOF
HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$no_path_profile" --yes --phase desktop >/dev/null
cmp "$shell_before" "$desktop_home/.config/profile.d/linuxmice.sh"

unmanaged_autostart="$TMPDIR/unmanaged-autostart"
printf 'user-owned-autostart\n' >"$desktop_home/.config/autostart/fluttairbar.desktop"
cp "$desktop_home/.config/autostart/fluttairbar.desktop" "$unmanaged_autostart"
if HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$disable_profile" --yes --phase desktop \
  >/dev/null 2>&1; then
  echo "unmanaged autostart was overwritten" >&2
  exit 1
fi
cmp "$unmanaged_autostart" "$desktop_home/.config/autostart/fluttairbar.desktop"
rm "$desktop_home/.config/autostart/fluttairbar.desktop"
HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$disable_profile" --yes --phase desktop >/dev/null

unmanaged_shell="$TMPDIR/unmanaged-shell"
printf 'export PATH="$HOME/custom/bin:$PATH"\n' >"$desktop_home/.config/profile.d/linuxmice.sh"
cp "$desktop_home/.config/profile.d/linuxmice.sh" "$unmanaged_shell"
if HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$disable_profile" --yes --phase desktop \
  >/dev/null 2>&1; then
  echo "unmanaged shell fragment was overwritten" >&2
  exit 1
fi
cmp "$unmanaged_shell" "$desktop_home/.config/profile.d/linuxmice.sh"
rm "$desktop_home/.config/profile.d/linuxmice.sh"
HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$disable_profile" --yes --phase desktop >/dev/null

rm "$panel_dir/1.json"
cat >"$panel_dir/1.json" <<'EOF'
{"pinned-apps":{"value":["old.desktop"]},"unrelated":{"value":true}}
EOF
HOME="$desktop_home" PATH="$desktop_bin:$PATH" \
  LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$desktop_profile" --yes --phase desktop >/dev/null
jq -e '."group-apps".value == false and ."group-apps".type == "checkbox"' \
  "$panel_dir/1.json" >/dev/null

LINUXMICE_OS_RELEASE_FILE="$mint_os" \
  "$ROOT/linuxmice-bootstrap" apply "$PROFILE" >"$TMPDIR/mint-apply.out" 2>&1 || true
grep -q 'requires --yes' "$TMPDIR/mint-apply.out" || {
  echo "mint apply without --yes did not reach the --yes gate" >&2
  exit 1
}
if LINUXMICE_OS_RELEASE_FILE="$TMPDIR/nonexistent" \
  "$ROOT/linuxmice-bootstrap" apply "$PROFILE" --yes >/dev/null 2>&1; then
  echo "apply with missing os-release unexpectedly succeeded" >&2
  exit 1
fi

echo "bootstrap smoke: ok"
