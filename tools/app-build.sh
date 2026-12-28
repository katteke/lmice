#!/bin/sh
# app-build.sh [linux|linux-purego|windows|macos|macos-app|macos-install]...
# Build lmice-app, the lmice GUI in a native window (micedale/app,
# docs/desktop-app.md), into target/app/.
#
#   linux          target/app/lmice-app               cgo, WebKitGTK 4.1 and GTK 3
#   linux-purego   target/app/lmice-app               CGO_ENABLED=0, purego + GTK 3
#   windows        target/app/lmice-app.exe           CGO_ENABLED=0, WebView2, embedded icon/version
#   macos          target/app/lmice-app-darwin-arm64  cgo on macOS; purego cross-build from Linux
#   macos-app      target/app/LinuxMice.app           complete macOS .app bundle
#   macos-install  /Applications/LinuxMice.app        build in a temp dir on macOS and install
#
# Without an argument it builds linux, windows, and macos. The version is the
# commit's, as the packages' (packaging/debian/build-debs.sh). Nothing is
# installed unless macos-install is named.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/target/app
icon_png=$root/lmicego/linuxmice.png
version=$(git -C "$root" log -1 --format=%cd --date=format:%Y.%m.%d)-$(git -C "$root" rev-parse --short=10 HEAD)
ldflags="-s -w -X linuxmice/micedale/internal/gui.Version=$version"

build_macos_icns() {
	out_icns=$1
	tmp_dir=$2
	if command -v iconutil >/dev/null 2>&1 && command -v sips >/dev/null 2>&1 && [ -f "$icon_png" ]; then
		iconset=$tmp_dir/linuxmice.iconset
		mkdir -p "$iconset"
		for sz in 16 32 128 256; do
			sips -z "$sz" "$sz" "$icon_png" --out "$iconset/icon_${sz}x${sz}.png" >/dev/null
			sz2=$((sz * 2))
			if [ "$sz2" -le 256 ]; then
				sips -z "$sz2" "$sz2" "$icon_png" --out "$iconset/icon_${sz}x${sz}@2x.png" >/dev/null
			fi
		done
		iconutil -c icns "$iconset" -o "$out_icns"
	fi
}

write_macos_bundle() {
	bin_src=$1
	app_dir=$2
	tmp_dir=$3
	rm -rf "$app_dir"
	mkdir -p "$app_dir/Contents/MacOS" "$app_dir/Contents/Resources/components"
	cp -f "$bin_src" "$app_dir/Contents/MacOS/LinuxMice"
	chmod 0755 "$app_dir/Contents/MacOS/LinuxMice"
	if [ -d "$root/components" ]; then
		cp -f "$root"/components/*.toml "$app_dir/Contents/Resources/components/"
	fi
	build_macos_icns "$app_dir/Contents/Resources/linuxmice.icns" "$tmp_dir"
	cat >"$app_dir/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>LinuxMice</string>
  <key>CFBundleIdentifier</key><string>org.linuxmice.App</string>
  <key>CFBundleName</key><string>LinuxMice</string>
  <key>CFBundleDisplayName</key><string>LinuxMice</string>
  <key>CFBundleVersion</key><string>${version}</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleIconFile</key><string>linuxmice</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
	if command -v codesign >/dev/null 2>&1; then
		codesign --force --sign - "$app_dir" >/dev/null 2>&1
	fi
}

[ $# -gt 0 ] || set -- linux windows macos
mkdir -p "$out"

for target in "$@"; do
	case $target in
	linux)
		(cd "$root/micedale/app" && CGO_ENABLED=1 GOOS=linux go build -trimpath -tags gtk3 -ldflags "$ldflags" -o "$out/lmice-app" .)
		echo "$out/lmice-app"
		;;
	linux-purego)
		(cd "$root/micedale/app" && CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH:-amd64}" go build -trimpath -tags "purego gtk3" -ldflags "$ldflags" -o "$out/lmice-app" .)
		echo "$out/lmice-app"
		;;
	windows)
		# windowsgui: no console window beside the app's own; embed icon and
		# version metadata via lmicego/cmd/winres in a temporary copy so the
		# checkout stays untouched.
		tmp_win=$(mktemp -d)
		cleanup_win() {
			rm -f "$root/micedale/app/rsrc_windows_amd64.syso"
			rm -rf "$tmp_win"
		}
		trap cleanup_win EXIT INT TERM
		r=0
		{
			(cd "$root/lmicego" && env -u GOOS -u GOARCH go run ./cmd/winres -name lmice-app -version "$version" -o "$tmp_win/rsrc_windows_amd64.syso" >/dev/null)
			cp -f "$tmp_win/rsrc_windows_amd64.syso" "$root/micedale/app/rsrc_windows_amd64.syso"
			(cd "$root/micedale/app" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$ldflags -H windowsgui" -o "$out/lmice-app.exe" .)
		} || r=1
		cleanup_win
		trap - EXIT INT TERM
		[ "$r" -eq 0 ] || exit "$r"
		echo "$out/lmice-app.exe"
		;;
	macos)
		if [ "$(uname -s)" = "Darwin" ]; then
			(cd "$root/micedale/app" && CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$ldflags" -o "$out/lmice-app-darwin-arm64" .)
		else
			(cd "$root/micedale/app" && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -tags purego -ldflags "$ldflags" -o "$out/lmice-app-darwin-arm64" .)
		fi
		echo "$out/lmice-app-darwin-arm64"
		;;
	macos-app)
		bin_path=$out/lmice-app-darwin-arm64
		if [ ! -x "$bin_path" ]; then
			"$0" macos >/dev/null
		fi
		tmp_mac=$(mktemp -d)
		write_macos_bundle "$bin_path" "$out/LinuxMice.app" "$tmp_mac"
		rm -rf "$tmp_mac"
		echo "$out/LinuxMice.app"
		;;
	macos-install)
		if [ "$(uname -s)" != "Darwin" ]; then
			echo "app-build.sh: macos-install must be run on macOS" >&2
			exit 2
		fi
		tmp_inst=$(mktemp -d)
		r=0
		{
			(cd "$root/micedale/app" && CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$ldflags" -o "$tmp_inst/LinuxMice" .)
			write_macos_bundle "$tmp_inst/LinuxMice" "$tmp_inst/LinuxMice.app" "$tmp_inst"
			install_dest=/Applications/LinuxMice.app
			backup_dir="${XDG_CONFIG_HOME:-$HOME/.config}/linuxmice"
			backup_path="$backup_dir/LinuxMice.app.bak-$(date +%Y-%m-%d)"
			if [ -d "$install_dest" ] && [ ! -e "$backup_path" ]; then
				mkdir -p "$backup_dir"
				cp -a "$install_dest" "$backup_path"
			fi
			rm -rf "$install_dest"
			cp -a "$tmp_inst/LinuxMice.app" "$install_dest"
			codesign --verify --deep --strict "$install_dest"
		} || r=1
		rm -rf "$tmp_inst"
		[ "$r" -eq 0 ] || exit "$r"
		echo "/Applications/LinuxMice.app"
		;;
	*)
		echo "app-build.sh: unknown target $target (linux, linux-purego, windows, macos, macos-app, or macos-install)" >&2
		exit 2
		;;
	esac
done
