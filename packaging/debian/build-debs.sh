#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
definitions="$script_dir/packages"
mode=build
build_binaries=0
version=${LINUXMICE_PACKAGE_VERSION:-1.0.0}
output_dir=${LINUXMICE_PACKAGE_OUTPUT_DIR:-"$repo_root/dist"}
binary_dir=${LINUXMICE_PACKAGE_BINARY_DIR:-"$repo_root/target/release"}
binary_dir_set=0
selected=()

usage() {
    cat <<'USAGE'
usage: build-debs.sh [--check] [--build] [--version V] [--output-dir DIR]
                     [--binary-dir DIR] [PACKAGE...]

Builds the .deb packages under packaging/debian/packages (all of them, or
the PACKAGEs named) from the binaries in target/release.
  --check        only check the package definitions; builds nothing
  --build        first build the binaries those packages need, for release
                 and without this machine's paths (Go -trimpath); needs go
  --binary-dir   take the binaries from DIR instead (not with --build)
Example: build-debs.sh --build linuxmice-cli linuxmice-gui
USAGE
}

while (($#)); do
    case "$1" in
        --check)
            mode=check
            shift
            ;;
        --build)
            build_binaries=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        --version)
            version=${2:?--version requires a value}
            shift 2
            ;;
        --output-dir)
            output_dir=${2:?--output-dir requires a value}
            shift 2
            ;;
        --binary-dir)
            binary_dir=${2:?--binary-dir requires a value}
            if [[ $binary_dir != /* ]]; then
                binary_dir="$repo_root/$binary_dir"
            fi
            binary_dir_set=1
            shift 2
            ;;
        -*)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            [[ $1 =~ ^[a-z0-9][a-z0-9+.-]*$ && -d $definitions/$1 ]] || {
                echo "unknown package: $1 (packaging/debian/packages lists them)" >&2
                exit 2
            }
            selected+=("$1")
            shift
            ;;
    esac
done
if ((build_binaries && binary_dir_set)); then
    echo "--build writes target/release; --binary-dir is for binaries built elsewhere" >&2
    exit 2
fi

if [[ ! $version =~ ^[0-9][0-9A-Za-z.+:~-]*$ ]]; then
    echo "invalid Debian version: $version" >&2
    exit 2
fi

architecture=$(dpkg --print-architecture 2>/dev/null || true)
if [[ -z $architecture ]]; then
    architecture=$(uname -m)
fi

validate_entry() {
    local package=$1 source=$2 destination=$3 file_mode=$4
    if [[ -z $source || -z $destination || -z $file_mode ]]; then
        echo "$package: malformed files.list entry" >&2
        return 1
    fi
    # A link to a file beside it: `link:NAME|/usr/bin/LINK|link`.
    if [[ $file_mode == link ]]; then
        if [[ ! $source =~ ^link:[A-Za-z0-9._-]+$ || $destination != /usr/* ]]; then
            echo "$package: a link entry is link:NAME (a file beside it) into /usr: $source" >&2
            return 1
        fi
        return 0
    fi
    if [[ $source = /* || $source = .. || $source = ../* || $source = */../* || $source = */.. ]]; then
        echo "$package: source must stay inside the repository: $source" >&2
        return 1
    fi
    case "/$source/" in
        */private/*|*/.git/*|*/target/debug/*)
            echo "$package: forbidden private or development source: $source" >&2
            return 1
            ;;
    esac
    case "$source" in
        *.pem|*.key|*.sqlite|*.sqlite3|*.db)
            echo "$package: key or runtime-data source is forbidden: $source" >&2
            return 1
            ;;
    esac
    if [[ $destination != /* || $destination == /var/lib/* || $destination == /home/* || $destination == /root/* ]]; then
        echo "$package: unsafe package destination: $destination" >&2
        return 1
    fi
    if [[ ! $file_mode =~ ^0?[0-7]{3,4}$ ]]; then
        echo "$package: invalid file mode: $file_mode" >&2
        return 1
    fi
    if [[ ! -e "$repo_root/$source" && $source != target/release/* ]]; then
        echo "$package: declared source does not exist: $source" >&2
        return 1
    fi
    # A folder (source and destination ending in /): each .toml file in it.
    if [[ $source == */ ]] && [[ ! -d "$repo_root/$source" || $destination != */ ]]; then
        echo "$package: a folder entry needs a folder and a destination ending in /: $source" >&2
        return 1
    fi
}

build_package() {
    local definition=$1
    local package
    package=$(basename -- "$definition")
    local control="$definition/control"
    local file_list="$definition/files.list"
    [[ -f $control ]] || { echo "$package: missing control" >&2; return 1; }
    [[ -f $file_list ]] || { echo "$package: missing files.list" >&2; return 1; }
    grep -q "^Package: $package$" "$control" || {
        echo "$package: control Package field does not match directory" >&2
        return 1
    }
    for maintainer_script in preinst postinst prerm postrm; do
        if [[ -f "$definition/$maintainer_script" ]]; then
            [[ -x "$definition/$maintainer_script" ]] || {
                echo "$package: $maintainer_script must be executable" >&2
                return 1
            }
            sh -n "$definition/$maintainer_script"
        fi
    done

    while IFS='|' read -r source destination file_mode; do
        [[ -z $source || $source == \#* ]] && continue
        validate_entry "$package" "$source" "$destination" "$file_mode"
    done < "$file_list"

    [[ $mode == check ]] && return 0

    local stage
    stage=$(mktemp -d "${TMPDIR:-/tmp}/linuxmice-deb.XXXXXX")
    # The package's root entry is /: 0755, not mktemp's 0700.
    chmod 0755 "$stage"
    local package_architecture=$architecture
    if grep -q '^Architecture: all$' "$control"; then
        package_architecture=all
    fi
    mkdir -p "$stage/DEBIAN"
    sed -e "s/@VERSION@/$version/g" -e "s/@ARCH@/$package_architecture/g" \
        "$control" > "$stage/DEBIAN/control"
    chmod 0644 "$stage/DEBIAN/control"
    for maintainer_script in preinst postinst prerm postrm; do
        if [[ -f "$definition/$maintainer_script" ]]; then
            install -m 0755 "$definition/$maintainer_script" \
                "$stage/DEBIAN/$maintainer_script"
        fi
    done
    while IFS='|' read -r source destination file_mode; do
        [[ -z $source || $source == \#* ]] && continue
        if [[ $file_mode == link ]]; then
            mkdir -p "$stage${destination%/*}"
            ln -s "${source#link:}" "$stage$destination"
            continue
        fi
        local source_path="$repo_root/$source"
        if [[ $source == target/release/* ]]; then
            source_path="$binary_dir/${source#target/release/}"
        fi
        if [[ ! -e $source_path ]]; then
            echo "$package: build source is missing: $source_path" >&2
            rm -rf -- "$stage"
            return 1
        fi
        if [[ $source == */ ]]; then
            local file
            for file in "$source_path"*.toml; do
                install -D -m "$file_mode" "$file" "$stage$destination${file##*/}"
            done
            continue
        fi
        install -D -m "$file_mode" "$source_path" "$stage$destination"
    done < "$file_list"
    mkdir -p "$output_dir"
    dpkg-deb --root-owner-group --build "$stage" \
        "$output_dir/${package}_${version}_${package_architecture}.deb"
    rm -rf -- "$stage"
}

# The release binaries the packages stage, built without this machine's
# paths (Go -trimpath). Go is also looked for where go.dev's tarball puts it.
build_release() {
    local go_modules=() binary
    for binary in "$@"; do
        case $binary in
            # The sign-in service: Go since ADR 0124, a product of its own,
            # built from its repository beside this one
            # (or LMIDENTITYD_SOURCE).
            lmidentityd) go_modules+=(identity) ;;
            lmice-go) go_modules+=(lmicego) ;;
            lmice-root) go_modules+=(lmice-root) ;;
            micedale) go_modules+=(micedale) ;;
            *)
                echo "no build recipe for target/release/$binary" >&2
                return 1
                ;;
        esac
    done
    export PATH="$PATH:/usr/local/go/bin"
    # The Go binaries' version, named like lmice's own (YYYY.MM.DD-COMMIT).
    local stamp=$version
    local committed=
    if git -C "$repo_root" rev-parse -q --verify HEAD >/dev/null 2>&1; then
        stamp=$(git -C "$repo_root" log -1 --format=%cd --date=format:%Y.%m.%d)-$(git -C "$repo_root" rev-parse --short=10 HEAD)
        committed=$(git -C "$repo_root" log -1 --format=%ct)
    fi
    local module variable directory package built extra_ldflags
    for module in "${go_modules[@]}"; do
        directory=$module package=. built=$stamp extra_ldflags=
        case $module in
            lmicego)
                binary=lmice-go variable=main.Version
                [[ -n $committed ]] && extra_ldflags=" -X main.Committed=$committed"
                ;;
            # The root helper (ADR 0108): its own main in the same module.
            lmice-root) binary=lmice-root variable=main.Version directory=lmicego package=./cmd/lmice-root ;;
            micedale) binary=micedale variable=linuxmice/micedale/internal/gui.Version ;;
            identity)
                binary=lmidentityd variable=main.Version
                directory=${LMIDENTITYD_SOURCE:-$repo_root/../lmidentityd}
                if [[ ! -f $directory/go.mod ]]; then
                    echo "no lmidentityd checkout at $directory (its own repository; set LMIDENTITYD_SOURCE)" >&2
                    return 1
                fi
                # Its version is its own repository's commit.
                if git -C "$directory" rev-parse -q --verify HEAD >/dev/null 2>&1; then
                    built=$(git -C "$directory" log -1 --format=%cd --date=format:%Y.%m.%d)-$(git -C "$directory" rev-parse --short=10 HEAD)
                fi
                ;;
        esac
        [[ $directory == /* ]] || directory=$repo_root/$directory
        (cd "$directory" && CGO_ENABLED=0 go build -trimpath \
            -ldflags "-s -w -X $variable=$built$extra_ldflags" -o "$repo_root/target/release/$binary" "$package")
    done
}

packages=()
if ((${#selected[@]})); then
    for package in "${selected[@]}"; do packages+=("$definitions/$package"); done
else
    identity_src=${LMIDENTITYD_SOURCE:-$repo_root/../lmidentityd}
    for definition in "$definitions"/*; do
        if [[ -d $definition ]]; then
            if [[ $mode == build && $(basename "$definition") == linuxmice-identity && ! -f $identity_src/go.mod ]]; then
                echo "skipping linuxmice-identity: no lmidentityd checkout at $identity_src (pass linuxmice-identity with LMIDENTITYD_SOURCE to build it)" >&2
                continue
            fi
            packages+=("$definition")
        fi
    done
fi
((${#packages[@]})) || { echo "no package definitions found" >&2; exit 1; }

if [[ $mode == build ]] && ((build_binaries)); then
    needed=()
    for definition in "${packages[@]}"; do
        while IFS='|' read -r source _; do
            if [[ $source == target/release/* ]]; then needed+=("${source#target/release/}"); fi
        done < "$definition/files.list"
    done
    if ((${#needed[@]})); then build_release "${needed[@]}"; fi
fi

for definition in "${packages[@]}"; do
    build_package "$definition"
done

if [[ $mode == check ]]; then
    echo "Debian package definitions passed policy checks."
fi
