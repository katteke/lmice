#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
mode=check
suite=trixie
architecture="$(dpkg --print-architecture 2>/dev/null || printf '%s' amd64)"
version=${LINUXMICE_ISO_VERSION:-0.1.0}
package_dir="${LINUXMICE_PACKAGE_OUTPUT_DIR:-$repo_root/dist}"
output_dir="${LINUXMICE_ISO_OUTPUT_DIR:-$repo_root/dist/iso}"
mirror="https://deb.debian.org/debian"
signing_key=""
allow_unsigned=false
source_date_epoch="${SOURCE_DATE_EPOCH:-0}"

while (($#)); do
    case "$1" in
        --check)
            mode=check
            shift
            ;;
        --build)
            mode=build
            shift
            ;;
        --package-dir)
            package_dir=${2:?--package-dir requires a value}
            shift 2
            ;;
        --output-dir)
            output_dir=${2:?--output-dir requires a value}
            shift 2
            ;;
        --suite)
            suite=${2:?--suite requires a value}
            shift 2
            ;;
        --architecture)
            architecture=${2:?--architecture requires a value}
            shift 2
            ;;
        --version)
            version=${2:?--version requires a value}
            shift 2
            ;;
        --mirror)
            mirror=${2:?--mirror requires a value}
            shift 2
            ;;
        --signing-key)
            signing_key=${2:?--signing-key requires a value}
            shift 2
            ;;
        --allow-unsigned)
            allow_unsigned=true
            shift
            ;;
        --source-date-epoch)
            source_date_epoch=${2:?--source-date-epoch requires a value}
            shift 2
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ ! $suite =~ ^[a-z0-9][a-z0-9+.-]*$ ]]; then
    echo "invalid Debian suite: $suite" >&2
    exit 2
fi
if [[ ! $architecture =~ ^[a-z0-9][a-z0-9+.-]*$ ]]; then
    echo "invalid Debian architecture: $architecture" >&2
    exit 2
fi
if [[ ! $version =~ ^[0-9][0-9A-Za-z.+:~-]*$ ]]; then
    echo "invalid LinuxMice version: $version" >&2
    exit 2
fi
if [[ ! $source_date_epoch =~ ^[0-9]+$ ]]; then
    echo "SOURCE_DATE_EPOCH must be a non-negative integer" >&2
    exit 2
fi

if [[ $package_dir != /* ]]; then
    package_dir="$repo_root/$package_dir"
fi
if [[ $output_dir != /* ]]; then
    output_dir="$repo_root/$output_dir"
fi

require_tool() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "required ISO tool is unavailable: $1" >&2
        return 1
    }
}

package_files() {
    [[ -d $package_dir ]] || return 0
    find "$package_dir" -maxdepth 1 -type f -name '*.deb' -print | sort
}

validate_package() {
    local package=$1
    local package_architecture path
    dpkg-deb --info "$package" >/dev/null
    package_architecture=$(dpkg-deb -f "$package" Architecture)
    if [[ $package_architecture != all && $package_architecture != "$architecture" ]]; then
        echo "package architecture does not match ISO target $architecture: $package ($package_architecture)" >&2
        return 1
    fi
    while IFS= read -r path; do
        case "$path" in
            ./home/*|./root/*|./var/lib/*|./var/log/*|./etc/shadow|./etc/gshadow|./etc/linuxmice/identity.env)
                echo "package contains machine or runtime state and cannot enter installer media: $package ($path)" >&2
                return 1
                ;;
        esac
    done < <(dpkg-deb --contents "$package" | awk '{print $6}')
}

require_tool dpkg-deb
require_tool jq
require_tool sha256sum
mapfile -t packages < <(package_files)
if ((${#packages[@]} == 0)); then
    if [[ $mode == check ]]; then
        echo "ISO checks passed; no .deb artifacts are present yet."
        if command -v lb >/dev/null 2>&1; then
            echo "live-build is available."
        else
            echo "live-build is not installed; ISO build remains unavailable on this host."
        fi
        exit 0
    fi
    echo "no .deb artifacts found in $package_dir; build packages first" >&2
    exit 1
fi
for package in "${packages[@]}"; do
    validate_package "$package"
done

if [[ $mode == check ]]; then
    echo "ISO checks passed for ${#packages[@]} .deb artifact(s)."
    exit 0
fi

require_tool lb
if [[ -n $signing_key ]]; then
    require_tool gpg
fi
if [[ -z $signing_key && $allow_unsigned != true ]]; then
    echo "ISO builds require --signing-key; use --allow-unsigned only for local dogfood media" >&2
    exit 1
fi
if [[ -e $output_dir ]]; then
    [[ -d $output_dir ]] || {
        echo "ISO output is not a directory: $output_dir" >&2
        exit 1
    }
    if find "$output_dir" -mindepth 1 -print -quit | grep -q .; then
        echo "ISO output must be empty before a build: $output_dir" >&2
        exit 1
    fi
else
    mkdir -p "$output_dir"
fi

build_root=$(mktemp -d "${TMPDIR:-/tmp}/linuxmice-iso.XXXXXX")
trap 'rm -rf -- "$build_root"' EXIT
mkdir -p "$build_root/config/packages.chroot"
package_manifest='[]'
for package in "${packages[@]}"; do
    filename=$(basename -- "$package")
    destination="$build_root/config/packages.chroot/$filename"
    cp -- "$package" "$destination"
    name=$(dpkg-deb -f "$destination" Package)
    package_version=$(dpkg-deb -f "$destination" Version)
    package_architecture=$(dpkg-deb -f "$destination" Architecture)
    digest=$(sha256sum "$destination" | awk '{print $1}')
    package_manifest=$(jq -cn \
        --argjson current "$package_manifest" \
        --arg file "$filename" \
        --arg name "$name" \
        --arg package_version "$package_version" \
        --arg package_architecture "$package_architecture" \
        --arg digest "sha256:$digest" \
        '$current + [{file: $file, name: $name, version: $package_version, architecture: $package_architecture, digest: $digest}]')
done

(
    cd -- "$build_root"
    export SOURCE_DATE_EPOCH="$source_date_epoch"
    lb config \
        --distribution "$suite" \
        --architectures "$architecture" \
        --archive-areas main \
        --mirror-bootstrap "$mirror" \
        --mirror-binary "$mirror" \
        --binary-images iso-hybrid \
        --debian-installer live
    lb build
)

mapfile -t images < <(find "$build_root" -maxdepth 1 -type f -name '*.iso' -print | sort)
if ((${#images[@]} != 1)); then
    echo "live-build did not produce exactly one ISO image" >&2
    exit 1
fi

iso_name="linuxmice-${suite}-${architecture}-${version}.iso"
iso_path="$output_dir/$iso_name"
cp -- "${images[0]}" "$iso_path"
iso_digest=$(sha256sum "$iso_path" | awk '{print $1}')
signature_status=unsigned
if [[ -n $signing_key ]]; then
    gpg --batch --yes --local-user "$signing_key" --armor --detach-sign \
        --output "$iso_path.asc" "$iso_path"
    signature_status=signed
fi

jq -n \
    --arg schema "linuxmice.iso-manifest.v1" \
    --arg suite "$suite" \
    --arg architecture "$architecture" \
    --arg version "$version" \
    --arg mirror "$mirror" \
    --arg source_date_epoch "$source_date_epoch" \
    --arg signature "$signature_status" \
    --arg iso_file "$iso_name" \
    --arg iso_digest "sha256:$iso_digest" \
    --argjson packages "$package_manifest" \
    '{schema_version: $schema, status: "pre-release-build", suite: $suite, architecture: $architecture, version: $version, mirror: $mirror, source_date_epoch: ($source_date_epoch | tonumber), first_boot_enrollment: "not-included", signature: $signature, iso: {file: $iso_file, digest: $iso_digest}, packages: $packages}' \
    >"$output_dir/linuxmice-iso-manifest.json"
if [[ -n $signing_key ]]; then
    gpg --batch --yes --local-user "$signing_key" --armor --detach-sign \
        --output "$output_dir/linuxmice-iso-manifest.json.asc" \
        "$output_dir/linuxmice-iso-manifest.json"
fi
echo "built LinuxMice ISO in $output_dir ($signature_status)"
