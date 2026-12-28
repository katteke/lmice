#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
mode=build
suite=trixie
component=main
architecture="$(dpkg --print-architecture 2>/dev/null || printf '%s' amd64)"
package_dir="${LINUXMICE_PACKAGE_OUTPUT_DIR:-$repo_root/dist}"
output_dir="${LINUXMICE_REPOSITORY_OUTPUT_DIR:-$repo_root/dist/repository}"
signing_key=""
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
        --component)
            component=${2:?--component requires a value}
            shift 2
            ;;
        --architecture)
            architecture=${2:?--architecture requires a value}
            shift 2
            ;;
        --signing-key)
            signing_key=${2:?--signing-key requires a value}
            shift 2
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
if [[ ! $component =~ ^[a-z0-9][a-z0-9+.-]*$ ]]; then
    echo "invalid Debian component: $component" >&2
    exit 2
fi
if [[ ! $architecture =~ ^[a-z0-9][a-z0-9+.-]*$ ]]; then
    echo "invalid Debian architecture: $architecture" >&2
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

require_tools() {
    local tool
    for tool in apt-ftparchive dpkg-deb jq sha256sum md5sum stat date; do
        command -v "$tool" >/dev/null 2>&1 || {
            echo "required release tool is unavailable: $tool" >&2
            return 1
        }
    done
    if [[ -n $signing_key ]]; then
        command -v gpg >/dev/null 2>&1 || {
            echo "required release tool is unavailable: gpg" >&2
            return 1
        }
    fi
}

package_files() {
    [[ -d $package_dir ]] || return 0
    find "$package_dir" -maxdepth 1 -type f -name '*.deb' -print | sort
}

validate_package() {
    local package=$1
    [[ -f $package ]] || {
        echo "package is not a regular file: $package" >&2
        return 1
    }
    local name version package_architecture
    name=$(dpkg-deb -f "$package" Package)
    version=$(dpkg-deb -f "$package" Version)
    package_architecture=$(dpkg-deb -f "$package" Architecture)
    [[ $name =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || {
        echo "package has an invalid Debian name: $package" >&2
        return 1
    }
    [[ -n $version && $package_architecture =~ ^[a-z0-9][a-z0-9+.-]*$ ]] || {
        echo "package metadata is incomplete: $package" >&2
        return 1
    }
}

require_tools
mapfile -t packages < <(package_files)
if ((${#packages[@]} == 0)); then
    if [[ $mode == check ]]; then
        echo "APT repository checks passed; no .deb artifacts are present yet."
        exit 0
    fi
    echo "no .deb artifacts found in $package_dir; build packages first" >&2
    exit 1
fi
for package in "${packages[@]}"; do
    validate_package "$package"
done

if [[ $mode == check ]]; then
    echo "APT repository checks passed for ${#packages[@]} .deb artifact(s)."
    exit 0
fi

if [[ -e $output_dir ]]; then
    [[ -d $output_dir ]] || {
        echo "repository output is not a directory: $output_dir" >&2
        exit 1
    }
    if find "$output_dir" -mindepth 1 -print -quit | grep -q .; then
        echo "repository output must be empty before a build: $output_dir" >&2
        exit 1
    fi
else
    mkdir -p "$output_dir"
fi

stage=$(mktemp -d "${TMPDIR:-/tmp}/linuxmice-apt-repository.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT

binary_dir="$stage/dists/$suite/$component/binary-$architecture"
pool_dir="$stage/pool/$component"
mkdir -p "$binary_dir" "$pool_dir"
package_manifest='[]'
for package in "${packages[@]}"; do
    filename=$(basename -- "$package")
    destination="$pool_dir/$filename"
    cp -- "$package" "$destination"
    name=$(dpkg-deb -f "$destination" Package)
    version=$(dpkg-deb -f "$destination" Version)
    package_architecture=$(dpkg-deb -f "$destination" Architecture)
    digest=$(sha256sum "$destination" | awk '{print $1}')
    package_manifest=$(jq -cn \
        --argjson current "$package_manifest" \
        --arg file "pool/$component/$filename" \
        --arg name "$name" \
        --arg version "$version" \
        --arg package_architecture "$package_architecture" \
        --arg digest "sha256:$digest" \
        '$current + [{file: $file, name: $name, version: $version, architecture: $package_architecture, digest: $digest}]')
done

(cd -- "$stage" && apt-ftparchive packages pool) >"$binary_dir/Packages"
gzip -n -9 -c "$binary_dir/Packages" >"$binary_dir/Packages.gz"

release_dir="$stage/dists/$suite"
release_date=$(date -u -d "@$source_date_epoch" '+%a, %d %b %Y %H:%M:%S +0000')
release="$release_dir/Release"
{
    printf 'Origin: LinuxMice\n'
    printf 'Label: LinuxMice\n'
    printf 'Suite: %s\n' "$suite"
    printf 'Codename: %s\n' "$suite"
    printf 'Date: %s\n' "$release_date"
    printf 'Architectures: %s\n' "$architecture"
    printf 'Components: %s\n' "$component"
    printf 'Description: LinuxMice signed package channel\n'
    printf 'MD5Sum:\n'
    while IFS= read -r file; do
        relative=${file#"$release_dir/"}
        printf ' %s %s %s\n' \
            "$(md5sum "$file" | awk '{print $1}')" \
            "$(stat -c '%s' "$file")" \
            "$relative"
    done < <(find "$release_dir" -type f ! -name Release ! -name InRelease ! -name Release.gpg -print | sort)
    printf 'SHA256:\n'
    while IFS= read -r file; do
        relative=${file#"$release_dir/"}
        printf ' %s %s %s\n' \
            "$(sha256sum "$file" | awk '{print $1}')" \
            "$(stat -c '%s' "$file")" \
            "$relative"
    done < <(find "$release_dir" -type f ! -name Release ! -name InRelease ! -name Release.gpg -print | sort)
} >"$release"

signature_status=unsigned
if [[ -n $signing_key ]]; then
    gpg --batch --yes --local-user "$signing_key" --armor --clearsign \
        --output "$release_dir/InRelease" "$release"
    gpg --batch --yes --local-user "$signing_key" --armor --detach-sign \
        --output "$release_dir/Release.gpg" "$release"
    signature_status=signed
fi

jq -n \
    --arg schema "linuxmice.apt-repository-manifest.v1" \
    --arg suite "$suite" \
    --arg component "$component" \
    --arg architecture "$architecture" \
    --arg source_date_epoch "$source_date_epoch" \
    --arg signature "$signature_status" \
    --argjson packages "$package_manifest" \
    '{schema_version: $schema, suite: $suite, component: $component, architecture: $architecture, source_date_epoch: ($source_date_epoch | tonumber), signature: $signature, packages: $packages}' \
    >"$stage/repository-manifest.json"

cp -a "$stage"/. "$output_dir"/
echo "built LinuxMice APT repository in $output_dir ($signature_status)"
