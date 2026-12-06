#!/usr/bin/env bash
set -euo pipefail

release_tag="${1:-}"
if [[ ! "$release_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo "Release tag must use the form v<major>.<minor>.<patch>[-prerelease][+build]" >&2
    exit 1
fi
release_version="${release_tag#v}"

sed -E "s/^version = \"[^\"]+\"/version = \"${release_version}\"/" Cargo.toml > Cargo.toml.new
mv Cargo.toml.new Cargo.toml
awk -v version="$release_version" '
    $0 == "[[package]]" { ipflare = 0 }
    $0 == "name = \"ipflare\"" { ipflare = 1 }
    ipflare && $0 ~ /^version = "/ {
        print "version = \"" version "\""
        ipflare = 0
        next
    }
    { print }
' Cargo.lock > Cargo.lock.new
mv Cargo.lock.new Cargo.lock
cargo metadata --locked --no-deps --format-version 1 >/dev/null
