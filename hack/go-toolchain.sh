#!/usr/bin/env bash
# Build the pinned upstream compiler for ML-DSA TLS interoperability with OpenSSL.
set -euo pipefail

revision=a28ebaf5c59c5b52f03ae5ce31a1058be0cdf10e
archive_sha256=3da512d19ab8d80e920d5553d15c6aba21a262045e3595cb4c90acfd4d94f491
version=go1.28-a28ebaf5c59c
destination="${1:?pass the installation directory}"
mkdir -p -- "$(dirname -- "$destination")"
destination="$(cd "$(dirname -- "$destination")" && pwd)/$(basename -- "$destination")"
if [[ -e "$destination" ]]; then
    [[ "$(GOTOOLCHAIN=local "$destination/bin/go" env GOVERSION)" == "$version" ]]
    exit
fi

scratch="$(mktemp -d "${destination}.XXXXXXXX")"
trap 'rm -r -- "$scratch"' EXIT
cd "$scratch"
bootstrap="$(GOWORK=off GOTOOLCHAIN=go1.27.4 go env GOROOT)"
curl --fail --silent --show-error --location --max-time 300 --retry 2 \
    "https://codeload.github.com/golang/go/tar.gz/$revision" -o go.tar.gz
printf '%s  go.tar.gz\n' "$archive_sha256" | shasum -a 256 --check
mkdir go
tar -xzf go.tar.gz --strip-components=1 -C go
printf '%s\n' "$version" > go/VERSION
(
    cd go/src
    GOROOT_BOOTSTRAP="$bootstrap" GOENV=off GOWORK=off GOTOOLCHAIN=local ./make.bash
)
[[ "$(GOTOOLCHAIN=local "$scratch/go/bin/go" env GOVERSION)" == "$version" ]]
mv -- "$scratch/go" "$destination"
