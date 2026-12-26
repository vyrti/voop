#!/bin/sh
# Cross-compile the static linux/amd64 binary on the host, then wrap it in a
# FROM scratch image. Needs zig and cargo-zigbuild (cargo install cargo-zigbuild).
#
# usage: scripts/build-image.sh git.seamon.eu/voop/voop:0.2.0
set -eu
cd "$(dirname "$0")/.."
ref=${1:?usage: $0 image:tag}
cargo zigbuild --release --target x86_64-unknown-linux-musl -j "${JOBS:-6}"
rm -rf target/image && mkdir -p target/image
cp target/x86_64-unknown-linux-musl/release/voop target/image/voop
container build --platform linux/amd64 -f Containerfile -t "$ref" target/image
echo "built $ref"
