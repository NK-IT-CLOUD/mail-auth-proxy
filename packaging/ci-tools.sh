#!/usr/bin/env bash
# Pinned, checksum-verified packaging tools for CI: nfpm, cargo-auditable and
# cargo-about into $RUNNER_TEMP/bin, which is added to the job's PATH (downloads
# through ci-fetch.sh).
set -euo pipefail
fetch=$(cd "$(dirname "$0")" && pwd)/ci-fetch.sh
bin=$RUNNER_TEMP/bin
mkdir -p "$bin"
cd "$RUNNER_TEMP"
get() { # url sha256
    "$fetch" "$1" "$2"
}
get https://github.com/goreleaser/nfpm/releases/download/v2.49.0/nfpm_2.49.0_Linux_x86_64.tar.gz \
    2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7
tar -xzf nfpm_2.49.0_Linux_x86_64.tar.gz -C "$bin" nfpm
get https://github.com/rust-secure-code/cargo-auditable/releases/download/v0.7.8/cargo-auditable-x86_64-unknown-linux-musl.tar.xz \
    6de0005fc0d414551da45d679bca258565d521ff8ee51c9da10ceed6b957a033
tar -xJf cargo-auditable-x86_64-unknown-linux-musl.tar.xz -C "$bin" --strip-components=1 \
    cargo-auditable-x86_64-unknown-linux-musl/cargo-auditable
get https://github.com/EmbarkStudios/cargo-about/releases/download/0.9.3/cargo-about-0.9.3-x86_64-unknown-linux-musl.tar.gz \
    3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4
tar -xzf cargo-about-0.9.3-x86_64-unknown-linux-musl.tar.gz -C "$bin" --strip-components=1 \
    cargo-about-0.9.3-x86_64-unknown-linux-musl/cargo-about
echo "$bin" >> "$GITHUB_PATH"
