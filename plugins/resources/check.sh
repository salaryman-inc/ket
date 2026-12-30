#!/usr/bin/env bash
set -euo pipefail
export KET_RESOURCE_BIN_DIR="${CARGO_TARGET_DIR:-$PWD/target}/release"
cargo build --locked --release -p ket-resource-markdown -p ket-resource-structured -p ket-resource-database -p ket-resource-dataset -p ket-resource-model -p ket-resource-archive -p ket-resource-pdf -p ket-resource-media -p ket-resource-vector
cargo build --locked -p ket-cli
cargo build --locked -p ket-lang --example resource_manifests
ket="${CARGO_TARGET_DIR:-$PWD/target}/debug/ket"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export KET_HOME="$scratch/home"
platform=$(rustc -vV | awk '/^host:/ {print $2}' | awk -F- '{print ($3 == "darwin" ? "macos" : $3) "-" $1}')
key=$(cargo metadata --locked --format-version 1 --no-deps |
  cargo run --locked --quiet -p ket-daemon --example resource_catalog -- test "$scratch/catalog" "$platform=$KET_RESOURCE_BIN_DIR")
python3 plugins/resources/containers.py "$ket" "$scratch" "$key" "$KET_RESOURCE_BIN_DIR" "$(dirname "$ket")/examples/resource_manifests"
mkdir "$scratch/repo"
"$ket" plugin --root "$scratch/repo" source add fixture "$scratch/catalog" --public-key "$key"
for id in markdown structured vector media; do
  if [[ $id == media ]]; then
    "$ket" plugin test "$KET_RESOURCE_BIN_DIR/$id" --fixture plugins/resources/media/fixture.wav
  else
    "$ket" plugin test "$KET_RESOURCE_BIN_DIR/$id"
  fi
done
for id in markdown structured vector media archive pdf database dataset model; do
  "$ket" plugin --root "$scratch/repo" install "$id"
done
"$ket" plugin --root "$scratch/repo" --offline bundle "$scratch/bundle"
export KET_HOME="$scratch/offline"
"$ket" plugin --root "$scratch/bundle" source add fixture "$scratch/bundle/fixture" --public-key "$key"
"$ket" plugin --root "$scratch/bundle" sync
"$ket" plugin --root "$scratch/bundle" --offline verify
cargo test --locked -p ket-lang --test resource_adapters official_resource_parity -- --ignored
cargo test --locked -p ket-cli --test plugins official_resources -- --include-ignored
cargo test --locked -p ket-server --test incremental_sync_push official_resource_server_replay -- --ignored
cargo test --locked -p ket-lang --test resource_plugins binary:: -- --ignored
bash plugins/resources/check-binary.sh
cargo test --locked -p ket-lang --test resource_adapters spatial_media -- --ignored
export KET_MEDIA_TEST_ROOT="$scratch/review"
mkdir "$KET_MEDIA_TEST_ROOT"
printf '%s' '<svg><symbol id="star">A</symbol></svg>' >"$KET_MEDIA_TEST_ROOT/icons.svg"
(cd "$KET_MEDIA_TEST_ROOT" && "$ket" init --auto-install-plugins)
cargo test --locked -p ket-daemon --test web_ui signed_vector_review -- --ignored
