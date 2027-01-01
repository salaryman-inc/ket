#!/usr/bin/env bash
set -euo pipefail
bins="${KET_RESOURCE_BIN_DIR:-$PWD/target/debug}"
ket="${CARGO_TARGET_DIR:-$PWD/target}/debug/ket"
fixtures="$PWD/plugins/resources/fixtures"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export KET_HOME="$scratch/home"
platform=$(rustc -vV | awk '/^host:/ {print $2}' | awk -F- '{print ($3 == "darwin" ? "macos" : $3) "-" $1}')
key=$(cargo metadata --locked --format-version 1 --no-deps |
  cargo run --locked --quiet -p ket-daemon --example resource_catalog -- test "$scratch/catalog" "$platform=$bins")
mkdir "$scratch/empty" "$scratch/repo"
"$ket" plugin --root "$scratch/repo" source add fixture "$scratch/catalog" --public-key "$key"
(
 cd "$scratch/empty"
 echo hi > NOTICE
 "$ket" init --auto-install-plugins
 for id in database dataset model; do test ! -d "$KET_HOME/plugins/$id"; done
)
cd "$scratch/repo"
for file in array.npy layer.gguf; do "$ket" plugin test "$bins/model" --fixture "$fixtures/$file"; done
for pair in database:sqlite dataset:parquet model:safetensors model:onnx; do
 file="sample.${pair#*:}"
 cp "$fixtures/$file" .
 "$ket" plugin test "$bins/${pair%:*}" --fixture "$file"
done
"$ket" init --auto-install-plugins
for id in database dataset model; do test -d "$KET_HOME/plugins/$id"; done
for ext in sqlite parquet safetensors onnx; do cp "$fixtures/sample-changed.$ext" "sample.$ext"; done
"$ket" diff --format json > "$scratch/diff"
grep -q 'price: INT32' "$scratch/diff"
grep -q 'input:x: ONNX' "$scratch/diff"
grep -q 'x: F16' "$scratch/diff"
"$ket" land -m 'Update schemas'
test ! -e .ket/daemon.json
(
 mkdir "$scratch/consumer"
 cd "$scratch/consumer"
 cp "$fixtures"/sample.* .
 cat >consumer.py <<'PYTHON'
def predict():
    return read("sample.parquet")["price"], infer("sample.onnx", "x"), load("sample.safetensors")["x"]
PYTHON
 "$ket" init --auto-install-plugins
 for ext in parquet safetensors onnx; do cp "$fixtures/sample-changed.$ext" "sample.$ext"; done
 if "$ket" check --against-frontier --json > "$scratch/conflicts"; then exit 1; fi
 grep -q 'Stale consumer predict' "$scratch/conflicts"
 for symbol in parquet::price onnx::input:x safetensors::x; do grep -q "$symbol" "$scratch/conflicts"; done
 test ! -e .ket/daemon.json
)
mv "$KET_HOME/plugins" "$scratch/uninstalled"
mv "$scratch/catalog" "$scratch/unavailable"
"$ket" checkout F0 --offline --out ../replay
for ext in sqlite parquet safetensors onnx; do cmp "$fixtures/sample.$ext" "../replay/sample.$ext"; done
"$ket" checkout F4 --offline --out ../latest
for ext in sqlite parquet safetensors onnx; do cmp "$fixtures/sample-changed.$ext" "../latest/sample.$ext"; done
test ! -e .ket/daemon.json
