#!/usr/bin/env bash
# Smoke test the extracted test-only distribution under isolated publisher trust.
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
tar -xzf "$1" -C "$scratch"
root="$scratch/ket-full"
ket="$root/bin/$2/ket"
export KET_HOME="$scratch/home"
unset KET_SIGNING_KEY KET_AUTO_INSTALL_PLUGINS
mkdir "$scratch/project"
cd "$scratch/project"
printf 'export function price(): number { return 42; }\n' > price.ts
printf 'pub fn tax() -> i32 { 2 }\n' > lib.rs
printf 'def cost():\n    return 3\n' > cost.py
printf '<script lang="ts">\nexport function count(): number { return 1; }\n</script>\n\n<p>{count()}</p>\n' > Page.svelte
printf 'namespace demo\nfn answer() -> u64 { 42 }\n' > answer.blood
"$ket" plugin source add languages "$root/registry" --public-key "$(cat "$root/registry/TEST-PUBLISHER")"
"$ket" init --auto-install-plugins
cmp ket.plugins "$root/registry/ket.plugins"
"$ket" plugin verify
mv "$root/registry" "$scratch/disconnected"
"$ket" plugin sync --offline
"$ket" checkout F0 --out ../restored --offline
for file in price.ts lib.rs cost.py Page.svelte answer.blood; do
  cmp "$file" "../restored/$file"
done
