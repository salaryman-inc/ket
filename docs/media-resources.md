# Media and vector resources

Use the [official resource rollout](official-resources.md) and the [v2 sandbox](resource-plugins.md). Register the trusted source independently, check its publisher key, then run `ket init --auto-install-plugins` in a new repository. A catalog entry alone does not install a package. The extensions present in the tree determine which packages are needed.

| Package | Signed grants | Extensions |
| --- | --- | --- |
| media 1.0.0 | resource, codec | png, webp, jpg, jpeg, wav, flac, mp4, mkv, woff2, tga, exr |
| vector 1.0.0 | resource | svg, gltf |

For an existing repository, discover the package with `ket plugin sync --discover --path icons.svg`, install the reviewed version with `ket plugin install vector@1.0.0`, preview `ket plugin migrate` and apply the reviewed plan. Commit the manifest and lock. Use the same process for media. Retain the graph, manifests and chunks. Recovery needs a Ket build with the v1 raster decoder. It never runs a publisher binary. Editing and verification need the pinned worker.

## What changes together

The raster worker checks the header and requests the host's versioned RGBA transform. PNG and WebP pixels become 128 × 128 tiles, clipped at the edges. Traverse a power-of-two square in northwest, northeast, southwest, southeast order and skip empty quadrants. Each leaf is a SHA-512 addressed blob with a coordinate key and a 64-bit luminance difference hash. The layout and dimensions determine the tree. The storage manifest commits to its ordered leaves through the standard Merkle tree. Semantic edits use one node per tile so disjoint writes compose and competing writes to one tile open a superposition. The document records dimensions, format, alpha and profile evidence. Diff summaries name changed tile origins.

The v1 encoder uses the locked image, PNG and WebP implementations. Preserve those encodings when upgrading dependencies. Noncanonical input includes a Zstd dictionary residual against the canonical bytes, bound to their SHA-512. Recovery checks the tile geometry, canonical digest and reconstructed pixels. Ingest verifies the original length and digest. A residual can approach the full compressed input size. Independent changes to framing can conflict even for disjoint pixels. This scheme preserves original bytes for lossy, high-depth or animated input but the tile surface represents only the decoded first RGBA8 image. Limits are 16,384 per axis, 32 megapixels, 4,095 tiles and 128 MiB for a residual target.

Media streams use the ordered chunk decoder. MP4 uses the first track's stss, stsc, stco and stsz tables, skipping large media boxes to locate moov. Matroska uses cluster markers. FLAC uses sync and header CRC. WAV uses frame-aligned rolling cuts and silence. The bounded scan covers up to 1 MiB. Larger WAV tails use aligned fixed blocks and FLAC or Matroska tails may use generic cuts. Large GOPs split at the 1 MiB chunk cap. Missing tables, unsupported indices or invalid cuts fall back to generic storage. JPEG, EXR, TGA and WOFF2 support bounded header checks and whole-file storage.

SVG IDs and glTF 2.0 mesh, material and animation names become independent entries. Unnamed bytes remain in ordered gaps. Inline glTF data URI buffer records use BlobRefs. Self-contained SVG and JSON glTF documents must fit the 1 MiB read budget. Use unique names. References include static imports, quoted HTML/Svelte paths and CSS url values. Use `./icons.svg#home` or `./scene.gltf#meshes:car` for a named target. Ket also checks local SVG use fragments. Dynamic expressions are outside this scanner. A unique, byte-identical media move in a human lens retains the document and tile identities, and rewrites static references in unchanged consumers. Ambiguous pairs are left to review.

## Asset witnesses

Commit a UTF-8 JSON array in the root file `ket.assets`. Rules apply to managed assets in the candidate graph during verification. Constraints are conjunctive. Missing requested metadata, invalid rules or rejected headers fail verification. Check and land use the same witnesses.

```json
[
  {"path":"public/**/*.png","max_bytes":256000},
  {"path":"app-icon.png","width":1024,"height":1024,"color_space":"sRGB"}
]
```

An sRGB rule requires explicit PNG sRGB evidence before image data in the first 64 KiB. A missing profile is unknown. There is no implicit size or color requirement.

## Review and testing

In `ket serve-http`, select an active superposition. Compare the first two variants side by side, swipe, adjust opacity, or inspect changed pixels and tile bounds. For a tile conflict the endpoint reads only that leaf and returns a PNG preview. Its badge reports preview bytes. WAV and FLAC use browser decoding for waveforms and A/B playback. Whole-file previews require at most 32 MiB of entries and 16 MiB of output. Unsupported previews retain the variant selector. Choose the variant, prepare the resolution and sign the canonical payload locally. The daemon checks active parents, read policy, resource verification and the ML-DSA-87 signature.

Run `bash plugins/resources/check.sh` on a sandbox host after building the language workers. It builds all nine native resource workers, signs a disposable catalog, verifies a relocated bundle, checks selective discovery and worker-free recovery, and exercises signed SVG review. The fixtures use FFmpeg testsrc2, silent FLAC, a small PCM ramp and stream-copy trims. The release workflow only prepares unsigned artifacts and detached signing inputs.
