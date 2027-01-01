#!/bin/sh
set -eu

REPO="salaryman-inc/ket"
VERSION="${KET_VERSION:-latest}"
INSTALL_DIR="${KET_INSTALL_DIR:-${HOME}/.local/bin}"
BASE_URL="${KET_INSTALL_BASE_URL:-}"
TARGET_OVERRIDE="${KET_INSTALL_TARGET:-}"
PUBKEY_PATH="${KET_RELEASE_PUBKEY:-}"
VERIFIER_BIN="${KET_VERIFIER_BIN:-}"
REQUIRE_ATTESTATION="${KET_REQUIRE_ATTESTATION:-0}"
ALLOW_CHECKSUM_ONLY="${KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY:-0}"
PINNED_RELEASE_PUBKEY_JSON="${KET_PINNED_RELEASE_PUBKEY_JSON:-}"

usage() {
    cat <<'EOF'
Install ket from verified GitHub Release archives.

Usage:
  install.sh [options]

Options:
  --version <tag>                  Release tag to install (e.g. v0.2.0 or latest; default: latest)
  --dir <path>                     Destination directory for the ket binary (default: ~/.local/bin)
  --repo <owner/repo>              GitHub repository (default: salaryman-inc/ket)
  --base-url <url>                 Override base download URL (https:// or local file:// mirror)
  --pubkey <path>                  Pinned out-of-band RFC 8554 LMS/HSS release public key JSON file
  --verifier <path>                Pre-installed trusted ket binary for offline LMS/HSS verification
  --require-attestation            Fail closed unless cryptographic LMS/HSS attestation succeeds
  --allow-unverified-checksum-only Explicitly opt in to SHA512SUMS-only verification without a pinned root
  -h, --help                       Show this help message

Environment variables:
  KET_VERSION                      Same as --version
  KET_INSTALL_DIR                  Same as --dir
  KET_INSTALL_BASE_URL             Same as --base-url
  KET_RELEASE_PUBKEY               Same as --pubkey
  KET_VERIFIER_BIN                 Same as --verifier
  KET_REQUIRE_ATTESTATION          Set to 1 for --require-attestation
  KET_ALLOW_UNVERIFIED_CHECKSUM_ONLY Set to 1 for --allow-unverified-checksum-only
  KET_PINNED_RELEASE_PUBKEY_JSON   Optional inline pinned RFC 8554 LMS/HSS public key JSON
EOF
}

fail() {
    printf 'ket install error: %s\n' "$1" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] || fail "--version requires a value"
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#--version=}"
            shift
            ;;
        --dir)
            [ "$#" -ge 2 ] || fail "--dir requires a value"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --dir=*)
            INSTALL_DIR="${1#--dir=}"
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || fail "--repo requires a value"
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#--repo=}"
            shift
            ;;
        --base-url)
            [ "$#" -ge 2 ] || fail "--base-url requires a value"
            BASE_URL="$2"
            shift 2
            ;;
        --base-url=*)
            BASE_URL="${1#--base-url=}"
            shift
            ;;
        --pubkey)
            [ "$#" -ge 2 ] || fail "--pubkey requires a value"
            PUBKEY_PATH="$2"
            shift 2
            ;;
        --pubkey=*)
            PUBKEY_PATH="${1#--pubkey=}"
            shift
            ;;
        --verifier)
            [ "$#" -ge 2 ] || fail "--verifier requires a value"
            VERIFIER_BIN="$2"
            shift 2
            ;;
        --verifier=*)
            VERIFIER_BIN="${1#--verifier=}"
            shift
            ;;
        --require-attestation)
            REQUIRE_ATTESTATION="1"
            shift
            ;;
        --allow-unverified-checksum-only)
            ALLOW_CHECKSUM_ONLY="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown option: $1 (run with --help)"
            ;;
    esac
done

detect_target() {
    if [ -n "$TARGET_OVERRIDE" ]; then
        printf '%s' "$TARGET_OVERRIDE"
        return
    fi
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64) printf 'x86_64-unknown-linux-gnu' ;;
                aarch64|arm64) printf 'aarch64-unknown-linux-gnu' ;;
                *) fail "unsupported Linux architecture: $arch" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64|aarch64) printf 'aarch64-apple-darwin' ;;
                x86_64|amd64) printf 'x86_64-apple-darwin' ;;
                *) fail "unsupported macOS architecture: $arch" ;;
            esac
            ;;
        *)
            fail "unsupported operating system: $os (on Windows, use packaging/install.ps1)"
            ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    case "$url" in
        file://*)
            local_path="${url#file://}"
            [ -f "$local_path" ] || fail "local file not found: $local_path"
            cp "$local_path" "$dest"
            ;;
        https://*)
            if command -v curl >/dev/null 2>&1; then
                curl --proto '=https' --tlsv1.2 -fsSL "$url" -o "$dest"
            elif command -v wget >/dev/null 2>&1; then
                wget --https-only --secure-protocol=TLSv1_2 -qO "$dest" "$url"
            else
                fail "neither curl nor wget is installed"
            fi
            ;;
        *)
            fail "refusing insecure download URL (must be https:// or local file://): $url"
            ;;
    esac
}

resolve_latest_tag() {
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    meta_file="$1"
    download_file "$api_url" "$meta_file"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$meta_file" | head -n 1)"
    [ -n "$tag" ] || fail "could not determine latest release tag from $api_url"
    printf '%s' "$tag"
}

compute_sha512() {
    file="$1"
    if command -v sha512sum >/dev/null 2>&1; then
        sha512sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 512 "$file" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha512 "$file" | awk '{print tolower($NF)}'
    else
        fail "no SHA-512 tool found (need sha512sum, shasum, or openssl)"
    fi
}

extract_json_string() {
    json_file="$1"
    field="$2"
    tr -d '\r\n' < "$json_file" | sed -n "s/.*\"${field}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

if [ "$REQUIRE_ATTESTATION" = "1" ] && [ "$ALLOW_CHECKSUM_ONLY" = "1" ]; then
    fail "cannot combine --require-attestation with --allow-unverified-checksum-only"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM HUP

if [ "$VERSION" = "latest" ]; then
    if [ -n "$BASE_URL" ]; then
        fail "--version must be specified explicitly when using --base-url"
    fi
    VERSION="$(resolve_latest_tag "$TMP_DIR/latest.json")"
fi

case "$VERSION" in
    v*) ;;
    *) VERSION="v${VERSION}" ;;
esac

if ! printf '%s' "$VERSION" | grep -Eq '^v[0-9A-Za-z._-]+$'; then
    fail "invalid release version format: $VERSION"
fi

TARGET="$(detect_target)"
ARCHIVE="ket-${VERSION}-${TARGET}.tar.gz"

if [ -n "$BASE_URL" ]; then
    BASE_URL="${BASE_URL%/}"
else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE}"
SUMS_PATH="${TMP_DIR}/SHA512SUMS"

printf 'Downloading %s...\n' "$ARCHIVE"
download_file "${BASE_URL}/${ARCHIVE}" "$ARCHIVE_PATH"
download_file "${BASE_URL}/SHA512SUMS" "$SUMS_PATH"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '
    {
        name = $2
        sub(/^\*/, "", name)
        if (name == f) {
            print tolower($1)
            exit
        }
    }
' "$SUMS_PATH")"

if [ -z "$EXPECTED_SHA" ]; then
    fail "checksum entry for ${ARCHIVE} not found in SHA512SUMS"
fi

if ! printf '%s' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{128}$'; then
    fail "malformed SHA-512 checksum in SHA512SUMS for ${ARCHIVE}"
fi

ACTUAL_SHA="$(compute_sha512 "$ARCHIVE_PATH")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    fail "SHA-512 verification FAILED for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})"
fi
printf 'Verified SHA-512 checksum for %s\n' "$ARCHIVE"

PUBKEY_FILE=""
if [ -n "$PUBKEY_PATH" ]; then
    [ -f "$PUBKEY_PATH" ] || fail "pinned release public key not found: $PUBKEY_PATH"
    PUBKEY_FILE="$PUBKEY_PATH"
elif [ -n "$PINNED_RELEASE_PUBKEY_JSON" ] && [ "$ALLOW_CHECKSUM_ONLY" != "1" ]; then
    PUBKEY_FILE="${TMP_DIR}/pinned-release.pub"
    printf '%s' "$PINNED_RELEASE_PUBKEY_JSON" > "$PUBKEY_FILE"
fi

if [ "$REQUIRE_ATTESTATION" = "1" ] || [ -n "$PUBKEY_FILE" ]; then
    if [ -z "$PUBKEY_FILE" ]; then
        fail "cryptographic attestation verification required, but no pinned release public key was configured (--pubkey / KET_RELEASE_PUBKEY)"
    fi

    ATT_NAME="ket-${VERSION}-attestation.json"
    ATT_PATH="${TMP_DIR}/${ATT_NAME}"
    printf 'Downloading %s...\n' "$ATT_NAME"
    download_file "${BASE_URL}/${ATT_NAME}" "$ATT_PATH"

    ATT_TAG="$(extract_json_string "$ATT_PATH" "releaseTag")"
    if [ "$ATT_TAG" != "$VERSION" ]; then
        fail "attestation releaseTag mismatch (expected ${VERSION}, got ${ATT_TAG:-<missing>})"
    fi

    ATT_SUMS_SHA="$(extract_json_string "$ATT_PATH" "sha512SumsSha512" | tr 'A-Z' 'a-z')"
    if ! printf '%s' "$ATT_SUMS_SHA" | grep -Eq '^[0-9a-f]{128}$'; then
        fail "attestation is missing a valid 128-hex manifest.sha512SumsSha512 binding"
    fi

    ACTUAL_SUMS_SHA="$(compute_sha512 "$SUMS_PATH")"
    if [ "$ATT_SUMS_SHA" != "$ACTUAL_SUMS_SHA" ]; then
        fail "SHA512SUMS binding mismatch against ${ATT_NAME} (expected ${ATT_SUMS_SHA}, got ${ACTUAL_SUMS_SHA})"
    fi
    printf 'Verified %s binding to SHA512SUMS\n' "$ATT_NAME"

    RESOLVED_VERIFIER=""
    if [ -n "$VERIFIER_BIN" ]; then
        [ -x "$VERIFIER_BIN" ] || fail "specified --verifier is not executable: $VERIFIER_BIN"
        RESOLVED_VERIFIER="$VERIFIER_BIN"
    elif [ -x "${INSTALL_DIR}/ket" ]; then
        RESOLVED_VERIFIER="${INSTALL_DIR}/ket"
    elif command -v ket >/dev/null 2>&1; then
        RESOLVED_VERIFIER="$(command -v ket)"
    else
        fail "cannot verify RFC 8554 LMS/HSS attestation without an independent pre-installed ket verifier (refusing circular self-verification with the downloaded binary); pass --verifier <path-to-ket> or verify offline before installing"
    fi

    if ! "$RESOLVED_VERIFIER" release verify "$ATT_PATH" \
        --pubkey "$PUBKEY_FILE" \
        --sha512sums "$SUMS_PATH" \
        --expected-tag "$VERSION"; then
        fail "cryptographic RFC 8554 LMS/HSS release attestation verification FAILED for ${VERSION}"
    fi
    printf 'Verified RFC 8554 LMS/HSS release attestation for %s against pinned root\n' "$VERSION"
elif [ "$ALLOW_CHECKSUM_ONLY" != "1" ]; then
    printf 'WARNING: no pinned release public key configured (--pubkey / KET_RELEASE_PUBKEY); verifying same-origin SHA512SUMS only. Pass --pubkey <file> for RFC 8554 LMS/HSS attestation verification or --allow-unverified-checksum-only to acknowledge.\n' >&2
fi

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" ket

[ -f "${EXTRACT_DIR}/ket" ] || fail "archive ${ARCHIVE} did not contain ket binary"

tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" ket-daemon || fail "archive ${ARCHIVE} did not contain ket-daemon binary"
[ -f "${EXTRACT_DIR}/ket-daemon" ] || fail "archive ${ARCHIVE} did not contain ket-daemon binary"

mkdir -p "$INSTALL_DIR"
chmod 0755 "${EXTRACT_DIR}/ket" "${EXTRACT_DIR}/ket-daemon"
STAGED_BIN="${INSTALL_DIR}/.ket.tmp.$$"
cp "${EXTRACT_DIR}/ket" "$STAGED_BIN"
chmod 0755 "$STAGED_BIN"
mv -f "$STAGED_BIN" "${INSTALL_DIR}/ket"

STAGED_DAEMON="${INSTALL_DIR}/.ket-daemon.tmp.$$"
cp "${EXTRACT_DIR}/ket-daemon" "$STAGED_DAEMON"
chmod 0755 "$STAGED_DAEMON"
mv -f "$STAGED_DAEMON" "${INSTALL_DIR}/ket-daemon"

for worker in ket-lang-hcl ket-lang-container ket-lang-kubernetes; do
    if tar -tzf "$ARCHIVE_PATH" | grep -qx "${worker}"; then
        tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" "${worker}"
        cp "${EXTRACT_DIR}/${worker}" "$STAGED_BIN"
        chmod 0755 "$STAGED_BIN"
        mv -f "$STAGED_BIN" "${INSTALL_DIR}/${worker}"
    fi
done

printf 'Installed ket and ket-daemon (%s) to %s (standalone mode; no background service was registered or started)\n' "$VERSION" "$INSTALL_DIR"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
        ;;
esac
