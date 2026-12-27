#!/bin/sh
set -eu

REPO="salaryman-inc/ket"
VERSION="${KET_VERSION:-latest}"
INSTALL_DIR="${KET_INSTALL_DIR:-${HOME}/.local/bin}"
BASE_URL="${KET_INSTALL_BASE_URL:-}"
TARGET_OVERRIDE="${KET_INSTALL_TARGET:-}"

usage() {
    cat <<'EOF'
Install ket from verified GitHub Release archives.

Usage:
  install.sh [options]

Options:
  --version <tag>     Release tag to install (e.g. v0.2.0 or latest; default: latest)
  --dir <path>        Destination directory for the ket binary (default: ~/.local/bin)
  --repo <owner/repo> GitHub repository (default: salaryman-inc/ket)
  --base-url <url>    Override base download URL (https:// or local file:// mirror)
  -h, --help          Show this help message

Environment variables:
  KET_VERSION           Same as --version
  KET_INSTALL_DIR       Same as --dir
  KET_INSTALL_BASE_URL  Same as --base-url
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

EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR" ket

[ -f "${EXTRACT_DIR}/ket" ] || fail "archive ${ARCHIVE} did not contain ket binary"

mkdir -p "$INSTALL_DIR"
chmod 0755 "${EXTRACT_DIR}/ket"
STAGED_BIN="${INSTALL_DIR}/.ket.tmp.$$"
cp "${EXTRACT_DIR}/ket" "$STAGED_BIN"
chmod 0755 "$STAGED_BIN"
mv -f "$STAGED_BIN" "${INSTALL_DIR}/ket"

printf 'Installed ket (%s) to %s/ket\n' "$VERSION" "$INSTALL_DIR"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        printf 'Add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
        ;;
esac
