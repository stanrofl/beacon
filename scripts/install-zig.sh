#!/usr/bin/env bash
set -euo pipefail

ZIG_VERSION="0.17.1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ZIG_DIR="$REPO_ROOT/.zig"

if [ -x "$ZIG_DIR/zig" ] && [ "$("$ZIG_DIR/zig" version)" = "$ZIG_VERSION" ]; then
    echo "Zig $ZIG_VERSION already installed at $ZIG_DIR/zig"
    exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Darwin) OS_NAME="macos" ;;
    Linux)  OS_NAME="linux" ;;
    *)
        echo "Unsupported OS: $OS" >&2
        exit 1
        ;;
esac

case "$ARCH" in
    arm64|aarch64) ARCH_NAME="aarch64" ;;
    x86_64|amd64)  ARCH_NAME="x86_64" ;;
    *)
        echo "Unsupported architecture: $ARCH" >&2
        exit 1
        ;;
esac

TARGET="${ARCH_NAME}-${OS_NAME}"
case "$TARGET" in
    aarch64-macos)
        EXPECTED_SHA256="75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d"
        ;;
    x86_64-macos)
        EXPECTED_SHA256="9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7"
        ;;
    x86_64-linux)
        EXPECTED_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"
        ;;
    aarch64-linux)
        EXPECTED_SHA256="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"
        ;;
    *)
        echo "Unsupported target: $TARGET" >&2
        exit 1
        ;;
esac

TARBALL="zig-${TARGET}-${ZIG_VERSION}.tar.xz"
URL="https://ziglang.org/download/${ZIG_VERSION}/${TARBALL}"

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "Downloading Zig ${ZIG_VERSION} (${TARGET}) from ${URL}..."
curl -fL --retry 3 -o "$TMP_DIR/$TARBALL" "$URL"

if command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA256="$(shasum -a 256 "$TMP_DIR/$TARBALL" | awk '{print $1}')"
elif command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA256="$(sha256sum "$TMP_DIR/$TARBALL" | awk '{print $1}')"
else
    echo "Neither shasum nor sha256sum is available to verify download." >&2
    exit 1
fi

if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    echo "SHA-256 verification failed for $TARBALL" >&2
    echo "  Expected: $EXPECTED_SHA256" >&2
    echo "  Actual:   $ACTUAL_SHA256" >&2
    exit 1
fi

echo "Verified SHA-256: $ACTUAL_SHA256"
rm -rf "$ZIG_DIR"
mkdir -p "$ZIG_DIR"
tar -xf "$TMP_DIR/$TARBALL" -C "$ZIG_DIR" --strip-components=1

INSTALLED_VERSION="$("$ZIG_DIR/zig" version)"
if [ "$INSTALLED_VERSION" != "$ZIG_VERSION" ]; then
    echo "Unexpected Zig version after extraction: $INSTALLED_VERSION (expected $ZIG_VERSION)" >&2
    exit 1
fi

echo "Installed Zig $INSTALLED_VERSION at $ZIG_DIR/zig"
