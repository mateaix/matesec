#!/usr/bin/env sh
set -eu

REPO="${MATESEC_REPO:-mateaix/matesec}"
VERSION="${MATESEC_VERSION:-latest}"
INSTALL_DIR="${MATESEC_INSTALL_DIR:-/usr/local/bin}"
COMPONENT="${1:-all}"

detect_os() {
  case "$(uname -s)" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    *)       echo "unsupported" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    arm64|aarch64)  echo "arm64" ;;
    *)              echo "unsupported" ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

if [ "$OS" = "unsupported" ] || [ "$ARCH" = "unsupported" ]; then
  echo "[matesec] Unsupported platform: $(uname -s)/$(uname -m)" >&2
  exit 1
fi

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

install_bin() {
  name="$1"
  archive="${name}-${OS}-${ARCH}.tar.gz"
  url="${BASE_URL}/${archive}"
  echo "[matesec] Downloading ${url} ..."
  curl -fsSL "$url" -o "${TMP_DIR}/${archive}"

  if [ -f "${TMP_DIR}/SHA256SUMS" ]; then
    expected="$(grep " ${archive}$" "${TMP_DIR}/SHA256SUMS" | awk '{print $1}' || true)"
    if [ -n "$expected" ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "${TMP_DIR}/${archive}" | awk '{print $1}')"
      elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "${TMP_DIR}/${archive}" | awk '{print $1}')"
      else
        actual="$expected"
      fi
      if [ "$actual" != "$expected" ]; then
        echo "[matesec] SHA256 mismatch for ${archive}!" >&2
        exit 1
      fi
      echo "[matesec] Checksum verified: ${archive}"
    fi
  fi

  tar -xzf "${TMP_DIR}/${archive}" -C "$TMP_DIR"
  chmod +x "${TMP_DIR}/${name}-${OS}-${ARCH}"
  if [ -w "$INSTALL_DIR" ]; then
    mv "${TMP_DIR}/${name}-${OS}-${ARCH}" "${INSTALL_DIR}/${name}"
  else
    sudo mv "${TMP_DIR}/${name}-${OS}-${ARCH}" "${INSTALL_DIR}/${name}"
  fi
  echo "[matesec] Installed ${INSTALL_DIR}/${name}"
}

curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS" 2>/dev/null || true

case "$COMPONENT" in
  hub)
    install_bin "matesec-hub"
    ;;
  cli)
    install_bin "matesec-cli"
    ;;
  all)
    install_bin "matesec-cli"
    install_bin "matesec-hub"
    ;;
  *)
    echo "Usage: install.sh [all|cli|hub]" >&2
    exit 1
    ;;
esac

echo ""
echo "[matesec] Done! Quick start:"
echo "  matesec-cli bench --requests 5000"
echo "  matesec-hub --bundle-dir ./bundles/default --http-addr 127.0.0.1:9443"
