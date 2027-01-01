#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

readonly REPO_URL="https://github.com/Paymos-labs/helm-paymos"
readonly BINARY_NAME="helm-paymos"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RAW_PLUGIN_DIR="${HELM_PLUGIN_DIR:-${SCRIPT_DIR}/..}"
PLUGIN_DIR="$(cd -- "${RAW_PLUGIN_DIR}" && pwd)"

TMPDIR_WORK=""
cleanup() {
  if [[ -n "${TMPDIR_WORK:-}" ]]; then
    rm -rf -- "${TMPDIR_WORK}"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  printf 'helm-paymos install error: %s\n' "$1" >&2
  exit 1
}

read_plugin_version() {
  local manifest="${PLUGIN_DIR}/plugin.yaml"
  [[ -f "${manifest}" ]] || fail "plugin.yaml not found in ${PLUGIN_DIR}"

  local ver
  ver="$(awk -F'"' '/^version:[[:space:]]*"/ { gsub(/\r/, "", $2); print $2; exit }' < "${manifest}")"
  if [[ -z "${ver}" ]]; then
    ver="$(awk '/^version:[[:space:]]*/ { gsub(/["'\''[:space:]\r]/, "", $2); print $2; exit }' < "${manifest}")"
  fi
  if [[ ! "${ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
    fail "invalid plugin version in plugin.yaml"
  fi
  printf '%s' "${ver}"
}

detect_os() {
  local raw_os
  raw_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "${raw_os}" in
    linux)  printf 'linux' ;;
    darwin) printf 'darwin' ;;
    *)      fail "unsupported operating system: ${raw_os}" ;;
  esac
}

detect_arch() {
  local raw_arch
  raw_arch="$(uname -m)"
  case "${raw_arch}" in
    x86_64|amd64)   printf 'amd64' ;;
    aarch64|arm64)  printf 'arm64' ;;
    *)              fail "unsupported CPU architecture: ${raw_arch}" ;;
  esac
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "${file}" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "${file}" | awk '{ print $1 }'
  else
    fail "neither sha256sum nor shasum is available for mandatory SHA-256 verification"
  fi
}

validate_tar_and_find_entry() {
  local archive_path="$1"
  local verbose_listing plain_listing found_entry=""
  verbose_listing="$(tar -tvzf "${archive_path}")" || fail "failed to inspect release archive metadata"
  plain_listing="$(tar -tzf "${archive_path}")" || fail "failed to list release archive paths"

  local -a modes=()
  local line mode v_count=0 t_count=0 entry
  while IFS= read -r line; do
    [[ -n "${line}" ]] || continue
    mode="${line:0:1}"
    # Reject symlinks, hardlinks, FIFOs, devices, or unknown entry types.
    if [[ "${mode}" != "-" && "${mode}" != "d" ]]; then
      fail "release archive contains disallowed non-regular entry: ${line}"
    fi
    modes+=("${mode}")
    v_count=$((v_count + 1))
  done <<< "${verbose_listing}"

  while IFS= read -r entry; do
    [[ -n "${entry}" ]] || continue
    entry="${entry%$'\r'}"
    if (( t_count >= v_count )); then
      fail "release archive entry count mismatch between tar -tvzf and tar -tzf"
    fi
    if [[ "${entry}" == /* || "${entry}" == ".." || "${entry}" == ../* || "${entry}" == */.. || "${entry}" == */../* ]]; then
      fail "release archive contains unsafe path traversal entry: ${entry}"
    fi
    mode="${modes[t_count]}"
    if [[ "${mode}" == "-" && ( "${entry}" == "${BINARY_NAME}" || "${entry}" == "./${BINARY_NAME}" ) ]]; then
      if [[ -n "${found_entry}" ]]; then
        fail "release archive contains duplicate ${BINARY_NAME} entries"
      fi
      found_entry="${entry}"
    fi
    t_count=$((t_count + 1))
  done <<< "${plain_listing}"

  if (( v_count == 0 || v_count != t_count )); then
    fail "release archive entry count mismatch (${v_count} vs ${t_count})"
  fi

  [[ -n "${found_entry}" ]] || fail "release archive does not contain regular file ${BINARY_NAME}"
  printf '%s' "${found_entry}"
}

main() {
  local version os arch archive release_base archive_url checksums_url
  version="$(read_plugin_version)"
  os="$(detect_os)"
  arch="$(detect_arch)"

  mkdir -p -- "${PLUGIN_DIR}/bin"

  if [[ "${HELM_PAYMOS_BUILD_FROM_SOURCE:-0}" == "1" ]]; then
    command -v go >/dev/null 2>&1 || fail "go toolchain is required when HELM_PAYMOS_BUILD_FROM_SOURCE=1"
    (
      cd -- "${PLUGIN_DIR}"
      CGO_ENABLED=0 go build -trimpath -o "${PLUGIN_DIR}/bin/${BINARY_NAME}" ./cmd/helm-paymos
    )
    chmod 0755 -- "${PLUGIN_DIR}/bin/${BINARY_NAME}"
    printf 'Installed %s v%s from local source.\n' "${BINARY_NAME}" "${version}"
    exit 0
  fi

  command -v curl >/dev/null 2>&1 || fail "curl is required to download release artifacts"
  command -v tar >/dev/null 2>&1 || fail "tar is required to extract release archives"

  archive="${BINARY_NAME}_${version}_${os}_${arch}.tar.gz"
  release_base="${REPO_URL}/releases/download/v${version}"
  archive_url="${release_base}/${archive}"
  checksums_url="${release_base}/checksums.txt"

  TMPDIR_WORK="$(mktemp -d)"

  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 \
    --output "${TMPDIR_WORK}/${archive}" -- "${archive_url}" \
    || fail "failed to download ${archive_url}"
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 \
    --output "${TMPDIR_WORK}/checksums.txt" -- "${checksums_url}" \
    || fail "failed to download ${checksums_url}"

  local expected_sha actual_sha
  expected_sha="$(awk -v target="${archive}" '{ gsub(/\r/, ""); if (NF == 2 && ($2 == target || $2 == ("*" target))) { print tolower($1); exit } }' < "${TMPDIR_WORK}/checksums.txt")"
  if [[ ! "${expected_sha}" =~ ^[0-9a-f]{64}$ ]]; then
    fail "missing or malformed SHA-256 entry for ${archive} in checksums.txt"
  fi

  actual_sha="$(compute_sha256 "${TMPDIR_WORK}/${archive}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${actual_sha}" != "${expected_sha}" ]]; then
    fail "SHA-256 checksum mismatch for ${archive}"
  fi

  local tar_entry
  tar_entry="$(validate_tar_and_find_entry "${TMPDIR_WORK}/${archive}")"

  mkdir -p -- "${TMPDIR_WORK}/extract"
  tar -xzf "${TMPDIR_WORK}/${archive}" -C "${TMPDIR_WORK}/extract" -- "${tar_entry}"

  local extracted_bin="${TMPDIR_WORK}/extract/${tar_entry#./}"
  if [[ ! -f "${extracted_bin}" || -L "${extracted_bin}" ]]; then
    fail "expected regular binary ${BINARY_NAME} not found after extraction"
  fi

  install -m 0755 -- "${extracted_bin}" "${PLUGIN_DIR}/bin/${BINARY_NAME}"
  printf 'Installed %s v%s (%s/%s) with verified SHA-256 checksum.\n' "${BINARY_NAME}" "${version}" "${os}" "${arch}"
}

main "$@"
