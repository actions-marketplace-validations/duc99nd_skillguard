#!/usr/bin/env bash
# Installs the prebuilt skillguard release binary for the GitHub Action.
#
# Prints the binary path to $GITHUB_OUTPUT as `bin=<path>` on success. Leaves `bin` unset
# (exit 0) when no matching prebuilt binary is available so the action can build from source.
# A checksum mismatch always fails hard: it never falls back silently.
#
# Environment:
#   SG_ACTION_PATH   action checkout (github.action_path)                    [required]
#   SG_ACTION_REF    ref the action was used at (github.action_ref)          [optional]
#   SG_ACTION_REPO   owner/repo of the action (github.action_repository)     [default: duc99nd/skillguard]
#   SG_INSTALL_MODE  auto | binary | source                                  [default: auto]
#   SG_VERSION       override version (testing only; defaults to Cargo.toml)  [optional]
#   SG_VERIFY_ATTESTATION  auto | required | off                           [default: auto]
#                    auto: verify the GitHub build provenance attestation with `gh` when
#                    gh and a token are available; required: fail if it cannot be verified.
#   GH_TOKEN         token for `gh attestation verify`                       [optional]
set -euo pipefail

# First release whose binaries carry a build provenance attestation.
ATTESTED_SINCE="0.1.3"

log() { echo "skillguard-install: $*" >&2; }

# version_ge A B: true when version A >= B (numeric major.minor.patch; pre-release suffix ignored).
version_ge() {
  local a b i x y
  IFS=. read -r -a a <<<"${1%%[-+]*}"
  IFS=. read -r -a b <<<"${2%%[-+]*}"
  for i in 0 1 2; do
    x="${a[$i]:-0}"
    y="${b[$i]:-0}"
    if ((10#$x > 10#$y)); then return 0; fi
    if ((10#$x < 10#$y)); then return 1; fi
  done
  return 0
}

mode="${SG_INSTALL_MODE:-auto}"
attest_mode="${SG_VERIFY_ATTESTATION:-auto}"
case "$attest_mode" in
  auto | required | off) ;;
  *)
    log "invalid verify-attestation '$attest_mode' (expected auto, required or off)"
    exit 1
    ;;
esac
repo="${SG_ACTION_REPO:-duc99nd/skillguard}"
ref="${SG_ACTION_REF:-}"
out="${GITHUB_OUTPUT:-/dev/null}"

case "$mode" in
  auto | binary) ;;
  source)
    log "install-mode=source: building from source"
    exit 0
    ;;
  *)
    log "invalid install-mode '$mode' (expected auto, binary or source)"
    exit 1
    ;;
esac

# Falls back to a source build in auto mode; fails in binary mode.
unavailable() {
  if [ "$mode" = "binary" ]; then
    log "prebuilt binary required but unavailable: $*"
    exit 1
  fi
  log "$*; falling back to source build"
  exit 0
}

if ! [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  unavailable "unexpected action repository '$repo'"
fi

version="${SG_VERSION:-}"
if [ -z "$version" ]; then
  version="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "${SG_ACTION_PATH:?SG_ACTION_PATH is required}/Cargo.toml" | head -n1)"
fi
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  unavailable "could not determine a release version (got '$version')"
fi
tag="v${version}"

# Commit a tag points to (annotated tags are dereferenced); empty when the tag is missing.
tag_commit() {
  local sha
  sha="$(git ls-remote "https://github.com/${repo}.git" "refs/tags/${1}^{}" 2>/dev/null | cut -f1 || true)"
  if [ -z "$sha" ]; then
    sha="$(git ls-remote "https://github.com/${repo}.git" "refs/tags/${1}" 2>/dev/null | cut -f1 || true)"
  fi
  printf '%s' "$sha"
}

# The binary must correspond to the action code being run: only use it when the action
# is referenced by the release tag itself, by the exact commit that tag points to, or by a
# floating tag (v0, v0.1) that currently points to that same commit.
if [ "$mode" = "auto" ]; then
  if [ "$ref" = "$tag" ]; then
    :
  elif [[ "$ref" =~ ^[0-9a-f]{40}$ ]]; then
    tagged_sha="$(tag_commit "$tag")"
    if [ "$ref" != "$tagged_sha" ]; then
      unavailable "action ref ${ref} is not the commit of release ${tag}"
    fi
  elif [[ "$ref" =~ ^v[0-9]+(\.[0-9]+)?$ ]]; then
    tagged_sha="$(tag_commit "$tag")"
    floating_sha="$(tag_commit "$ref")"
    if [ -z "$tagged_sha" ] || [ "$floating_sha" != "$tagged_sha" ]; then
      unavailable "floating tag ${ref} does not point to the commit of release ${tag}"
    fi
    log "floating tag ${ref} points to release ${tag} (${tagged_sha})"
  else
    unavailable "action ref '${ref:-<local>}' is not release tag ${tag}"
  fi
fi

os="${RUNNER_OS:-$(uname -s)}"
arch="${RUNNER_ARCH:-$(uname -m)}"
case "${os}/${arch}" in
  Linux/X64 | Linux/x86_64) target="x86_64-unknown-linux-gnu" ;;
  Linux/ARM64 | Linux/aarch64) target="aarch64-unknown-linux-gnu" ;;
  macOS/ARM64 | Darwin/arm64) target="aarch64-apple-darwin" ;;
  macOS/X64 | Darwin/x86_64) target="x86_64-apple-darwin" ;;
  Windows/X64) target="x86_64-pc-windows-msvc" ;;
  *) unavailable "no prebuilt binary for ${os}/${arch}" ;;
esac

if [ "$target" = "x86_64-pc-windows-msvc" ]; then
  archive="zip"
  exe="skillguard.exe"
else
  archive="tar.gz"
  exe="skillguard"
fi
name="skillguard-${tag}-${target}"
asset="${name}.${archive}"
base_url="https://github.com/${repo}/releases/download/${tag}"

command -v curl >/dev/null 2>&1 || unavailable "curl not found"

tmp_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
if command -v cygpath >/dev/null 2>&1; then
  tmp_root="$(cygpath -u "$tmp_root")" # Windows runners: D:\a\_temp -> /d/a/_temp
fi
work="$(mktemp -d "${tmp_root}/skillguard-bin.XXXXXX")"
fetch() {
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 -o "$2" "$1"
}
fetch "${base_url}/SHA256SUMS" "${work}/SHA256SUMS" || unavailable "SHA256SUMS not published for ${tag}"
fetch "${base_url}/${asset}" "${work}/${asset}" || unavailable "${asset} not published for ${tag}"

expected="$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1; exit }' "${work}/SHA256SUMS")"
if [ -z "$expected" ]; then
  unavailable "${asset} missing from SHA256SUMS"
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${work}/${asset}" | awk '{print $1}')"
else
  actual="$(shasum -a 256 "${work}/${asset}" | awk '{print $1}')"
fi
if [ "$actual" != "$expected" ]; then
  log "CHECKSUM MISMATCH for ${asset}: expected ${expected}, got ${actual}"
  exit 1
fi
log "verified ${asset} (sha256 ${actual})"

# Build provenance: proves the archive was built by this repository's release workflow
# from the release tag on a GitHub-hosted runner (not just that it matches SHA256SUMS,
# which lives in the same release).
if ! version_ge "$version" "$ATTESTED_SINCE"; then
  log "${tag} predates build attestations (since v${ATTESTED_SINCE}); verified by SHA256SUMS only"
elif [ "$attest_mode" = "off" ]; then
  log "attestation verification disabled (verify-attestation=off)"
elif command -v gh >/dev/null 2>&1 && [ -n "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]; then
  if ! gh attestation verify "${work}/${asset}" \
    --repo "$repo" \
    --signer-workflow "${repo}/.github/workflows/release.yml" \
    --source-ref "refs/tags/${tag}" \
    --deny-self-hosted-runners >&2; then
    log "ATTESTATION VERIFICATION FAILED for ${asset}"
    exit 1
  fi
  log "verified build provenance attestation for ${asset}"
elif [ "$attest_mode" = "required" ]; then
  log "attestation required but gh CLI or GH_TOKEN is unavailable"
  exit 1
else
  log "WARNING: gh CLI or GH_TOKEN unavailable; attestation not verified (SHA256SUMS only)"
fi

if [ "$archive" = "zip" ]; then
  if command -v 7z >/dev/null 2>&1; then
    7z x -y -o"${work}" "${work}/${asset}" >/dev/null
  else
    unzip -q -o "${work}/${asset}" -d "${work}"
  fi
else
  tar -xzf "${work}/${asset}" -C "${work}"
fi

bin="${work}/${name}/${exe}"
[ -f "$bin" ] || { log "archive did not contain ${name}/${exe}"; exit 1; }
chmod +x "$bin" 2>/dev/null || true
"$bin" --version >&2
echo "bin=${bin}" >> "$out"
