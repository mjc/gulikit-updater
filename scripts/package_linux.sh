#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/.." && pwd)"

binaries=""
arch="$(uname -m)"
output="${repo_root}/artifacts/distribution"

usage() {
  cat <<'EOF'
Usage: package_linux.sh --binaries <dir> [--arch <arch>] [--output <dir>]
EOF
}

fail() {
  printf 'package_linux.sh: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binaries)
      [[ $# -ge 2 ]] || fail "Missing value for --binaries"
      binaries="$2"
      shift 2
      ;;
    --binaries=*)
      binaries="${1#*=}"
      shift
      ;;
    --arch)
      [[ $# -ge 2 ]] || fail "Missing value for --arch"
      arch="$2"
      shift 2
      ;;
    --arch=*)
      arch="${1#*=}"
      shift
      ;;
    --output)
      [[ $# -ge 2 ]] || fail "Missing value for --output"
      output="$2"
      shift 2
      ;;
    --output=*)
      output="${1#*=}"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      fail "Unknown argument: $1"
      ;;
  esac
done

[[ -n "$binaries" ]] || fail "--binaries <dir> is required"
[[ -d "$binaries" ]] || fail "Binaries directory does not exist: $binaries"
binaries="$(cd "$binaries" && pwd)"
[[ -n "$arch" ]] || fail "--arch must not be empty"

cargo_toml="${repo_root}/Cargo.toml"
[[ -f "$cargo_toml" ]] || fail "Missing Cargo.toml at $cargo_toml"
version="$(sed -n 's/^version = "\([0-9][0-9.]*\)"$/\1/p' "$cargo_toml" | head -n 1)"
[[ -n "$version" ]] || fail "Missing package version in $cargo_toml"

rules_src="${repo_root}/contrib/linux/70-gulikit-updater.rules"
desktop_src="${repo_root}/contrib/linux/gulikit-updater.desktop"
[[ -f "$rules_src" ]] || fail "Missing udev rules file: $rules_src"
[[ -f "$desktop_src" ]] || fail "Missing desktop entry file: $desktop_src"

mkdir -p "$output"
output="$(cd "$output" && pwd)"

name="gulikit-updater-${version}-linux-${arch}"
archive="${output}/${name}.tar.gz"
checksum="${archive}.sha256"

if [[ -e "$archive" || -e "$checksum" ]]; then
  fail "Refusing to replace existing artifact: $archive"
fi

check_elf_binary() {
  local binary="$1"
  local file_arch_re readelf_arch_re header machine file_desc

  [[ -f "$binary" && -x "$binary" ]] || fail "Expected executable binary: $binary"

  # Verify the 4-byte ELF magic (\x7fELF) regardless of auxiliary tools.
  header="$(LC_ALL=C od -An -tx1 -N4 "$binary" | tr -d ' \n')"
  [[ "$header" == "7f454c46" ]] || fail "Expected an ELF binary: $binary"

  case "$arch" in
    x86_64)
      file_arch_re='x86-64'
      readelf_arch_re='Advanced Micro Devices X86-64|X86-64'
      ;;
    aarch64)
      file_arch_re='aarch64'
      readelf_arch_re='AArch64'
      ;;
    *)
      file_arch_re="$arch"
      readelf_arch_re="$arch"
      ;;
  esac

  if command -v readelf >/dev/null 2>&1; then
    machine="$(LC_ALL=C readelf -h "$binary" | awk -F: '/^[[:space:]]*Machine:/ { print $2; exit }')"
    [[ -n "$machine" ]] || fail "Cannot read ELF machine header: $binary"
    if ! printf '%s\n' "$machine" | grep -Eq "$readelf_arch_re"; then
      fail "Wrong ELF architecture in $binary (got: $machine, expected: $arch)"
    fi
  elif command -v file >/dev/null 2>&1; then
    file_desc="$(LC_ALL=C file -bL "$binary")"
    if ! printf '%s\n' "$file_desc" | grep -Eq "^ELF .*${file_arch_re}"; then
      fail "Wrong ELF architecture in $binary (got: $file_desc, expected: $arch)"
    fi
  fi
}

check_dynamic_deps() {
  local binary="$1"
  local ldd_out ldd_status line resolved outside_nix=0

  if ! command -v ldd >/dev/null 2>&1; then
    fail "ldd is required to verify dynamic dependencies on Linux"
  fi

  if [[ -z "${IN_NIX_SHELL:-}" && -z "${DEVENV_ROOT:-}" ]]; then
    outside_nix=1
  fi

  set +e
  ldd_out="$(LC_ALL=C env -u LD_LIBRARY_PATH ldd "$binary" 2>&1)"
  ldd_status=$?
  set -e

  if [[ $ldd_status -ne 0 ]]; then
    if printf '%s\n' "$ldd_out" | grep -Eq 'not a dynamic executable|statically linked'; then
      return 0
    fi
    fail "ldd failed for $binary: $ldd_out"
  fi

  if printf '%s\n' "$ldd_out" | grep -Eq '=>[[:space:]]*not found([[:space:]]|$)'; then
    fail "Missing dynamic library dependency in $binary:"$'\n'"$ldd_out"
  fi

  if [[ $outside_nix -eq 1 ]]; then
    if printf '%s\n' "$ldd_out" | grep -Fq '/nix/store/'; then
      fail "Unexpected /nix/store runtime dependency in $binary:"$'\n'"$ldd_out"
    fi
    while IFS= read -r line; do
      line="${line#"${line%%[![:space:]]*}"}"
      case "$line" in
        *'=> /'*)
          resolved="${line#*=> }"
          resolved="${resolved%% (*}"
          case "$resolved" in
            /lib/* | /lib64/* | /usr/lib/* | /usr/lib64/*) ;;
            *)
              fail "Non-system dynamic dependency in $binary: $resolved"
              ;;
          esac
          ;;
        /*)
          resolved="${line%% (*}"
          case "$resolved" in
            /lib/* | /lib64/* | /usr/lib/* | /usr/lib64/*) ;;
            *)
              fail "Non-system dynamic interpreter in $binary: $resolved"
              ;;
          esac
          ;;
      esac
    done <<<"$ldd_out"
  fi
}

write_sha256() {
  local dir="$1"
  local file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum "$file" >"${file}.sha256")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$dir" && shasum -a 256 "$file" >"${file}.sha256")
  else
    fail "Neither sha256sum nor shasum is available"
  fi
}

verify_sha256() {
  local dir="$1"
  local checksum_file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$dir" && sha256sum -c "$checksum_file")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$dir" && shasum -a 256 -c "$checksum_file")
  else
    fail "Neither sha256sum nor shasum is available"
  fi
}

temporary="$(mktemp -d)"
cleanup() {
  rm -rf "$temporary"
}
trap cleanup EXIT

staging_root="${temporary}/stage"
package_dir="${staging_root}/${name}"
mkdir -p "$package_dir"

for bin in gulikit-ui gulikit-updater; do
  source_bin="${binaries}/${bin}"
  check_elf_binary "$source_bin"
  check_dynamic_deps "$source_bin"
  install -m 0755 "$source_bin" "${package_dir}/${bin}"
done

install -m 0644 "$rules_src" "${package_dir}/70-gulikit-updater.rules"
install -m 0644 "$desktop_src" "${package_dir}/gulikit-updater.desktop"

cat >"${package_dir}/README.txt" <<EOF
GuliKit Updater for Linux (${arch})

Extract the archive and run the desktop app or CLI from the extracted folder:
  ./gulikit-ui
  ./gulikit-updater --help

Optional desktop launcher integration:
  gulikit-updater.desktop launches gulikit-ui when installed into a desktop
  applications directory with gulikit-ui on PATH (or Exec updated to its path).

USB permissions (least-privilege uaccess rules):
  sudo install -Dm644 70-gulikit-updater.rules /etc/udev/rules.d/70-gulikit-updater.rules
  sudo udevadm control --reload-rules && sudo udevadm trigger

Native Linux USB update execution is not enabled yet. Offline package
inspection (packages, package inspect, changelog) and gulikit-ui --demo work
without controller access.
EOF
chmod 0644 "${package_dir}/README.txt"

candidate_dir="${temporary}/candidate"
mkdir -p "$candidate_dir"
candidate_archive="${candidate_dir}/${name}.tar.gz"
tar -C "$staging_root" -czf "$candidate_archive" "$name"
write_sha256 "$candidate_dir" "${name}.tar.gz"
verify_sha256 "$candidate_dir" "${name}.tar.gz.sha256"

extract_dir="${temporary}/extracted"
mkdir -p "$extract_dir"
tar -C "$extract_dir" -xzf "$candidate_archive"
consumer_dir="${extract_dir}/${name}"

for expected_file in gulikit-ui gulikit-updater 70-gulikit-updater.rules gulikit-updater.desktop README.txt; do
  [[ -e "${consumer_dir}/${expected_file}" ]] || fail "Missing packaged file after extraction: $expected_file"
done

for bin in gulikit-ui gulikit-updater; do
  help_out="$(env -u LD_LIBRARY_PATH "${consumer_dir}/${bin}" --help 2>&1)" \
    || fail "Packaged help command failed for ${bin}: ${help_out}"
  if ! printf '%s\n' "$help_out" | grep -Fq 'Usage:'; then
    fail "Packaged help output for ${bin} did not contain 'Usage:'"
  fi
done

cp -p "$candidate_archive" "$archive"
cp -p "${candidate_archive}.sha256" "$checksum"
verify_sha256 "$output" "${name}.tar.gz.sha256"

printf 'Linux package passed binary, dependency, checksum and extracted launch checks: %s\n' "$archive"
