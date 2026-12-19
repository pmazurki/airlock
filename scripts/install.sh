#!/usr/bin/env bash
set -euo pipefail

install_airlock_binaries() {
  local prefix="/usr/local/bin"
  local build_dir="${1:-./target/release}"
  local cli_bin="${build_dir}/airlock_cli"
  local daemon_bin="${build_dir}/airlockd"

  if [[ ! -x "${cli_bin}" ]]; then
    echo "Missing binary: ${cli_bin}" >&2
    echo "Run: cargo build --release" >&2
    return 1
  fi

  if [[ ! -x "${daemon_bin}" ]]; then
    echo "Missing binary: ${daemon_bin}" >&2
    echo "Run: cargo build --release" >&2
    return 1
  fi

  sudo mkdir -p "${prefix}"
  sudo cp "${cli_bin}" "${prefix}/airlock"
  sudo cp "${daemon_bin}" "${prefix}/airlockd"
  sudo chmod 755 "${prefix}/airlock" "${prefix}/airlockd"
  echo "Installed: ${prefix}/airlock and ${prefix}/airlockd"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  install_airlock_binaries "$@"
fi
