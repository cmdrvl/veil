#!/usr/bin/env bash
# Run on a provisioned, disposable Linux host. The test owns all inputs
# and uses the same plain-shell entry point for each recipient exchange.
set -euo pipefail

if [[ ${1:-} == --request && $# == 2 ]]; then
  exec "$2" request
fi

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 || $EUID != 0 ]] ||
   [[ -z ${VEIL_TEST_IMAGE:-} || -z ${VEIL_TEST_CGROUP:-} || -z ${VEIL_TEST_PROTOCOL:-} ||
      -z ${VEIL_TEST_CLIENT:-} || -z ${VEIL_TEST_DOCTOR:-} ]]; then
  printf '%s\n' run_unavailable >&2
  exit 1
fi

export VEIL_TEST_SHELL="$0"
"$VEIL_TEST_PROTOCOL" --ignored --exact native::authenticated_shell_and_service --nocapture --test-threads=1
