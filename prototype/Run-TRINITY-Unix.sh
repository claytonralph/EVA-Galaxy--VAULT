#!/bin/sh
cd "$(dirname "$0")" || exit 1
unset VAULT_E2E_PHASE VAULT_E2E_DIR VAULT_E2E_ARCHIVE VAULT_E2E_NAME VAULT_E2E_KEEP
printf '%s\n' 'TRINITY III A1 format 4 | SYNTHETIC QUALIFICATION ONLY'
exec ./vault-trinity-lab.test '-test.run=^TestE2EPersistentArchiveAllModes$' -test.v -test.timeout=5m
