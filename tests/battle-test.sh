#!/usr/bin/env bash
# =============================================================================
#  tests/battle-test.sh — wrapper mince vers blitz-common
#  Lignes msblitzaudit — marque « Audit Sec »
#
#  Usage :
#    bash tests/battle-test.sh BUNDLE_DIR [OPTIONS...]
#
#  Délègue entièrement à blitz-common/lib/battle-test.sh avec le dialecte mssql.
# =============================================================================

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/.." && pwd)"

# Chercher blitz-common via BCOMMON_ROOT ou chemin relatif standard
if [[ -z "${BCOMMON_ROOT:-}" ]]; then
  # Chercher dans l'ordre : variable d'env, sous-module, chemin frère
  for _candidate in \
    "${REPO_ROOT}/blitz-common" \
    "${REPO_ROOT}/../blitz-common" \
    "/root/work/blitz-common"
  do
    if [[ -f "${_candidate}/lib/battle-test.sh" ]]; then
      BCOMMON_ROOT="$_candidate"
      break
    fi
  done
fi

if [[ -z "${BCOMMON_ROOT:-}" ]] || [[ ! -f "${BCOMMON_ROOT}/lib/battle-test.sh" ]]; then
  echo "ERROR: blitz-common introuvable. Exporter BCOMMON_ROOT=/chemin/vers/blitz-common" >&2
  exit 1
fi

export BCOMMON_ROOT

# Délégation complète avec le dialecte mssql
exec bash "${BCOMMON_ROOT}/lib/battle-test.sh" "$@" --dialect mssql
