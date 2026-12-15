#!/usr/bin/env bash
# =============================================================================
#  ms_collect.sh — Orchestrateur de collecte SQL Server (bash)
#  Lignes msblitzaudit — marque « Audit Sec »
#
#  ZERO-KNOWLEDGE : aucun password_hash, aucun texte de requête, aucun littéral
#  de paramètre ne quitte le serveur. Les textes SQL sont remplacés par SHA-256
#  côté serveur (HASHBYTES). Voir docs/collection-guide.md.
#
#  PRÉREQUIS :
#    * sqlcmd (ou go-sqlcmd) accessible dans PATH, ou dans le conteneur Docker
#    * L'image mcr.microsoft.com/mssql/server contient /opt/mssql-tools18/bin/sqlcmd
#    * Droits compte audit : VIEW SERVER STATE, VIEW ANY DEFINITION,
#      VIEW ANY DATABASE, SQLAgentReaderRole sur msdb
#    * bash 4+, python3 (pour le manifeste JSON)
#
#  Usage :
#    ./ms_collect.sh [OPTIONS]
#
#  Options :
#    --host HOST              Hôte SQL Server (défaut : localhost)
#    --port PORT              Port TCP (défaut : 1433)
#    --user USER              Compte de connexion (défaut : sa)
#    --password PASSWORD      Mot de passe (ou variable MSSQL_PWD)
#    --database DATABASE      Collecter une seule base (défaut : toutes)
#    --output-dir DIR         Répertoire de sortie (défaut : auto-généré)
#    --docker-container NAME  Exécuter sqlcmd dans ce conteneur Docker
#    --read-only-intent       Connexions avec -K ReadOnly (réplica secondaire lisible)
#    --no-schema-dump         Ne pas exporter le DDL via sqlcmd
#    --with-plan-xml          Ajouter plans_db_<base>.json (XML showplan sanitizé)
#    -h, --help               Aide
#
#  Exemples :
#    # Collecte complète via réseau
#    ./ms_collect.sh --host sqlserver.corp --port 1433 --user audit --password S3cr3t
#
#    # Via conteneur Docker (sqlcmd est dans le conteneur)
#    ./ms_collect.sh --docker-container msblitz-test --user sa --password Str0ng!Passw0rd
#
#    # Base unique
#    ./ms_collect.sh --host localhost --database AdventureWorks --user audit --password S3cr3t
#
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SQL_DIR="${SCRIPT_DIR}/sql"
KIT_VERSION="1.0.0"

# ---------------------------------------------------------------------------
# Helpers d'affichage
# ---------------------------------------------------------------------------
_step() { printf "  \033[36m==> %s\033[0m\n"      "$*"; }
_ok()   { printf "  \033[32mOK   %s\033[0m\n"     "$*"; }
_warn() { printf "  \033[33mWARN %s\033[0m\n"      "$*"; }
_err()  { printf "  \033[31mERR  %s\033[0m\n"      "$*" >&2; exit 1; }
_info() { printf "  \033[90m%s\033[0m\n"            "$*"; }

usage() {
  sed -n '/^#  Usage:/,/^[^#]/p' "$0" | sed 's/^#  \{0,2\}//'
  exit 0
}

# ---------------------------------------------------------------------------
# Valeurs par défaut
# ---------------------------------------------------------------------------
MS_HOST="localhost"
MS_PORT="1433"
MS_USER="sa"
MS_PASSWORD="${MSSQL_PWD:-}"
MS_DATABASE=""
OUTPUT_DIR=""
DOCKER_CONTAINER=""
READ_ONLY_INTENT=0
NO_SCHEMA_DUMP=0
WITH_PLAN_XML=0

# ---------------------------------------------------------------------------
# Parsing des arguments
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)              MS_HOST="$2";          shift 2 ;;
    --port)              MS_PORT="$2";          shift 2 ;;
    --user)              MS_USER="$2";          shift 2 ;;
    --password)          MS_PASSWORD="$2";      shift 2 ;;
    --database|--databases) MS_DATABASE="$2";   shift 2 ;;
    --output-dir)        OUTPUT_DIR="$2";       shift 2 ;;
    --docker-container)  DOCKER_CONTAINER="$2"; shift 2 ;;
    --read-only-intent)  READ_ONLY_INTENT=1;     shift ;;
    --no-schema-dump)    NO_SCHEMA_DUMP=1;      shift ;;
    --with-plan-xml)     WITH_PLAN_XML=1;       shift ;;
    -h|--help)           usage ;;
    *) _err "Argument inconnu : $1" ;;
  esac
done

# ---------------------------------------------------------------------------
# Détection de sqlcmd (hôte ou conteneur)
# ---------------------------------------------------------------------------
SQLCMD_CMD=""
SQLCMD_IN_DOCKER=0
# Code retour de la dernière exécution sqlcmd (0 = succès). Global car _sqlcmd
# retourne toujours 0 pour que `set -e` ne tue pas la collecte sur une section
# en erreur ; _sqlcmd_json lit ce code pour distinguer « vide mesuré » d'« erreur ».
SQLCMD_LAST_RC=0

if [[ -n "$DOCKER_CONTAINER" ]]; then
  # Chercher sqlcmd dans le conteneur (chemin standard des images mssql)
  for _path in "/opt/mssql-tools18/bin/sqlcmd" "/opt/mssql-tools/bin/sqlcmd" "sqlcmd"; do
    if docker exec "$DOCKER_CONTAINER" sh -c "test -x $_path" 2>/dev/null; then
      SQLCMD_CMD="$_path"
      SQLCMD_IN_DOCKER=1
      break
    fi
  done
  if [[ -z "$SQLCMD_CMD" ]]; then
    _err "sqlcmd introuvable dans le conteneur ${DOCKER_CONTAINER}. Vérifier l'image mcr.microsoft.com/mssql/server."
  fi
  _ok "sqlcmd trouvé dans le conteneur : $SQLCMD_CMD"
else
  for _cmd in sqlcmd /opt/mssql-tools18/bin/sqlcmd /opt/mssql-tools/bin/sqlcmd; do
    if command -v "$_cmd" >/dev/null 2>&1; then
      SQLCMD_CMD="$_cmd"
      break
    fi
  done
  if [[ -z "$SQLCMD_CMD" ]]; then
    _err "sqlcmd introuvable dans PATH. Installer sqlcmd ou utiliser --docker-container."
  fi
  _ok "sqlcmd trouvé : $SQLCMD_CMD"
fi

# ---------------------------------------------------------------------------
# Répertoire de sortie
# ---------------------------------------------------------------------------
TIMESTAMP="$(date -u +%Y%m%d_%H%M%S)"

if [[ -z "$OUTPUT_DIR" ]]; then
  INSTANCE_TAG="${MS_HOST//./_}_${MS_PORT}"
  OUTPUT_DIR="${PWD}/mssql_audit_${INSTANCE_TAG}_${TIMESTAMP}"
fi

mkdir -p "${OUTPUT_DIR}/instance" "${OUTPUT_DIR}/backup" "${OUTPUT_DIR}/agent" "${OUTPUT_DIR}/hadr" "${OUTPUT_DIR}/repl"
# NB : les fichiers per-db (catalog_db_*, stat_db_*) vont à LA RACINE du bundle
# (convention battle-test.sh : PERDB_REQUIRED cherche catalog_db_<db>.json et stat_db_<db>.json
#  directement dans le répertoire du bundle)

_step "Collecte SQL Server — ${MS_HOST}:${MS_PORT}"
_info "Répertoire de sortie : ${OUTPUT_DIR}"

# ---------------------------------------------------------------------------
# Fonction d'exécution sqlcmd
# ---------------------------------------------------------------------------
# _sqlcmd SQL_FILE OUT_FILE [DATABASE]
# Retourne 0 même si sqlcmd sort avec une erreur (on capture la sortie pour analyse).
_sqlcmd() {
  local sql_file="$1"
  local out_file="$2"
  local db="${3:-master}"
  local tmp_in tmp_out
  local intent_args=()
  [[ "$READ_ONLY_INTENT" -eq 1 ]] && intent_args=(-K ReadOnly)

  if [[ "$SQLCMD_IN_DOCKER" -eq 1 ]]; then
    tmp_in="/tmp/blitz_in_$(basename "$sql_file")_$$"
    tmp_out="/tmp/blitz_out_$(basename "$out_file")_$$"

    # S'assurer que le fichier SQL est lisible par l'utilisateur mssql dans le conteneur
    chmod 644 "$sql_file" 2>/dev/null || true
    docker cp "$sql_file" "${DOCKER_CONTAINER}:${tmp_in}" >/dev/null 2>&1
    # Rendre le fichier lisible dans le conteneur (mssql user)
    docker exec "${DOCKER_CONTAINER}" chmod 644 "${tmp_in}" 2>/dev/null || true

    # -C = confiance au certificat serveur (SQL 2022 TLS auto-signé)
    # -b = quitte sur erreur (on capture stderr)
    # -s, -W = pas de padding
    # Note : on n'utilise PAS -b ici car avec -b sqlcmd Linux ne crée pas
    # le fichier -o si une erreur survient. On capture les erreurs après coup.
    # -y 0 : largeur de colonne illimitée (essentiel pour JSON non tronqué)
    local rc=0
    if [[ -n "$MS_PASSWORD" ]]; then
      docker exec -e "SQLCMDPASSWORD=${MS_PASSWORD}" "$DOCKER_CONTAINER" \
        "$SQLCMD_CMD" -S "localhost,${MS_PORT}" -U "$MS_USER" \
          "${intent_args[@]}" -d "$db" -C -y 0 -i "$tmp_in" -o "$tmp_out" \
          2>/dev/null || rc=$?
    else
      docker exec "$DOCKER_CONTAINER" \
        "$SQLCMD_CMD" -S "localhost,${MS_PORT}" -U "$MS_USER" \
          "${intent_args[@]}" -d "$db" -C -y 0 -i "$tmp_in" -o "$tmp_out" \
          2>/dev/null || rc=$?
    fi
    SQLCMD_LAST_RC="$rc"

    docker cp "${DOCKER_CONTAINER}:${tmp_out}" "$out_file" 2>/dev/null \
      || printf '{"_sqlcmd_error":"docker_cp_failed"}' > "$out_file"
    docker exec "$DOCKER_CONTAINER" rm -f "$tmp_in" "$tmp_out" 2>/dev/null || true

  else
    local conn_args=(-S "${MS_HOST},${MS_PORT}" -U "$MS_USER" -d "$db" -C -b -y 0)
    [[ "$READ_ONLY_INTENT" -eq 1 ]] && conn_args+=(-K ReadOnly)
    [[ -n "$MS_PASSWORD" ]] && conn_args+=(-P "$MS_PASSWORD")
    local rc=0
    "$SQLCMD_CMD" "${conn_args[@]}" -i "$sql_file" -o "$out_file" 2>/dev/null || rc=$?
    SQLCMD_LAST_RC="$rc"
  fi
}

# _sqlcmd_query QUERY OUT_FILE [DATABASE]  — requête inline
_sqlcmd_query() {
  local query="$1"
  local out_file="$2"
  local db="${3:-master}"

  local tmp_sql
  tmp_sql="$(mktemp /tmp/blitz_q_XXXXXX.sql)"
  printf '%s\nGO\n' "$query" > "$tmp_sql"
  _sqlcmd "$tmp_sql" "$out_file" "$db"
  rm -f "$tmp_sql"
}

# _clean_json_file FILE — extrait le premier blob JSON valide de la sortie sqlcmd brute
_clean_json_file() {
  local raw_file="$1"
  python3 - "$raw_file" <<'PYEOF'
import sys, json

raw_file = sys.argv[1]
try:
    text = open(raw_file, encoding='utf-8-sig', errors='replace').read()
except Exception as e:
    print(f'{{"_error": "read_failed: {e}"}}')
    raise SystemExit(0)

# Nettoyage sqlcmd word-wrap
def clean_sqlcmd_json(text):
    result = []; depth = 0; in_string = False; escape = False
    for ch in text:
        if escape: escape = False; result.append(ch); continue
        if ch == '\\' and in_string: escape = True; result.append(ch); continue
        if ch == '"': in_string = not in_string; result.append(ch); continue
        if in_string:
            if ch == '\n': result.append('\\n')
            elif ch == '\r': result.append('\\r')
            else: result.append(ch)
        else:
            if ch in ('{','['): depth += 1; result.append(ch)
            elif ch in ('}',']'): depth -= 1; result.append(ch)
            elif ch in ('\n','\r') and depth > 0: pass
            else: result.append(ch)
    return ''.join(result)

text = clean_sqlcmd_json(text)

# Extraire le premier blob JSON valide
chunks = []
depth = 0; start = -1; in_string = False; escape = False
for i, ch in enumerate(text):
    if escape: escape = False; continue
    if ch == '\\' and in_string: escape = True; continue
    if ch == '"': in_string = not in_string; continue
    if in_string: continue
    if ch in ('{','['):
        if depth == 0: start = i
        depth += 1
    elif ch in ('}',']'):
        depth -= 1
        if depth == 0 and start >= 0:
            chunks.append(text[start:i+1])
            start = -1

for chunk in chunks:
    try:
        json.loads(chunk)
    except Exception:
        # Ce blob n'est pas du JSON valide : essayer le suivant.
        continue
    # Écrire directement dans le fichier (stdout → remplace le fichier brut).
    # NB : l'arrêt doit être HORS du try, sinon un `except` large avalerait
    # SystemExit et un second document de secours serait concaténé au premier.
    print(chunk, end='')
    raise SystemExit(0)

# Aucun JSON valide trouvé
print('{"_family":"unknown","_present":false,"_reason":"no_valid_json_in_sqlcmd_output"}', end='')
PYEOF
}

# _sanitize_plan_xml SRC DST — masque les attributs porteurs de texte/littéraux
# dans le XML showplan avant toute écriture dans le bundle. Entrée : JSON propre
# (tableau d'objets avec plan_xml). Sortie : même tableau sanitizé.
_sanitize_plan_xml() {
  local src="$1" dst="$2"
  python3 - "$src" "$dst" <<'PY'
import sys, json, re

src, dst = sys.argv[1], sys.argv[2]

# Attributs showplan porteurs de texte de requête, de littéraux ou d'expressions
# utilisateur : remplacés par "?" avant tout départ du serveur.
SENSITIVE = re.compile(
    r'(?P<attr>StatementText|ParameterizedText|ConstValue|ScalarString|Expression'
    r'|ParameterCompiledValue|ParameterRuntimeValue|ParameterValue|QueryText'
    r'|BatchSqlHandle|StatementSqlHandle|PlanHandle)="[^"]*"'
)

try:
    with open(src, encoding='utf-8-sig', errors='replace') as f:
        data = json.load(f)
except Exception as e:
    with open(dst, 'w', encoding='utf-8') as f:
        json.dump({"_present": False, "_reason": "plan_xml_parse_error:%s" % e}, f)
    raise SystemExit(0)

if not isinstance(data, list):
    data = []

for entry in data:
    xml = entry.get('plan_xml')
    if isinstance(xml, str):
        entry['plan_xml'] = SENSITIVE.sub(r'\g<attr>="?"', xml)

with open(dst, 'w', encoding='utf-8') as f:
    json.dump(data, f, ensure_ascii=False)
PY
}

# _sqlcmd_json QUERY OUT_FILE [DATABASE]
# Exécute une requête et extrait le JSON propre dans OUT_FILE.
# Trois cas explicites (un zéro mesuré n'est pas une panne) :
#   * code sqlcmd 0 + sortie vide  → `[]` (JSON valide : famille mesurée, 0 ligne)
#   * code sqlcmd 0 + sortie non vide mais non parsable → fallback _present:false
#   * code sqlcmd non nul → fallback _present:false avec le code en raison
_sqlcmd_json() {
  local query="$1"
  local out_file="$2"
  local db="${3:-master}"
  local tmp_raw rc
  tmp_raw="$(mktemp /tmp/blitz_raw_XXXXXX.txt)"
  _sqlcmd_query "$query" "$tmp_raw" "$db"
  rc="${SQLCMD_LAST_RC:-0}"
  if [[ "$rc" -ne 0 ]]; then
    printf '{"_family":"unknown","_present":false,"_reason":"sqlcmd_exit_%s"}' "$rc" > "$out_file"
  elif [[ -z "$(tr -d '[:space:]' < "$tmp_raw" 2>/dev/null)" ]]; then
    # FOR JSON PATH sur un jeu vide n'émet rien : c'est une mesure (zéro ligne).
    printf '[]' > "$out_file"
  else
    _clean_json_file "$tmp_raw" > "$out_file"
  fi
  rm -f "$tmp_raw"
}

# _sqlcmd_val QUERY [DATABASE]  — retourne la valeur scalaire (sortie nettoyée)
_sqlcmd_val() {
  local query="$1"
  local db="${2:-master}"
  local tmp_out
  tmp_out="$(mktemp /tmp/blitz_val_XXXXXX.txt)"
  _sqlcmd_query "SET NOCOUNT ON; $query" "$tmp_out" "$db"
  # Nettoyer: supprimer lignes vides, retours chariot, en-têtes sqlcmd
  local val
  val="$(cat "$tmp_out" 2>/dev/null | tr -d '\r' | grep -v '^$' | grep -v '^-' | head -1)"
  rm -f "$tmp_out"
  echo "$val"
}

# ---------------------------------------------------------------------------
# Validation de l'accès
# ---------------------------------------------------------------------------
_step "Phase 1 : Vérification de l'accès"

ACCESS_OUT="${OUTPUT_DIR}/_access_check.txt"
_sqlcmd_query "SELECT 1 AS blitz_access_check FOR JSON PATH, WITHOUT_ARRAY_WRAPPER;" "$ACCESS_OUT"

if grep -q '"blitz_access_check":1' "$ACCESS_OUT" 2>/dev/null; then
  _ok "Accès confirmé (SELECT 1 → JSON OK)"
elif [[ -f "$ACCESS_OUT" ]] && grep -q 'blitz_access_check' "$ACCESS_OUT" 2>/dev/null; then
  _ok "Accès confirmé (SELECT 1 → trouvé dans sortie)"
else
  _warn "Accès suspect — contenu du fichier de test :"
  cat "$ACCESS_OUT" >&2 || true
  _err "Impossible de se connecter à ${MS_HOST}:${MS_PORT}. Vérifier les paramètres."
fi

# ---------------------------------------------------------------------------
# Version et métadonnées
# ---------------------------------------------------------------------------
_step "Phase 2 : Version moteur"

META_OUT="${OUTPUT_DIR}/_meta.json"
_sqlcmd_query "
SET NOCOUNT ON;
SELECT
    SERVERPROPERTY('ProductVersion')     AS mssql_version,
    SERVERPROPERTY('ProductLevel')       AS product_level,
    SERVERPROPERTY('Edition')            AS edition,
    SERVERPROPERTY('EngineEdition')      AS engine_edition,
    SERVERPROPERTY('ServerName')         AS server_name,
    SERVERPROPERTY('IsClustered')        AS is_clustered,
    SERVERPROPERTY('IsHadrEnabled')      AS is_hadr_enabled,
    '${KIT_VERSION}'                     AS msblitz_version,
    GETUTCDATE()                         AS collected_at_utc
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER;
" "$META_OUT"

MSSQL_VERSION="$(_sqlcmd_val "SELECT CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(50));")"
_ok "Version SQL Server : ${MSSQL_VERSION:-inconnue}"

# Vérification de version minimale supportée (SQL 2017 = 14.x)
MAJOR_VER="${MSSQL_VERSION%%.*}"
if [[ -n "$MAJOR_VER" ]] && [[ "$MAJOR_VER" =~ ^[0-9]+$ ]]; then
  if (( MAJOR_VER < 14 )); then
    _warn "Version ${MSSQL_VERSION} non live-validée (< SQL 2017). Résultats: ERROR, pas PASS."
  fi
fi

# ---------------------------------------------------------------------------
# Découverte des bases
# ---------------------------------------------------------------------------
_step "Phase 3 : Découverte des bases"

DB_LIST_OUT="${OUTPUT_DIR}/_databases.txt"
_sqlcmd_query "
SET NOCOUNT ON;
SELECT name
FROM sys.databases
WHERE name NOT IN ('master','tempdb','model','msdb','_blitz_replay')
  AND state_desc = 'ONLINE'
ORDER BY name;
" "$DB_LIST_OUT"

DATABASES=()
while IFS= read -r line; do
  line="$(echo "$line" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  [[ -z "$line" ]] && continue
  [[ "$line" =~ ^[-]+$ ]] && continue
  [[ "$line" =~ ^[0-9]+\ row ]] && continue
  [[ "$line" =~ ^name$ ]] && continue
  DATABASES+=("$line")
done < "$DB_LIST_OUT"

if [[ -n "$MS_DATABASE" ]]; then
  DATABASES=("$MS_DATABASE")
  _info "Mode mono-base : ${MS_DATABASE}"
fi

if [[ ${#DATABASES[@]} -eq 0 ]]; then
  _warn "Aucune base utilisateur trouvée (ou problème de droits). Collecte instance uniquement."
else
  _ok "Bases à collecter : ${DATABASES[*]}"
fi

# ---------------------------------------------------------------------------
# Pré-collecte des plans (cache chaud)
# ---------------------------------------------------------------------------
# Le cache de plans est sous pression dans le conteneur. On capture le résumé
# XQuery de chaque base AVANT la collecte instance et les autres bases, puis
# Phase 5 réinjecte ce fichier dans stat_db_<base>.json. Le répertoire commence
# par « _ » : il est exclu du manifeste et du bundle final.
PLAN_PREFETCH_DIR="${OUTPUT_DIR}/_plan_prefetch"
mkdir -p "$PLAN_PREFETCH_DIR"
_step "Phase 3b : Pré-collecte des plans"
if [[ ${#DATABASES[@]} -eq 0 ]]; then
  _info "Aucune base : pré-collecte ignorée"
else
  for DB in "${DATABASES[@]}"; do
    _PREF="${PLAN_PREFETCH_DIR}/${DB}.json"
    _sqlcmd "${SQL_DIR}/ms_plan_summary_dump.sql" "${_PREF}.raw" "$DB"
    _clean_json_file "${_PREF}.raw" > "$_PREF"
    rm -f "${_PREF}.raw"
    # Taille mesurée AVANT toute suppression : un plan vide (`[]`) est une
    # mesure, pas une erreur. `wc -c <` sur un fichier disparu ferait échouer
    # l'affectation sous `set -e` et arrêterait la phase 3b (constaté sur
    # l'image 2025 quand le cache de plans est évincé). Repli explicite.
    _PREFSIZE="$(wc -c < "$_PREF" 2>/dev/null | tr -d ' ' || echo 0)"
    [[ -n "$_PREFSIZE" ]] || _PREFSIZE=0
    if [[ "$_PREFSIZE" -lt 2 ]]; then
      printf '[]' > "$_PREF"
      _PREFSIZE=2
    fi
    _ok "plans ${DB} pré-collectés (${_PREFSIZE} octets)"

    if [[ "$WITH_PLAN_XML" -eq 1 ]]; then
      _XRAW="${PLAN_PREFETCH_DIR}/xml_${DB}.json.raw"
      _XCLEAN="${PLAN_PREFETCH_DIR}/xml_${DB}.json.clean"
      _XOUT="${PLAN_PREFETCH_DIR}/xml_${DB}.json"
      _sqlcmd "${SQL_DIR}/ms_plan_xml_dump.sql" "$_XRAW" "$DB"
      if [[ "${SQLCMD_LAST_RC:-0}" -eq 0 ]]; then
        _clean_json_file "$_XRAW" > "$_XCLEAN"
        _sanitize_plan_xml "$_XCLEAN" "$_XOUT"
        _XSIZE="$(wc -c < "$_XOUT" | tr -d ' ')"
        _ok "XML ${DB} pré-collecté (${_XSIZE} octets, sanitizé)"
      else
        _warn "XML ${DB} : sqlcmd exit ${SQLCMD_LAST_RC} (non collecté)"
      fi
      rm -f "$_XRAW" "$_XCLEAN"
    fi
  done
fi

# ---------------------------------------------------------------------------
# Collecte niveau instance
# ---------------------------------------------------------------------------
_step "Phase 4 : Collecte niveau instance"

_sqlcmd "${SQL_DIR}/ms_instance_dump.sql" "${OUTPUT_DIR}/instance/_raw_instance.txt"

# Parser le fichier brut : ms_instance_dump.sql contient plusieurs sections GO
# séparées. On extrait chaque section dans son fichier JSON dédié.
_parse_instance_sections() {
  local raw_file="$1"
  local out_dir="$2"
  local section_map=(
    "meta_instance:0"
    "configurations:1"
    "server_principals:2"
    "server_roles:3"
    "linked_servers:4"
    "wait_stats:5"
    "perf_counters_key:6"
    "memory_clerks:7"
    "tempdb_files:8"
    "resource_governor_config:9"
    "resource_governor_pools:10"
    "tempdb_file_space:11"
    "tempdb_session_space:12"
    "tempdb_memory_optimized:13"
    "rg_workload_groups_tempdb:14"
    "trace_flags:15"
    "sys_info:16"
    "server_audits:17"
    "assemblies:18"
    "blocking_snapshot:19"
    "adr_pvs:20"
    "tran_active_snapshot:21"
    "schedulers:22"
    "numa_nodes:23"
  )
  # Utiliser python3 pour splitter les sections JSON du fichier brut
  python3 - "$raw_file" "$out_dir" "${section_map[@]}" <<'PY'
import sys, os, json, re

raw_file = sys.argv[1]
out_dir  = sys.argv[2]
sections = sys.argv[3:]

content = open(raw_file, encoding='utf-8-sig', errors='replace').read()

# -----------------------------------------------------------------------
# Nettoyage sqlcmd : supprime les \n et \r dans les blocs JSON
# (sqlcmd word-wrap les nombres et les descriptions dans la sortie -y 0)
# -----------------------------------------------------------------------
def clean_sqlcmd_json(text):
    result = []
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if escape:
            escape = False
            result.append(ch)
            continue
        if ch == '\\' and in_string:
            escape = True
            result.append(ch)
            continue
        if ch == '"':
            in_string = not in_string
            result.append(ch)
            continue
        if in_string:
            if ch == '\n':
                result.append('\\n')
            elif ch == '\r':
                result.append('\\r')
            else:
                result.append(ch)
        else:
            if ch in ('{', '['):
                depth += 1
                result.append(ch)
            elif ch in ('}', ']'):
                depth -= 1
                result.append(ch)
            elif ch in ('\n', '\r') and depth > 0:
                # word-wrap sqlcmd hors chaîne → supprimer
                pass
            else:
                result.append(ch)
    return ''.join(result)

content = clean_sqlcmd_json(content)

# Chaque section JSON est délimitée par { ou [ au début d'une ligne
# On split sur les frontières JSON (objets ou tableaux complets)
# Stratégie : chercher les blocs JSON consécutifs
chunks = []
depth = 0
start = -1
in_string = False
escape = False

for i, ch in enumerate(content):
    if escape:
        escape = False
        continue
    if ch == '\\' and in_string:
        escape = True
        continue
    if ch == '"':
        in_string = not in_string
        continue
    if in_string:
        continue
    if ch in ('{', '['):
        if depth == 0:
            start = i
        depth += 1
    elif ch in ('}', ']'):
        depth -= 1
        if depth == 0 and start >= 0:
            chunks.append(content[start:i+1])
            start = -1

for idx, (s, chunk) in enumerate(zip(sections, chunks)):
    fname = s.split(':')[0]
    outpath = os.path.join(out_dir, fname + '.json')
    # Valider le JSON
    try:
        json.loads(chunk)
        with open(outpath, 'w', encoding='utf-8') as f:
            f.write(chunk)
    except json.JSONDecodeError as e:
        # Écrire un objet d'absence plutôt qu'un fichier vide
        with open(outpath, 'w', encoding='utf-8') as f:
            json.dump({"_family": fname, "_present": False,
                       "_reason": f"parse_error: {e}"}, f)

# Sections non remplies
for idx in range(len(chunks), len(sections)):
    fname = sections[idx].split(':')[0]
    outpath = os.path.join(out_dir, fname + '.json')
    with open(outpath, 'w', encoding='utf-8') as f:
        json.dump({"_family": fname, "_present": False,
                   "_reason": "section_absente_dans_sortie_sqlcmd"}, f)

print(f"OK:{len(chunks)}_sections_extraites")
PY
}

PARSE_RESULT="$(_parse_instance_sections "${OUTPUT_DIR}/instance/_raw_instance.txt" "${OUTPUT_DIR}/instance")"
_ok "Sections instance extraites : $PARSE_RESULT"

# Vérifier les fichiers critiques de la section instance
for _crit in configurations server_principals wait_stats; do
  if [[ -f "${OUTPUT_DIR}/instance/${_crit}.json" ]]; then
    _size="$(wc -c < "${OUTPUT_DIR}/instance/${_crit}.json" | tr -d ' ')"
    if (( _size < 50 )); then
      _warn "Section instance/${_crit}.json suspecte (${_size} octets)"
    else
      _ok "instance/${_crit}.json (${_size} octets)"
    fi
  else
    _warn "Section instance/${_crit}.json absente"
  fi
done

# ---------------------------------------------------------------------------
# Collecte par base : catalogue + statistiques
# ---------------------------------------------------------------------------
_step "Phase 5 : Collecte par base"

COLLECTED_DBS=()
for DB in "${DATABASES[@]}"; do
  _info "→ Base : ${DB}"

  # Catalog dump — fichier à la racine du bundle (convention battle-test)
  CATALOG_OUT="${OUTPUT_DIR}/catalog_db_${DB}.json"
  _sqlcmd "${SQL_DIR}/ms_catalog_dump.sql" "${CATALOG_OUT}.raw" "$DB"

  # Parser les sections du catalog (même logique que instance)
  python3 - "${CATALOG_OUT}.raw" "$CATALOG_OUT" <<'PY'
import sys, json

raw_file = sys.argv[1]
out_file = sys.argv[2]

def clean_sqlcmd_json(text):
    result = []; depth = 0; in_string = False; escape = False
    for ch in text:
        if escape: escape = False; result.append(ch); continue
        if ch == '\\' and in_string: escape = True; result.append(ch); continue
        if ch == '"': in_string = not in_string; result.append(ch); continue
        if in_string:
            if ch == '\n': result.append('\\n')
            elif ch == '\r': result.append('\\r')
            else: result.append(ch)
        else:
            if ch in ('{','['): depth += 1; result.append(ch)
            elif ch in ('}',']'): depth -= 1; result.append(ch)
            elif ch in ('\n','\r') and depth > 0: pass
            else: result.append(ch)
    return ''.join(result)

content = clean_sqlcmd_json(open(raw_file, encoding='utf-8-sig', errors='replace').read())

# Chercher tous les blobs JSON et les agréger dans un objet
chunks = []
depth = 0; start = -1; in_string = False; escape = False

for i, ch in enumerate(content):
    if escape: escape = False; continue
    if ch == '\\' and in_string: escape = True; continue
    if ch == '"': in_string = not in_string; continue
    if in_string: continue
    if ch in ('{','['): 
        if depth == 0: start = i
        depth += 1
    elif ch in ('}',']'):
        depth -= 1
        if depth == 0 and start >= 0:
            chunks.append(content[start:i+1])
            start = -1

section_names = [
    "db_options", "tables", "indexes", "statistics",
    "scalar_functions", "function_stats", "db_permissions", "guest_account",
    "tde", "query_store_options", "connections_encryption", "query_store_variants"
]
result = {}
for name, chunk in zip(section_names, chunks):
    try:
        result[name] = json.loads(chunk)
    except Exception as e:
        result[name] = {"_present": False, "_reason": f"parse_error:{e}"}
for name in section_names[len(chunks):]:
    result[name] = {"_present": False, "_reason": "section_absente"}

result["_family"] = "catalog"
result["_measured_at"] = None  # sera rempli par le manifeste

with open(out_file, 'w', encoding='utf-8') as f:
    json.dump(result, f, default=str)
print("OK")
PY
  rm -f "${CATALOG_OUT}.raw"
  _CSIZE="$(wc -c < "$CATALOG_OUT" | tr -d ' ')"
  if (( _CSIZE < 100 )); then
    _warn "catalog_db_${DB}.json suspect (${_CSIZE} octets)"
  else
    _ok "catalog_db_${DB}.json (${_CSIZE} octets)"
  fi

  # Stat dump — fichier à la racine du bundle
  STAT_OUT="${OUTPUT_DIR}/stat_db_${DB}.json"
  _sqlcmd "${SQL_DIR}/ms_stat_dump.sql" "${STAT_OUT}.raw" "$DB"

  python3 - "${STAT_OUT}.raw" "$STAT_OUT" "${PLAN_PREFETCH_DIR}/${DB}.json" <<'PY'
import sys, json, os

raw_file = sys.argv[1]
out_file = sys.argv[2]
prefetch_file = sys.argv[3] if len(sys.argv) > 3 else ""

def clean_sqlcmd_json(text):
    result = []; depth = 0; in_string = False; escape = False
    for ch in text:
        if escape: escape = False; result.append(ch); continue
        if ch == '\\' and in_string: escape = True; result.append(ch); continue
        if ch == '"': in_string = not in_string; result.append(ch); continue
        if in_string:
            if ch == '\n': result.append('\\n')
            elif ch == '\r': result.append('\\r')
            else: result.append(ch)
        else:
            if ch in ('{','['): depth += 1; result.append(ch)
            elif ch in ('}',']'): depth -= 1; result.append(ch)
            elif ch in ('\n','\r') and depth > 0: pass
            else: result.append(ch)
    return ''.join(result)

content = clean_sqlcmd_json(open(raw_file, encoding='utf-8-sig', errors='replace').read())
chunks = []
depth = 0; start = -1; in_string = False; escape = False

for i, ch in enumerate(content):
    if escape: escape = False; continue
    if ch == '\\' and in_string: escape = True; continue
    if ch == '"': in_string = not in_string; continue
    if in_string: continue
    if ch in ('{','['): 
        if depth == 0: start = i
        depth += 1
    elif ch in ('}',']'):
        depth -= 1
        if depth == 0 and start >= 0:
            chunks.append(content[start:i+1])
            start = -1

section_names = [
    "plan_summary_top30",
    "index_usage", "missing_indexes", "index_fragmentation",
    "vlf_count", "db_files", "redundant_indexes",
    "query_store_top50", "plan_cache_top30",
    "stat_histograms"
]
result = {}
for name, chunk in zip(section_names, chunks):
    try:
        result[name] = json.loads(chunk)
    except Exception as e:
        result[name] = {"_present": False, "_reason": f"parse_error:{e}"}
for name in section_names[len(chunks):]:
    result[name] = {"_present": False, "_reason": "section_absente"}

# Réinjecter la pré-collecte à chaud des plans (prioritaire sur la section 9,
# collectée plus tard et sujette à l'éviction du cache).
if prefetch_file and os.path.isfile(prefetch_file):
    try:
        with open(prefetch_file, encoding='utf-8-sig') as f:
            prefetched = json.load(f)
        if isinstance(prefetched, list):
            result["plan_summary_top30"] = prefetched
    except Exception:
        pass

result["_family"] = "stat"
with open(out_file, 'w', encoding='utf-8') as f:
    json.dump(result, f, default=str)
print("OK")
PY
  rm -f "${STAT_OUT}.raw"
  _SSIZE="$(wc -c < "$STAT_OUT" | tr -d ' ')"
  if (( _SSIZE < 100 )); then
    _warn "stat_db_${DB}.json suspect (${_SSIZE} octets)"
  else
    _ok "stat_db_${DB}.json (${_SSIZE} octets)"
  fi

  # Columnstore (L11.3) — row groups physiques par base. Le dump SQL émet soit
  # un tableau JSON ([] = aucun row group Columnstore = mesure valide), soit
  # une déclaration _present:false (DMV absente sur SQL < 2016). On valide le
  # JSON et on déclare une absence explicite en repli (jamais un fichier vide).
  CS_OUT="${OUTPUT_DIR}/columnstore_db_${DB}.json"
  _sqlcmd "${SQL_DIR}/ms_columnstore_dump.sql" "${CS_OUT}.raw" "$DB"
  _clean_json_file "${CS_OUT}.raw" > "$CS_OUT"
  rm -f "${CS_OUT}.raw"
  python3 - "$CS_OUT" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding='utf-8-sig') as f:
        data = json.load(f)
except Exception:
    data = None
if not isinstance(data, (list, dict)):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump({"_family": "columnstore", "_present": False,
                   "_reason": "section columnstore illisible"}, f)
PY
  if grep -q '"_present": false' "$CS_OUT" 2>/dev/null; then
    _info "columnstore ${DB} : famille absente ($(python3 -c "import json;print(json.load(open('$CS_OUT')).get('_reason',''))" 2>/dev/null))"
  else
    _ok "columnstore_db_${DB}.json ($(wc -c < "$CS_OUT" | tr -d ' ') octets)"
  fi

  # Hekaton (L11.3) — index hash des tables mémoire-optimisées par base.
  XTP_OUT="${OUTPUT_DIR}/xtp_db_${DB}.json"
  _sqlcmd "${SQL_DIR}/ms_xtp_dump.sql" "${XTP_OUT}.raw" "$DB"
  _clean_json_file "${XTP_OUT}.raw" > "$XTP_OUT"
  rm -f "${XTP_OUT}.raw"
  python3 - "$XTP_OUT" <<'PY'
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding='utf-8-sig') as f:
        data = json.load(f)
except Exception:
    data = None
if not isinstance(data, (list, dict)):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump({"_family": "xtp", "_present": False,
                   "_reason": "section xtp illisible"}, f)
PY
  if grep -q '"_present": false' "$XTP_OUT" 2>/dev/null; then
    _info "xtp ${DB} : famille absente ($(python3 -c "import json;print(json.load(open('$XTP_OUT')).get('_reason',''))" 2>/dev/null))"
  else
    _ok "xtp_db_${DB}.json ($(wc -c < "$XTP_OUT" | tr -d ' ') octets)"
  fi

  # XML showplan optionnel (--with-plan-xml) : copié depuis la pré-collecte
  # à chaud (déjà sanitizée), jamais requêté après l'éviction du cache.
  if [[ "$WITH_PLAN_XML" -eq 1 ]]; then
    PLAN_PREF="${PLAN_PREFETCH_DIR}/xml_${DB}.json"
    PLAN_OUT="${OUTPUT_DIR}/plans_db_${DB}.json"
    if [[ -f "$PLAN_PREF" ]]; then
      cp "$PLAN_PREF" "$PLAN_OUT"
      if grep -q '"_present": false' "$PLAN_OUT" 2>/dev/null; then
        _warn "plans_db_${DB}.json non exploitable (parse error)"
      else
        _PSIZE="$(wc -c < "$PLAN_OUT" | tr -d ' ')"
        _ok "plans_db_${DB}.json (${_PSIZE} octets, XML sanitizé)"
      fi
    else
      _warn "plans_db_${DB}.json : pré-collecte XML absente"
    fi
  fi

  COLLECTED_DBS+=("$DB")
done

# Nettoyer la pré-collecte (hors manifeste, contenu déjà sanitizé/copié).
if [[ -d "$PLAN_PREFETCH_DIR" ]]; then
  rm -f "${PLAN_PREFETCH_DIR}"/* 2>/dev/null || true
  rmdir "$PLAN_PREFETCH_DIR" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# Collecte backup (msdb)
# ---------------------------------------------------------------------------
_step "Phase 6 : Sauvegardes et intégrité (msdb)"

BACKUP_OUT="${OUTPUT_DIR}/backup/backupset.json"
_sqlcmd_json "
SET NOCOUNT ON;
SELECT
    bs.database_name,
    bs.type AS backup_type,
    MAX(bs.backup_finish_date) AS last_backup_finish,
    MIN(bs.backup_start_date)  AS first_backup_start,
    COUNT(*)                   AS backup_count
FROM msdb.dbo.backupset bs
WHERE bs.backup_finish_date IS NOT NULL
GROUP BY bs.database_name, bs.type
ORDER BY bs.database_name, bs.type
FOR JSON PATH;
" "$BACKUP_OUT"

_ok "backupset.json collecté"

# Pages suspectes
INTEGRITY_OUT="${OUTPUT_DIR}/backup/integrity.json"
_sqlcmd_json "
SET NOCOUNT ON;
SELECT
    database_id,
    file_id,
    page_id,
    event_type,
    error_count,
    last_update_date
FROM msdb.dbo.suspect_pages
ORDER BY database_id, file_id, page_id
FOR JSON PATH;
" "$INTEGRITY_OUT"
_ok "integrity.json (suspect_pages) collecté"

# ---------------------------------------------------------------------------
# Collecte Agent jobs
# ---------------------------------------------------------------------------
_step "Phase 7 : Jobs SQL Server Agent"

JOBS_OUT="${OUTPUT_DIR}/agent/jobs.json"
_sqlcmd_json "
SET NOCOUNT ON;
SELECT
    j.job_id,
    j.name AS job_name,
    j.enabled,
    j.date_created,
    j.date_modified,
    j.notify_level_eventlog,
    sp.type_desc AS owner_type,
    jh.last_run_outcome,
    jh.last_run_date,
    jh.last_run_time,
    jh.last_run_duration
FROM msdb.dbo.sysjobs j
LEFT JOIN sys.server_principals sp ON sp.sid = j.owner_sid
LEFT JOIN (
    SELECT
        job_id,
        MAX(run_date)                            AS last_run_date,
        MAX(run_time)                            AS last_run_time,
        MAX(run_status)                          AS last_run_outcome,
        MAX(run_duration)                        AS last_run_duration
    FROM msdb.dbo.sysjobhistory
    WHERE step_id = 0
    GROUP BY job_id
) jh ON jh.job_id = j.job_id
ORDER BY j.name
FOR JSON PATH;
" "$JOBS_OUT"
_ok "jobs.json collecté"

# ---------------------------------------------------------------------------
# HADR — Always On, FCI, mirroring
# ---------------------------------------------------------------------------
_step "Phase 8 : Haute disponibilité (HADR)"

HADR_ENABLED="$(_sqlcmd_val "SELECT CAST(ISNULL(SERVERPROPERTY('IsHadrEnabled'),0) AS INT);")"

if [[ "$HADR_ENABLED" == "1" ]]; then
  _ok "Always On détecté — collecte HADR"

  # Topologie AG — un seul document JSON : tableau d'AG, chaque AG portant ses
  # réplicas et ses listeners en sous-tableaux. Les colonnes apparues après
  # SQL 2012/2016 sont sondées (COL_LENGTH) avant d'être citées : une colonne
  # absente est substituée par NULL au lieu de tuer la section.
  # role_desc n'existe PAS dans sys.availability_replicas ; il vit dans
  # sys.dm_hadr_availability_replica_states (jointure sur replica_id+group_id).
  _sqlcmd_json "
  SET NOCOUNT ON;

  DECLARE @ag_extra NVARCHAR(MAX) = N'';
  IF COL_LENGTH('sys.availability_groups','cluster_type_desc') IS NOT NULL
      SET @ag_extra += N', ag.cluster_type_desc';
  ELSE
      SET @ag_extra += N', CAST(NULL AS NVARCHAR(60)) AS cluster_type_desc';
  IF COL_LENGTH('sys.availability_groups','required_synchronized_secondaries_to_commit') IS NOT NULL
      SET @ag_extra += N', ag.required_synchronized_secondaries_to_commit';
  ELSE
      SET @ag_extra += N', CAST(NULL AS INT) AS required_synchronized_secondaries_to_commit';
  IF COL_LENGTH('sys.availability_groups','is_distributed') IS NOT NULL
      SET @ag_extra += N', ag.is_distributed';
  ELSE
      SET @ag_extra += N', CAST(NULL AS BIT) AS is_distributed';
  IF COL_LENGTH('sys.availability_groups','basic_features') IS NOT NULL
      SET @ag_extra += N', ag.basic_features';
  ELSE
      SET @ag_extra += N', CAST(NULL AS BIT) AS basic_features';
  -- is_contained (L11.2) : AG contenue (SQL 2022+). Sondée : une colonne absente
  -- (SQL 2017/2019) est substituée par NULL, jamais citée en dur.
  IF COL_LENGTH('sys.availability_groups','is_contained') IS NOT NULL
      SET @ag_extra += N', ag.is_contained';
  ELSE
      SET @ag_extra += N', CAST(NULL AS BIT) AS is_contained';

  DECLARE @ar_extra NVARCHAR(MAX) = N'';
  IF COL_LENGTH('sys.availability_replicas','seeding_mode_desc') IS NOT NULL
      SET @ar_extra += N', ar.seeding_mode_desc';
  ELSE
      SET @ar_extra += N', CAST(NULL AS NVARCHAR(60)) AS seeding_mode_desc';
  IF COL_LENGTH('sys.availability_replicas','session_timeout') IS NOT NULL
      SET @ar_extra += N', ar.session_timeout';
  ELSE
      SET @ar_extra += N', CAST(NULL AS INT) AS session_timeout';
  IF COL_LENGTH('sys.availability_replicas','primary_role_allow_connections_desc') IS NOT NULL
      SET @ar_extra += N', ar.primary_role_allow_connections_desc';
  ELSE
      SET @ar_extra += N', CAST(NULL AS NVARCHAR(60)) AS primary_role_allow_connections_desc';
  IF COL_LENGTH('sys.availability_replicas','secondary_role_allow_connections_desc') IS NOT NULL
      SET @ar_extra += N', ar.secondary_role_allow_connections_desc';
  ELSE
      SET @ar_extra += N', CAST(NULL AS NVARCHAR(60)) AS secondary_role_allow_connections_desc';
  IF COL_LENGTH('sys.availability_replicas','backup_priority') IS NOT NULL
      SET @ar_extra += N', ar.backup_priority';
  ELSE
      SET @ar_extra += N', CAST(NULL AS INT) AS backup_priority';
  IF COL_LENGTH('sys.availability_replicas','read_only_routing_url') IS NOT NULL
      SET @ar_extra += N', ar.read_only_routing_url';
  ELSE
      SET @ar_extra += N', CAST(NULL AS NVARCHAR(256)) AS read_only_routing_url';

  DECLARE @listener_extra NVARCHAR(MAX) = N'';
  IF COL_LENGTH('sys.availability_group_listeners','is_conformant') IS NOT NULL
      SET @listener_extra += N', arl.is_conformant';
  ELSE
      SET @listener_extra += N', CAST(NULL AS BIT) AS is_conformant';

  DECLARE @sql NVARCHAR(MAX) = N'
  SELECT
      ag.name AS ag_name,
      ag.group_id,
      ag.automated_backup_preference_desc,
      ag.db_failover,
      ag.health_check_timeout'
      + @ag_extra + N',
      JSON_QUERY(ISNULL((
          SELECT
              ar.replica_server_name,
              ar.availability_mode_desc,
              ar.failover_mode_desc'
              + @ar_extra + N',
              ars.role_desc,
              ars.operational_state_desc,
              ars.connected_state_desc,
              ars.recovery_health_desc,
              ars.synchronization_health_desc
          FROM sys.availability_replicas ar
          LEFT JOIN sys.dm_hadr_availability_replica_states ars
              ON ars.replica_id = ar.replica_id
             AND ars.group_id = ar.group_id
          WHERE ar.group_id = ag.group_id
          ORDER BY ar.replica_server_name
          FOR JSON PATH, INCLUDE_NULL_VALUES
      ), ''[]'')) AS replicas,
      JSON_QUERY(ISNULL((
          SELECT
              arl.dns_name,
              arl.port'
              + @listener_extra + N'
          FROM sys.availability_group_listeners arl
          WHERE arl.group_id = ag.group_id
          ORDER BY arl.dns_name
          FOR JSON PATH, INCLUDE_NULL_VALUES
      ), ''[]'')) AS listeners
  FROM sys.availability_groups ag
  ORDER BY ag.name
  FOR JSON PATH, INCLUDE_NULL_VALUES;';

  EXEC sys.sp_executesql @sql;
  " "${OUTPUT_DIR}/hadr/ag_topology.json"

  # États par base/réplica — un seul tableau JSON valide. Les champs optionnels
  # (secondary_lag_seconds, is_commit_participant, …) sont sondés au catalogue.
  _sqlcmd_json "
  SET NOCOUNT ON;

  DECLARE @lag_expr NVARCHAR(128) =
      CASE WHEN COL_LENGTH('sys.dm_hadr_database_replica_states','secondary_lag_seconds') IS NOT NULL
           THEN N'rs.secondary_lag_seconds' ELSE N'CAST(NULL AS BIGINT)' END;
  DECLARE @commit_expr NVARCHAR(128) =
      CASE WHEN COL_LENGTH('sys.dm_hadr_database_replica_states','is_commit_participant') IS NOT NULL
           THEN N'rs.is_commit_participant' ELSE N'CAST(NULL AS BIT)' END;
  DECLARE @send_rate_expr NVARCHAR(128) =
      CASE WHEN COL_LENGTH('sys.dm_hadr_database_replica_states','log_send_rate') IS NOT NULL
           THEN N'rs.log_send_rate' ELSE N'CAST(NULL AS BIGINT)' END;
  DECLARE @suspend_reason_expr NVARCHAR(128) =
      CASE WHEN COL_LENGTH('sys.dm_hadr_database_replica_states','suspend_reason_desc') IS NOT NULL
           THEN N'rs.suspend_reason_desc' ELSE N'CAST(NULL AS NVARCHAR(60))' END;
  -- low_water_mark_for_ghosts (L11.2) : LSN du fantôme le plus ancien retenu ;
  -- figé (valeur inchangée) il signale une purge bloquée (redo arriéré). Sondé.
  DECLARE @lwm_ghosts_expr NVARCHAR(128) =
      CASE WHEN COL_LENGTH('sys.dm_hadr_database_replica_states','low_water_mark_for_ghosts') IS NOT NULL
           THEN N'rs.low_water_mark_for_ghosts' ELSE N'CAST(NULL AS NUMERIC(25,0))' END;

  DECLARE @sql NVARCHAR(MAX) = N'
  SELECT ISNULL((
      SELECT
          ag.name AS ag_name,
          adb.database_name,
          ar.replica_server_name,
          rs.group_database_id,
          rs.synchronization_state_desc,
          rs.synchronization_health_desc,
          rs.log_send_queue_size,
          ' + @send_rate_expr + N' AS log_send_rate,
          rs.redo_queue_size,
          rs.redo_rate,
          ' + @lwm_ghosts_expr + N' AS low_water_mark_for_ghosts,
          rs.last_commit_time,
          rs.is_suspended,
          ' + @suspend_reason_expr + N' AS suspend_reason_desc,
          ' + @lag_expr + N' AS secondary_lag_seconds,
          ' + @commit_expr + N' AS is_commit_participant
      FROM sys.dm_hadr_database_replica_states rs
      JOIN sys.availability_databases_cluster adb
          ON adb.group_database_id = rs.group_database_id
         AND adb.group_id = rs.group_id
      JOIN sys.availability_replicas ar
          ON ar.replica_id = rs.replica_id
         AND ar.group_id = rs.group_id
      JOIN sys.availability_groups ag ON ag.group_id = rs.group_id
      ORDER BY ag.name, adb.database_name, ar.replica_server_name
      FOR JSON PATH, INCLUDE_NULL_VALUES
  ), ''[]'');';

  EXEC sys.sp_executesql @sql;
  " "${OUTPUT_DIR}/hadr/replica_states.json"

  # Mirroring (déprécié) : un AG actif exclut le mirroring, mais le fichier doit
  # rester un document JSON valide — [] mesuré vaut mieux qu'un fallback ambigu.
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      d.name AS database_name,
      dm.mirroring_state_desc,
      dm.mirroring_role_desc,
      dm.mirroring_safety_level_desc
  FROM sys.databases d
  JOIN sys.database_mirroring dm ON dm.database_id = d.database_id
  WHERE dm.mirroring_state IS NOT NULL
  FOR JSON PATH
  ), '[]');
  " "${OUTPUT_DIR}/hadr/mirroring.json"

  # Réparation automatique de pages (L11.4) : sys.dm_hadr_auto_page_repair liste
  # les tentatives de réparation automatique de pages corrompues sur les
  # réplicas secondaires (Always On). Une entrée = une page corrompue détectée
  # et réparée depuis un partenaire. ZERO-KNOWLEDGE : identifiants de base et
  # numéros de page uniquement, aucune donnée métier.
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      d.name AS database_name,
      apr.file_id,
      apr.page_id,
      apr.error_type,
      apr.page_status,
      apr.modification_time,
      apr.page_repaired_by
  FROM sys.dm_hadr_auto_page_repair apr
  JOIN sys.databases d ON d.database_id = apr.database_id
  ORDER BY d.name, apr.modification_time DESC
  FOR JSON PATH, INCLUDE_NULL_VALUES
  ), '[]');
  " "${OUTPUT_DIR}/hadr/auto_page_repair.json"

  _ok "HADR collecté"
else
  # Pas d'AG : vérifier FCI et mirroring
  FCI_ENABLED="$(_sqlcmd_val "SELECT CAST(ISNULL(SERVERPROPERTY('IsClustered'),0) AS INT);")"
  if [[ "$FCI_ENABLED" == "1" ]]; then
    _ok "FCI détecté"
    printf '{"_family":"hadr","_note":"FCI_detecte_pas_AG","IsClustered":true}' > "${OUTPUT_DIR}/hadr/ag_topology.json"
  else
    printf '{"_family":"hadr","_present":false,"_reason":"HADR_non_active_IsHadrEnabled=0"}' > "${OUTPUT_DIR}/hadr/ag_topology.json"
  fi

  # Mirroring (déprécié mais à détecter). ISNULL(...) garantit un tableau
  # vide valide quand aucune base n'est miroitée (sinon sqlcmd n'émet rien).
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      d.name AS database_name,
      dm.mirroring_state_desc,
      dm.mirroring_role_desc,
      dm.mirroring_safety_level_desc
  FROM sys.databases d
  JOIN sys.database_mirroring dm ON dm.database_id = d.database_id
  WHERE dm.mirroring_state IS NOT NULL
  FOR JSON PATH
  ), '[]');
  " "${OUTPUT_DIR}/hadr/mirroring.json"

  # Réparation automatique de pages (L11.4) : sans Always On, aucune réparation
  # automatique n'existe. On DÉCLARE la famille absente avec un motif mesuré
  # (le contrôle AG-10 est alors NA conditionnel, jamais un PASS silencieux).
  printf '{"_family":"hadr_auto_page_repair","_present":false,"_reason":"HADR non activé (IsHadrEnabled=0) : aucune réparation automatique de pages"}' > "${OUTPUT_DIR}/hadr/auto_page_repair.json"
fi

# ---------------------------------------------------------------------------
# RÉPLICATION (L11.2) — distribution, backlog, immediate_sync, gros lots
#  Collectée seulement si une base de distribution existe (réplication
#  configurée). Sinon la famille est DÉCLARÉE absente (_present: false) avec
#  un motif mesuré : les contrôles REPL-* sont alors NA motivé, jamais PASS.
#  ZERO-KNOWLEDGE : la colonne distribution.dbo.MSrepl_commands.command est un
#  flux binaire propriétaire (contient les données répliquées) — JAMAIS
#  exportée. On ne mesure que la TAILLE (DATALENGTH) et le nombre de lignes.
# ---------------------------------------------------------------------------
_step "Phase 8b : Réplication (distribution)"

REPL_DIST_DB="$(_sqlcmd_val "SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.databases WHERE name = N'distribution') THEN 1 ELSE 0 END;")"
REPL_PUBLISHED="$(_sqlcmd_val "SELECT COUNT(*) FROM sys.databases WHERE is_published = 1;")"

if [[ "$REPL_DIST_DB" == "1" ]]; then
  _ok "Base de distribution détectée — collecte réplication"

  # Publications : immediate_sync / allow_anonymous / statut / type.
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      p.publisher_db,
      p.publication,
      p.publication_type,
      p.immediate_sync,
      p.allow_anonymous,
      p.allow_push,
      p.allow_pull,
      p.independent_agent,
      p.sync_method,
      p.retention,
      (SELECT COUNT(*) FROM dbo.MSarticles a WHERE a.publication_id = p.publication_id) AS article_count
  FROM dbo.MSpublications p
  ORDER BY p.publisher_db, p.publication
  FOR JSON PATH
  ), '[]');
  " "${OUTPUT_DIR}/repl/publications.json" "distribution"

  # Backlog par article : UndelivCmdsInDistDB (commandes non livrées au
  # abonné), DelivCmdsInDistDB (déjà livrées). MSdistribution_status est une
  # vue de synthèse du travail en attente dans la base de distribution.
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      s.agent_id,
      s.article_id,
      s.UndelivCmdsInDistDB,
      s.DelivCmdsInDistDB
  FROM dbo.MSdistribution_status s
  ORDER BY s.UndelivCmdsInDistDB DESC, s.agent_id, s.article_id
  FOR JSON PATH
  ), '[]');
  " "${OUTPUT_DIR}/repl/distribution_status.json" "distribution"

  # Gros lots : comptage des commandes répliquées par taille (DATALENGTH du
  # flux binaire) — le contenu lui-même ne quitte JAMAIS le serveur.
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      COUNT(*) AS command_count,
      SUM(CASE WHEN DATALENGTH([command]) >= 65536 THEN 1 ELSE 0 END) AS large_command_count,
      MAX(DATALENGTH([command])) AS max_command_bytes,
      SUM(CASE WHEN partial_command = 1 THEN 1 ELSE 0 END) AS partial_command_count
  FROM dbo.MSrepl_commands
  FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
  ), '{}');
  " "${OUTPUT_DIR}/repl/commands.json" "distribution"

  # Transactions en attente de distribution (MSrepl_transactions) : profondeur
  # de la file du Log Reader (retard de lecture du journal publié).
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      publisher_database_id,
      COUNT(*) AS pending_transactions,
      DATEDIFF(SECOND, MIN(entry_time), GETDATE()) AS oldest_pending_seconds
  FROM dbo.MSrepl_transactions
  GROUP BY publisher_database_id
  FOR JSON PATH
  ), '[]');
  " "${OUTPUT_DIR}/repl/pending_transactions.json" "distribution"

  # Statut du Log Reader / Distribution agent (dernier message, durée).
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT ISNULL((
  SELECT
      a.name AS agent_name,
      a.publisher_db,
      a.publication,
      a.subscriber_db,
      a.subscription_type,
      a.agent_type,
      h.[time] AS last_time,
      h.duration AS last_duration,
      h.comments AS last_comments,
      h.error_id AS last_error_id
  FROM dbo.MSdistribution_agents a
  LEFT JOIN dbo.MSdistribution_history h
      ON h.agent_id = a.id
     AND h.[time] = (SELECT MAX(h2.[time]) FROM dbo.MSdistribution_history h2 WHERE h2.agent_id = a.id)
  ORDER BY a.name
  FOR JSON PATH, INCLUDE_NULL_VALUES
  ), '[]');
  " "${OUTPUT_DIR}/repl/agents.json" "distribution"

  _ok "Réplication collectée"
else
  if [[ "$REPL_PUBLISHED" == "0" ]]; then
    printf '{"_family":"replication","_present":false,"_reason":"aucune base de distribution : réplication non configurée"}' > "${OUTPUT_DIR}/repl/publications.json"
  else
    printf '{"_family":"replication","_present":false,"_reason":"base publiée mais distribution absente (configuration incomplète)"}' > "${OUTPUT_DIR}/repl/publications.json"
  fi
  printf '{"_family":"replication","_present":false,"_reason":"replication_non_configuree"}' > "${OUTPUT_DIR}/repl/distribution_status.json"
  printf '{"_family":"replication","_present":false,"_reason":"replication_non_configuree"}' > "${OUTPUT_DIR}/repl/commands.json"
  printf '{"_family":"replication","_present":false,"_reason":"replication_non_configuree"}' > "${OUTPUT_DIR}/repl/pending_transactions.json"
  printf '{"_family":"replication","_present":false,"_reason":"replication_non_configuree"}' > "${OUTPUT_DIR}/repl/agents.json"
  _info "Réplication non configurée — famille déclarée absente"
fi

# ---------------------------------------------------------------------------
# Vérification zero-knowledge : aucun password_hash dans le bundle
# ---------------------------------------------------------------------------
_step "Phase 9 : Vérification zero-knowledge"

ZK_FAIL=0
while IFS= read -r _jfile; do
  if grep -qE '"(password_hash|pwd_hash)"[[:space:]]*:[[:space:]]*"[^"]+"|0x0200[0-9A-Fa-f]{60,}' "$_jfile" 2>/dev/null; then
    _warn "FUITE ZK détectée dans : ${_jfile}"
    ZK_FAIL=1
  fi
done < <(find "$OUTPUT_DIR" -name "*.json" -not -name "manifest.json")

if [[ "$ZK_FAIL" -eq 0 ]]; then
  _ok "Zero-knowledge : aucun hash de mot de passe détecté"
fi

# ---------------------------------------------------------------------------
# Manifeste (écrit EN DERNIER — gate de rejeu)
# ---------------------------------------------------------------------------
_step "Phase 10 : Écriture du manifeste"

MANIFEST="${OUTPUT_DIR}/manifest.json"

# Construire la liste des fichiers avec leurs tailles
python3 - "$OUTPUT_DIR" "$MANIFEST" "$MSSQL_VERSION" "$KIT_VERSION" "${COLLECTED_DBS[@]+"${COLLECTED_DBS[@]}"}" <<'PY'
import sys, os, json
from datetime import datetime, timezone

out_dir     = sys.argv[1]
manifest_f  = sys.argv[2]
mssql_ver   = sys.argv[3]
kit_ver     = sys.argv[4]
databases   = sys.argv[5:]

files = []
for root, dirs, fnames in os.walk(out_dir):
    # Exclure le manifeste lui-même et les fichiers temporaires
    dirs[:] = [d for d in dirs if not d.startswith('_')]
    for fname in sorted(fnames):
        if fname == 'manifest.json': continue
        if fname.startswith('_'): continue
        fpath = os.path.join(root, fname)
        rel   = os.path.relpath(fpath, out_dir)
        size  = os.path.getsize(fpath)
        files.append({"name": rel, "size_bytes": size})

manifest = {
    "msblitz_version": kit_ver,
    "mssql_version":   mssql_ver,
    "collected_at_utc": datetime.now(timezone.utc).isoformat(),
    "databases": databases,
    "files":     files,
    "schema_version": "2"
}

with open(manifest_f, 'w', encoding='utf-8') as f:
    json.dump(manifest, f, indent=2)

print(f"manifest.json écrit : {len(files)} fichiers, {len(databases)} base(s)")
PY

MANIFEST_RESULT="$(_sqlcmd_val "SELECT 1;" 2>/dev/null || true)"
_ok "manifest.json écrit EN DERNIER"

# ---------------------------------------------------------------------------
# SHA256SUMS
# ---------------------------------------------------------------------------
_step "Phase 11 : SHA256SUMS"

(
  cd "$OUTPUT_DIR"
  find . -name "*.json" -not -name "SHA256SUMS" | sort | while read -r f; do
    sha256sum "$f"
  done
) > "${OUTPUT_DIR}/SHA256SUMS"
_ok "SHA256SUMS généré"

# ---------------------------------------------------------------------------
# Résumé
# ---------------------------------------------------------------------------
echo ""
_step "=== COLLECTE TERMINÉE ==="
_ok "Bundle : ${OUTPUT_DIR}"
_ok "Bases collectées : ${#COLLECTED_DBS[@]}"
_ok "Fichiers : $(find "$OUTPUT_DIR" -name "*.json" | wc -l)"

if [[ "$ZK_FAIL" -ne 0 ]]; then
  _warn "Vérification zero-knowledge : ECHEC — corriger avant de livrer"
  exit 1
fi

exit 0
