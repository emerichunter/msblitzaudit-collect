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
#    --no-schema-dump         Ne pas exporter le DDL via sqlcmd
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
NO_SCHEMA_DUMP=0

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
    --no-schema-dump)    NO_SCHEMA_DUMP=1;      shift ;;
    -h|--help)           usage ;;
    *) _err "Argument inconnu : $1" ;;
  esac
done

# ---------------------------------------------------------------------------
# Détection de sqlcmd (hôte ou conteneur)
# ---------------------------------------------------------------------------
SQLCMD_CMD=""
SQLCMD_IN_DOCKER=0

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

mkdir -p "${OUTPUT_DIR}/instance" "${OUTPUT_DIR}/backup" "${OUTPUT_DIR}/agent" "${OUTPUT_DIR}/hadr"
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
    if [[ -n "$MS_PASSWORD" ]]; then
      docker exec -e "SQLCMDPASSWORD=${MS_PASSWORD}" "$DOCKER_CONTAINER" \
        "$SQLCMD_CMD" -S "localhost,${MS_PORT}" -U "$MS_USER" \
          -d "$db" -C -y 0 -i "$tmp_in" -o "$tmp_out" \
          2>/dev/null || true
    else
      docker exec "$DOCKER_CONTAINER" \
        "$SQLCMD_CMD" -S "localhost,${MS_PORT}" -U "$MS_USER" \
          -d "$db" -C -y 0 -i "$tmp_in" -o "$tmp_out" \
          2>/dev/null || true
    fi

    docker cp "${DOCKER_CONTAINER}:${tmp_out}" "$out_file" 2>/dev/null \
      || printf '{"_sqlcmd_error":"docker_cp_failed"}' > "$out_file"
    docker exec "$DOCKER_CONTAINER" rm -f "$tmp_in" "$tmp_out" 2>/dev/null || true

  else
    local conn_args=(-S "${MS_HOST},${MS_PORT}" -U "$MS_USER" -d "$db" -C -b)
    [[ -n "$MS_PASSWORD" ]] && conn_args+=(-P "$MS_PASSWORD")
    "$SQLCMD_CMD" "${conn_args[@]}" -i "$sql_file" -o "$out_file" 2>/dev/null || true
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
        # Écrire directement dans le fichier (stdout → remplace le fichier brut)
        print(chunk, end='')
        raise SystemExit(0)
    except: pass

# Aucun JSON valide trouvé
print('{"_family":"unknown","_present":false,"_reason":"no_valid_json_in_sqlcmd_output"}', end='')
PYEOF
}

# _sqlcmd_json QUERY OUT_FILE [DATABASE]
# Exécute une requête et extrait le JSON propre dans OUT_FILE
_sqlcmd_json() {
  local query="$1"
  local out_file="$2"
  local db="${3:-master}"
  local tmp_raw
  tmp_raw="$(mktemp /tmp/blitz_raw_XXXXXX.txt)"
  _sqlcmd_query "$query" "$tmp_raw" "$db"
  _clean_json_file "$tmp_raw" > "$out_file"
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
# Collecte niveau instance
# ---------------------------------------------------------------------------
_step "Phase 3 : Collecte niveau instance"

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
    "trace_flags:11"
    "sys_info:12"
    "server_audits:13"
    "assemblies:14"
    "blocking_snapshot:15"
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
# Découverte des bases
# ---------------------------------------------------------------------------
_step "Phase 4 : Découverte des bases"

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
    "scalar_functions", "db_permissions", "guest_account",
    "tde", "query_store_options", "connections_encryption"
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

  python3 - "${STAT_OUT}.raw" "$STAT_OUT" <<'PY'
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
    "index_usage", "missing_indexes", "index_fragmentation",
    "vlf_count", "db_files", "redundant_indexes",
    "query_store_top50", "plan_cache_top30"
]
result = {}
for name, chunk in zip(section_names, chunks):
    try:
        result[name] = json.loads(chunk)
    except Exception as e:
        result[name] = {"_present": False, "_reason": f"parse_error:{e}"}
for name in section_names[len(chunks):]:
    result[name] = {"_present": False, "_reason": "section_absente"}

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

  COLLECTED_DBS+=("$DB")
done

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

  # Topologie AG
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT
      ag.name AS ag_name,
      ag.group_id,
      ag.automated_backup_preference_desc,
      ar.replica_server_name,
      ar.availability_mode_desc,
      ar.failover_mode_desc,
      ar.role_desc,
      ar.read_only_routing_url,
      arl.dns_name AS listener_dns,
      arl.port     AS listener_port
  FROM sys.availability_groups ag
  JOIN sys.availability_replicas ar ON ar.group_id = ag.group_id
  LEFT JOIN sys.availability_group_listeners arl ON arl.group_id = ag.group_id
  ORDER BY ag.name, ar.replica_server_name
  FOR JSON PATH;
  " "${OUTPUT_DIR}/hadr/ag_topology.json"

  # États par réplica
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT
      ag.name AS ag_name,
      adb.database_name,
      rs.replica_id,
      rs.synchronization_state_desc,
      rs.synchronization_health_desc,
      rs.log_send_queue_size,
      rs.redo_queue_size,
      rs.redo_rate,
      rs.last_commit_time,
      rs.is_suspended,
      rs.suspend_reason_desc
  FROM sys.dm_hadr_database_replica_states rs
  JOIN sys.availability_databases_cluster adb ON adb.group_database_id = rs.group_database_id
  JOIN sys.availability_groups ag ON ag.group_id = rs.group_id
  ORDER BY ag.name, adb.database_name
  FOR JSON PATH;
  " "${OUTPUT_DIR}/hadr/replica_states.json"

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

  # Mirroring (déprécié mais à détecter)
  _sqlcmd_json "
  SET NOCOUNT ON;
  SELECT
      d.name AS database_name,
      dm.mirroring_state_desc,
      dm.mirroring_role_desc,
      dm.mirroring_safety_level_desc
  FROM sys.databases d
  JOIN sys.database_mirroring dm ON dm.database_id = d.database_id
  WHERE dm.mirroring_state IS NOT NULL
  FOR JSON PATH;
  " "${OUTPUT_DIR}/hadr/mirroring.json"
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
    "schema_version": "1"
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
