#Requires -Version 5.1
<#
.SYNOPSIS
    ms_collect.ps1 — Orchestrateur de collecte SQL Server (PowerShell 5.1)
    Lignes msblitzaudit — marque « Audit Sec »

.DESCRIPTION
    Collecte un instantané zero-knowledge d'une instance SQL Server.
    Aucun password_hash, aucun texte de requête, aucun littéral de paramètre
    ne quitte le serveur. Produit un bundle JSON + manifest.json + SHA256SUMS.

    UTF-8 AVEC BOM (PowerShell 5.1 natif) + CRLF.
    NB : n'utilise pas $Host pour éviter la collision avec la variable automatique.

.PARAMETER SqlHost
    Hôte SQL Server (défaut : localhost)

.PARAMETER Port
    Port TCP (défaut : 1433)

.PARAMETER SqlUser
    Compte de connexion (défaut : sa)

.PARAMETER SqlPassword
    Mot de passe (ou variable d'environnement MSSQL_PWD)

.PARAMETER Database
    Collecter une seule base (défaut : toutes)

.PARAMETER OutputDir
    Répertoire de sortie (défaut : auto-généré)

.PARAMETER DockerContainer
    Exécuter sqlcmd dans ce conteneur Docker

.PARAMETER NoSchemaDump
    Ne pas exporter le DDL

.EXAMPLE
    .\ms_collect.ps1 -SqlHost sqlserver.corp -Port 1433 -SqlUser audit -SqlPassword S3cr3t

.EXAMPLE
    .\ms_collect.ps1 -DockerContainer msblitz-test -SqlUser sa -SqlPassword Str0ng!Passw0rd

.NOTES
    Prérequis : sqlcmd accessible dans PATH ou dans le conteneur Docker.
    L'image mcr.microsoft.com/mssql/server contient /opt/mssql-tools18/bin/sqlcmd.
#>
[CmdletBinding()]
param(
    [string]$SqlHost          = "localhost",
    [int]   $Port             = 1433,
    [string]$SqlUser          = "sa",
    [string]$SqlPassword      = $env:MSSQL_PWD,
    [string]$Database         = "",
    [string]$OutputDir        = "",
    [string]$DockerContainer  = "",
    [switch]$NoSchemaDump
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$KitVersion = "1.0.0"
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$SqlDir     = Join-Path $ScriptDir "sql"

# ---------------------------------------------------------------------------
# Helpers d'affichage (NB : on évite $Host — variable automatique PS)
# ---------------------------------------------------------------------------
function Write-Step  { param($msg) Write-Host "  ==> $msg" -ForegroundColor Cyan }
function Write-Ok    { param($msg) Write-Host "  OK   $msg" -ForegroundColor Green }
function Write-Warn  { param($msg) Write-Host "  WARN $msg" -ForegroundColor Yellow }
function Write-Blitz { param($msg) Write-Host "  $msg" -ForegroundColor Gray }

function Fail {
    param($msg)
    Write-Host "  ERR  $msg" -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------------------
# Détection de sqlcmd
# ---------------------------------------------------------------------------
Write-Step "Détection de sqlcmd"

$SqlcmdPath    = ""
$SqlcmdInDocker = $false

if ($DockerContainer -ne "") {
    $paths = @("/opt/mssql-tools18/bin/sqlcmd", "/opt/mssql-tools/bin/sqlcmd", "sqlcmd")
    foreach ($p in $paths) {
        $result = & docker exec $DockerContainer sh -c "test -x $p && echo OK" 2>$null
        if ($result -eq "OK") {
            $SqlcmdPath    = $p
            $SqlcmdInDocker = $true
            break
        }
    }
    if ($SqlcmdPath -eq "") {
        Fail "sqlcmd introuvable dans le conteneur ${DockerContainer}."
    }
    Write-Ok "sqlcmd dans le conteneur : $SqlcmdPath"
} else {
    $candidates = @("sqlcmd", "/opt/mssql-tools18/bin/sqlcmd", "/opt/mssql-tools/bin/sqlcmd")
    foreach ($c in $candidates) {
        try {
            $null = Get-Command $c -ErrorAction Stop
            $SqlcmdPath = $c
            break
        } catch {}
    }
    if ($SqlcmdPath -eq "") {
        Fail "sqlcmd introuvable dans PATH. Installer sqlcmd ou utiliser -DockerContainer."
    }
    Write-Ok "sqlcmd : $SqlcmdPath"
}

# ---------------------------------------------------------------------------
# Répertoire de sortie
# ---------------------------------------------------------------------------
$Timestamp   = Get-Date -Format "yyyyMMdd_HHmmss"
$InstanceTag = "${SqlHost}_${Port}" -replace '[^a-zA-Z0-9_]', '_'

if ($OutputDir -eq "") {
    $OutputDir = Join-Path (Get-Location) "mssql_audit_${InstanceTag}_${Timestamp}"
}

foreach ($sub in @("instance", "databases", "backup", "agent", "hadr")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir $sub) | Out-Null
}

Write-Step "Collecte SQL Server — ${SqlHost}:${Port}"
Write-Blitz "Répertoire de sortie : $OutputDir"

# ---------------------------------------------------------------------------
# Fonction d'exécution sqlcmd
# ---------------------------------------------------------------------------
function Invoke-Sqlcmd-File {
    param(
        [string]$SqlFile,
        [string]$OutFile,
        [string]$Db = "master"
    )

    if ($SqlcmdInDocker) {
        $leaf    = "blitz_$(Split-Path -Leaf $SqlFile)_$PID"
        $tmpIn   = "/tmp/${leaf}.sql"
        $tmpOut  = "/tmp/${leaf}.out"

        & docker cp $SqlFile "${DockerContainer}:${tmpIn}" | Out-Null

        $envArgs = @()
        if ($SqlPassword -ne "") {
            $envArgs = @("-e", "SQLCMDPASSWORD=${SqlPassword}")
        }
        & docker exec @envArgs $DockerContainer `
            $SqlcmdPath -S "localhost,${Port}" -U $SqlUser `
                -d $Db -C -b -i $tmpIn -o $tmpOut 2>$null
        & docker cp "${DockerContainer}:${tmpOut}" $OutFile 2>$null
        & docker exec $DockerContainer rm -f $tmpIn $tmpOut 2>$null

    } else {
        $connArgs = @("-S", "${SqlHost},${Port}", "-U", $SqlUser, "-d", $Db, "-C", "-b")
        if ($SqlPassword -ne "") { $connArgs += @("-P", $SqlPassword) }
        & $SqlcmdPath @connArgs -i $SqlFile -o $OutFile 2>$null
    }
}

function Invoke-Sqlcmd-Query {
    param(
        [string]$Query,
        [string]$OutFile,
        [string]$Db = "master"
    )
    $tmpSql = [System.IO.Path]::GetTempFileName() + ".sql"
    Set-Content -Path $tmpSql -Value "${Query}`nGO" -Encoding UTF8
    Invoke-Sqlcmd-File -SqlFile $tmpSql -OutFile $OutFile -Db $Db
    Remove-Item $tmpSql -Force -ErrorAction SilentlyContinue
}

function Get-Sqlcmd-Value {
    param([string]$Query, [string]$Db = "master")
    $tmpOut = [System.IO.Path]::GetTempFileName()
    Invoke-Sqlcmd-Query -Query "SET NOCOUNT ON; $Query" -OutFile $tmpOut -Db $Db
    $val = (Get-Content $tmpOut -Raw 2>$null) -replace '\r',''-replace '\n',''-replace '^\s+|\s+$',''
    Remove-Item $tmpOut -Force -ErrorAction SilentlyContinue
    return $val
}

# ---------------------------------------------------------------------------
# Phase 1 : Vérification d'accès
# ---------------------------------------------------------------------------
Write-Step "Phase 1 : Vérification de l'accès"

$accessOut = Join-Path $OutputDir "_access_check.txt"
Invoke-Sqlcmd-Query `
    -Query "SELECT 1 AS blitz_access_check FOR JSON PATH, WITHOUT_ARRAY_WRAPPER;" `
    -OutFile $accessOut

$accessContent = Get-Content $accessOut -Raw -ErrorAction SilentlyContinue
if ($accessContent -match '"blitz_access_check":1') {
    Write-Ok "Accès confirmé"
} else {
    Write-Warn "Contenu du fichier de test : $accessContent"
    Fail "Impossible de se connecter à ${SqlHost}:${Port}"
}

# ---------------------------------------------------------------------------
# Phase 2 : Version
# ---------------------------------------------------------------------------
Write-Step "Phase 2 : Version moteur"

$metaOut = Join-Path $OutputDir "_meta.json"
Invoke-Sqlcmd-Query -Query @"
SET NOCOUNT ON;
SELECT
    SERVERPROPERTY('ProductVersion')  AS mssql_version,
    SERVERPROPERTY('ProductLevel')    AS product_level,
    SERVERPROPERTY('Edition')         AS edition,
    SERVERPROPERTY('EngineEdition')   AS engine_edition,
    SERVERPROPERTY('ServerName')      AS server_name,
    SERVERPROPERTY('IsClustered')     AS is_clustered,
    SERVERPROPERTY('IsHadrEnabled')   AS is_hadr_enabled,
    '${KitVersion}'                   AS msblitz_version,
    GETUTCDATE()                      AS collected_at_utc
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER;
"@ -OutFile $metaOut

$mssqlVersion = Get-Sqlcmd-Value -Query "SELECT CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(50));"
Write-Ok "Version SQL Server : $mssqlVersion"

# ---------------------------------------------------------------------------
# Phase 3 : Collecte instance
# ---------------------------------------------------------------------------
Write-Step "Phase 3 : Collecte niveau instance"

$rawInstance = Join-Path $OutputDir "instance\_raw_instance.txt"
Invoke-Sqlcmd-File -SqlFile (Join-Path $SqlDir "ms_instance_dump.sql") `
                   -OutFile $rawInstance

# Parser avec Python
$pyParse = @"
import sys, os, json

raw_file = sys.argv[1]
out_dir  = sys.argv[2]

content = open(raw_file, encoding='utf-8-sig', errors='replace').read()
chunks = []
depth = 0; start = -1; in_string = False; escape = False

for i, ch in enumerate(content):
    if escape: escape = False; continue
    if ch == chr(92) and in_string: escape = True; continue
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
    'configurations','server_principals','server_roles','linked_servers',
    'wait_stats','perf_counters_key','memory_clerks','tempdb_files',
    'resource_governor_config','resource_governor_pools','trace_flags',
    'sys_info','server_audits','assemblies','blocking_snapshot',
    'adr_pvs','tran_active_snapshot'
]
for name, chunk in zip(section_names, chunks):
    outpath = os.path.join(out_dir, name + '.json')
    try:
        json.loads(chunk)
        with open(outpath, 'w', encoding='utf-8') as f:
            f.write(chunk)
    except Exception as e:
        with open(outpath, 'w', encoding='utf-8') as f:
            json.dump({'_family': name, '_present': False, '_reason': str(e)}, f)
for name in section_names[len(chunks):]:
    outpath = os.path.join(out_dir, name + '.json')
    with open(outpath, 'w', encoding='utf-8') as f:
        json.dump({'_family': name, '_present': False, '_reason': 'section_absente'}, f)
print(f'OK:{len(chunks)}_sections')
"@
$pyResult = python3 -c $pyParse $rawInstance (Join-Path $OutputDir "instance") 2>&1
Write-Ok "Sections instance : $pyResult"

# ---------------------------------------------------------------------------
# Phase 4 : Découverte des bases
# ---------------------------------------------------------------------------
Write-Step "Phase 4 : Découverte des bases"

$dbListOut = Join-Path $OutputDir "_databases.txt"
Invoke-Sqlcmd-Query -Query @"
SET NOCOUNT ON;
SELECT name FROM sys.databases
WHERE name NOT IN ('master','tempdb','model','msdb','_blitz_replay')
  AND state_desc = 'ONLINE'
ORDER BY name;
"@ -OutFile $dbListOut

$databases = @()
if (Test-Path $dbListOut) {
    $lines = Get-Content $dbListOut | ForEach-Object { $_.Trim() -replace '\r','' }
    foreach ($line in $lines) {
        if ($line -eq "" -or $line -match '^[-]+$' -or $line -match '^\d+ row' -or $line -eq 'name') { continue }
        $databases += $line
    }
}

if ($Database -ne "") {
    $databases = @($Database)
    Write-Blitz "Mode mono-base : $Database"
}

Write-Ok "Bases à collecter : $($databases -join ', ')"

# ---------------------------------------------------------------------------
# Phase 5 : Collecte par base
# ---------------------------------------------------------------------------
Write-Step "Phase 5 : Collecte par base"

$collectedDbs = @()
foreach ($db in $databases) {
    Write-Blitz "-> Base : $db"

    # Catalog
    $catalogRaw = Join-Path $OutputDir "databases\catalog_db_${db}.json.raw"
    $catalogOut = Join-Path $OutputDir "databases\catalog_db_${db}.json"
    Invoke-Sqlcmd-File -SqlFile (Join-Path $SqlDir "ms_catalog_dump.sql") `
                       -OutFile $catalogRaw -Db $db

    $pyC = @"
import sys, json, os
raw_file, out_file = sys.argv[1], sys.argv[2]
content = open(raw_file, encoding='utf-8-sig', errors='replace').read()
chunks = []
depth = 0; start = -1; in_string = False; escape = False
for i, ch in enumerate(content):
    if escape: escape = False; continue
    if ch == chr(92) and in_string: escape = True; continue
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
names = ['db_options','tables','indexes','statistics','scalar_functions',
         'db_permissions','guest_account','tde','query_store_options','connections_encryption']
result = {}
for name, chunk in zip(names, chunks):
    try: result[name] = json.loads(chunk)
    except Exception as e: result[name] = {'_present': False, '_reason': str(e)}
for name in names[len(chunks):]: result[name] = {'_present': False, '_reason': 'absent'}
result['_family'] = 'catalog'
with open(out_file, 'w', encoding='utf-8') as f: json.dump(result, f, default=str)
os.remove(raw_file)
print('OK')
"@
    python3 -c $pyC $catalogRaw $catalogOut 2>&1 | Out-Null
    $sz = (Get-Item $catalogOut -ErrorAction SilentlyContinue).Length
    if ($null -eq $sz -or $sz -lt 100) {
        Write-Warn "catalog_db_${db}.json suspect ($sz octets)"
    } else {
        Write-Ok "catalog_db_${db}.json ($sz octets)"
    }

    # Stat
    $statRaw = Join-Path $OutputDir "databases\stat_db_${db}.json.raw"
    $statOut = Join-Path $OutputDir "databases\stat_db_${db}.json"
    Invoke-Sqlcmd-File -SqlFile (Join-Path $SqlDir "ms_stat_dump.sql") `
                       -OutFile $statRaw -Db $db

    $pyS = $pyC -replace "'catalog'","'stat'" -replace "names = \['db_options'.*?\]","names = ['index_usage','missing_indexes','index_fragmentation','vlf_count','db_files','redundant_indexes','query_store_top50','plan_cache_top30']"
    python3 -c $pyS $statRaw $statOut 2>&1 | Out-Null
    $sz2 = (Get-Item $statOut -ErrorAction SilentlyContinue).Length
    if ($null -eq $sz2 -or $sz2 -lt 100) {
        Write-Warn "stat_db_${db}.json suspect ($sz2 octets)"
    } else {
        Write-Ok "stat_db_${db}.json ($sz2 octets)"
    }

    $collectedDbs += $db
}

# ---------------------------------------------------------------------------
# Phase 6-7 : Backup + Agent
# ---------------------------------------------------------------------------
Write-Step "Phase 6 : Sauvegardes"
$backupOut = Join-Path $OutputDir "backup\backupset.json"
Invoke-Sqlcmd-Query -Query @"
SET NOCOUNT ON;
SELECT database_name, type AS backup_type,
       MAX(backup_finish_date) AS last_backup_finish,
       COUNT(*) AS backup_count
FROM msdb.dbo.backupset WHERE backup_finish_date IS NOT NULL
GROUP BY database_name, type ORDER BY database_name, type
FOR JSON PATH;
"@ -OutFile $backupOut
Write-Ok "backupset.json collecté"

Write-Step "Phase 7 : SQL Server Agent"
$jobsOut = Join-Path $OutputDir "agent\jobs.json"
Invoke-Sqlcmd-Query -Query @"
SET NOCOUNT ON;
SELECT j.job_id, j.name AS job_name, j.enabled,
       sp.type_desc AS owner_type,
       jh.last_run_outcome, jh.last_run_date
FROM msdb.dbo.sysjobs j
LEFT JOIN sys.server_principals sp ON sp.sid = j.owner_sid
LEFT JOIN (SELECT job_id, MAX(run_date) AS last_run_date, MAX(run_status) AS last_run_outcome
           FROM msdb.dbo.sysjobhistory WHERE step_id=0 GROUP BY job_id) jh ON jh.job_id = j.job_id
ORDER BY j.name FOR JSON PATH;
"@ -OutFile $jobsOut
Write-Ok "jobs.json collecté"

# ---------------------------------------------------------------------------
# Phase 8 : Manifeste (EN DERNIER)
# ---------------------------------------------------------------------------
Write-Step "Phase 8 : Écriture du manifeste"

$manifestPath = Join-Path $OutputDir "manifest.json"
$dbsJson      = $collectedDbs | ConvertTo-Json -Compress
if ($collectedDbs.Count -eq 0) { $dbsJson = "[]" }
if ($collectedDbs.Count -eq 1) { $dbsJson = "[$($collectedDbs[0] | ConvertTo-Json)]" }

$pyManifest = @"
import sys, os, json
from datetime import datetime, timezone

out_dir, manifest_f, mssql_ver, kit_ver = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
databases = json.loads(sys.argv[5]) if sys.argv[5] != '[]' else []

files = []
for root, dirs, fnames in os.walk(out_dir):
    dirs[:] = [d for d in dirs if not d.startswith('_')]
    for fname in sorted(fnames):
        if fname in ('manifest.json', 'SHA256SUMS'): continue
        if fname.startswith('_'): continue
        fpath = os.path.join(root, fname)
        rel = os.path.relpath(fpath, out_dir).replace(chr(92), '/')
        files.append({'name': rel, 'size_bytes': os.path.getsize(fpath)})

m = {'msblitz_version': kit_ver, 'mssql_version': mssql_ver,
     'collected_at_utc': datetime.now(timezone.utc).isoformat(),
     'databases': databases, 'files': files, 'schema_version': '1'}
with open(manifest_f, 'w', encoding='utf-8') as f:
    json.dump(m, f, indent=2)
print(f'{len(files)} fichiers, {len(databases)} base(s)')
"@
$mfResult = python3 -c $pyManifest $OutputDir $manifestPath $mssqlVersion $KitVersion $dbsJson 2>&1
Write-Ok "manifest.json : $mfResult"

# SHA256SUMS
$sha256Out = Join-Path $OutputDir "SHA256SUMS"
Push-Location $OutputDir
Get-ChildItem -Recurse -File -Filter "*.json" | Sort-Object FullName | ForEach-Object {
    $rel  = $_.FullName.Substring($OutputDir.Length + 1) -replace '\\','/'
    $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    "$hash  ./$rel"
} | Set-Content -Path $sha256Out -Encoding UTF8
Pop-Location
Write-Ok "SHA256SUMS généré"

# ---------------------------------------------------------------------------
# Résumé
# ---------------------------------------------------------------------------
Write-Host ""
Write-Step "=== COLLECTE TERMINÉE ==="
Write-Ok "Bundle : $OutputDir"
Write-Ok "Bases collectées : $($collectedDbs.Count)"
$jsonCount = (Get-ChildItem -Recurse -Path $OutputDir -Filter "*.json" | Measure-Object).Count
Write-Ok "Fichiers JSON : $jsonCount"

exit 0
