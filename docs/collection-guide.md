# Guide de collecte SQL Server — msblitzaudit
*Marque « Audit Sec » — Emeric | emeric@db-insider.com*

---

## Ce qui quitte votre serveur

Le collecteur `ms_collect.sh` / `ms_collect.ps1` produit un **bundle JSON** contenant uniquement :

| Ce qui est exporté | Exemple |
|---|---|
| Noms et types d'objets (tables, index, procédures) | `dbo.orders`, `ix_customer_id` |
| **Type** d'authentification des logins | `SQL_LOGIN`, `WINDOWS_GROUP` |
| Compteurs de performance (wait stats, hits de cache, PLE) | `PAGEIOLATCH_SH: 42 ms` |
| Statistiques d'usage des index (seeks/scans/updates) | `user_seeks: 0, user_updates: 1420` |
| Options de base (recovery model, page_verify, autogrowth) | `RECOVERY SIMPLE` |
| Configuration instance (MAXDOP, cost threshold, xp_cmdshell) | `value_in_use: 1` |
| Historique de sauvegarde agrégé par type | `FULL: dernière le 2024-01-15` |
| **Hash SHA-256 des textes de requêtes** | `a3f9...` (irreversible) |

## Ce qui ne quitte PAS votre serveur

**Jamais exporté, par construction :**

- ❌ Lignes de données (valeurs métier, PII, données sensibles)
- ❌ Hashes de mots de passe (`sys.sql_logins.password_hash`)
- ❌ Textes de requêtes SQL (remplacés par SHA-256 avec `HASHBYTES('SHA2_256', ...)`)
- ❌ Paramètres de requêtes (valeurs littérales)
- ❌ Clés TDE, certificats, clés asymétriques
- ❌ Chaînes de connexion, URLs, credentials
- ❌ Contenu des tables ou des vues

Le vérificateur `battle-test.sh` **rejette** tout bundle contenant un pattern `0x0200...`
(hash SQL) ou les mots-clés `password_hash` / `pwd_hash` avec une valeur non nulle.

---

## Prérequis

### Côté analyste (hôte de collecte)

- bash 4+ ou PowerShell 5.1
- `sqlcmd` (ou `go-sqlcmd`) : [Installer go-sqlcmd](https://github.com/microsoft/go-sqlcmd/releases)
- `python3` (stdlib seule — pour la construction du manifeste JSON)
- Optionnel : Docker (pour la collecte via conteneur `--docker-container`)

### Côté serveur SQL Server audité

**Aucune installation.** Aucun fichier n'est écrit sur la cible.

Le compte d'audit doit avoir :

```sql
-- Créer un compte d'audit minimal (à adapter selon la politique de sécurité)
CREATE LOGIN audit_sec WITH PASSWORD = '...'; -- mot de passe fort
CREATE USER  audit_sec FOR LOGIN audit_sec;

-- Droits serveur minimaux
GRANT VIEW SERVER STATE     TO audit_sec;
GRANT VIEW ANY DEFINITION   TO audit_sec;
GRANT VIEW ANY DATABASE     TO audit_sec;

-- Pour les jobs Agent et l'historique de sauvegarde
USE msdb;
EXEC sp_addrolemember 'SQLAgentReaderRole', 'audit_sec';
GRANT SELECT ON dbo.backupset TO audit_sec;
```

> **Note de sécurité :** un compte `sysadmin` pour l'audit est lui-même un constat de risque.
> On utilise le compte minimal ci-dessus et on **documente** si des droits supplémentaires
> sont nécessaires pour certaines sections (ce sera noté `_present: false` dans le bundle).

---

## Exécution

### Linux / macOS (bash + sqlcmd réseau)

```bash
# Télécharger le kit
unzip msblitzaudit-collect-<version>.zip
cd msblitzaudit-collect

# Collecte complète
bash ms_collect.sh \
  --host sqlserver.corp.example.com \
  --port 1433 \
  --user audit_sec \
  --password 'VotreMotDePasse' \
  --output-dir /tmp/audit_$(date +%Y%m%d)

# Collecte d'une seule base
bash ms_collect.sh \
  --host sqlserver.corp.example.com \
  --user audit_sec \
  --password 'VotreMotDePasse' \
  --database AdventureWorks
```

### Depuis un conteneur Docker (sqlcmd dans le conteneur)

```bash
# Le collecteur exécute sqlcmd DANS le conteneur — aucun client local requis
bash ms_collect.sh \
  --docker-container nom_du_conteneur \
  --user sa \
  --password 'VotreMotDePasse'
```

### Windows (PowerShell 5.1)

```powershell
# Depuis une console PowerShell 5.1
.\ms_collect.ps1 `
  -SqlHost sqlserver.corp.example.com `
  -Port 1433 `
  -SqlUser audit_sec `
  -SqlPassword 'VotreMotDePasse' `
  -OutputDir C:\Temp\audit_$(Get-Date -Format 'yyyyMMdd')
```

---

## Vérification du bundle

Avant d'envoyer le bundle, le RSSI peut **vérifier lui-même** qu'aucune donnée sensible n'est présente :

```bash
# Depuis le dépôt msblitzaudit-collect ou avec BCOMMON_ROOT positionné
bash tests/battle-test.sh /chemin/vers/bundle

# Résultat attendu
#   RESULT: PASSED
```

La vérification contrôle :
1. `manifest.json` présent, UTF-8 sans BOM, JSON valide
2. Tous les fichiers du manifeste présents à la taille annoncée
3. **Aucun hash de mot de passe** (`0x0200...` ou `password_hash`)
4. Aucun message d'erreur SQL là où on attend un instantané
5. Fichiers par base (`catalog_db_*`, `stat_db_*`) présents et non vides

---

## Structure du bundle

```
mssql_audit_<instance>_<horodatage>/
├── manifest.json              ← écrit EN DERNIER (absent = collecte tuée)
├── SHA256SUMS                 ← empreintes de tous les fichiers
├── _meta.json                 ← version moteur, édition, niveau de patch
├── instance/
│   ├── configurations.json    ← sys.configurations
│   ├── server_principals.json ← logins : type uniquement, jamais password_hash
│   ├── server_roles.json      ← membres des rôles serveur
│   ├── linked_servers.json    ← présence/absence de mapping, jamais le mdp
│   ├── wait_stats.json        ← top waits (bénins exclus)
│   ├── tempdb_files.json      ← fichiers tempdb, autogrowth
│   ├── tempdb_file_space.json ← occupation tempdb par type (version store, objets user/internal)
│   ├── tempdb_session_space.json ← top sessions consommatrices d'espace tempdb
│   ├── tempdb_memory_optimized.json ← consommateurs mémoire des objets tempdb mémoires (DMV XTP)
│   ├── rg_workload_groups_tempdb.json ← gouvernance TempDB par groupe de charge (RG, SQL 2025 ; _present:false sous 2022)
│   ├── memory_clerks.json     ← top clerks, PLE
│   ├── adr_pvs.json           ← PVS persistant ADR + flags CDC/ADR (SQL 2019+)
│   ├── schedulers.json        ← schedulers VISIBLE ONLINE (runnable/workers/IO)
│   ├── numa_nodes.json        ← agrégat des mêmes compteurs par nœud NUMA
│   └── ...
├── databases/
│   ├── catalog_db_<base>.json ← objets, index, stats, options de base (dont is_cdc_enabled, is_accelerated_database_recovery_on, is_memory_optimized, last_good_checkdb_time), UDF scalaires (is_inlineable, inline_type, SQL 2019+), stats d'exécution des fonctions (dm_exec_function_stats), variantes de plan PSPO (query_store_query_variant, SQL 2022+), connexions (protocol_version = TDS 8.0 strict si 0x08000000)
│   ├── stat_db_<base>.json    ← usage index, missing index, fragmentation, VLF (nombre + taille max)
│   ├── columnstore_db_<base>.json ← row groups Columnstore (total_rows/deleted_rows, trim reason ; DMV SQL 2016+)
│   ├── xtp_db_<base>.json     ← index hash Hekaton (buckets, chaînes ; DMV SQL 2014+)
├── backup/
│   └── backupset.json         ← historique de sauvegarde agrégé
├── agent/
│   └── jobs.json              ← jobs Agent (statut, propriétaire = type)
├── hadr/
│   ├── ag_topology.json       ← AG, réplicas, listeners (dont is_contained, SQL 2022+)
│   ├── replica_states.json    ← files de synchro + low_water_mark_for_ghosts (SQL 2019+)
│   ├── auto_page_repair.json  ← réparations automatiques de pages (sys.dm_hadr_auto_page_repair)
│   └── mirroring.json         ← mirroring (déprécié)
└── repl/                      ← présent seulement si réplication configurée
    ├── publications.json      ← immediate_sync, allow_anonymous, articles
    ├── distribution_status.json ← backlog (UndelivCmdsInDistDB)
    ├── commands.json          ← gros lots MSrepl_commands (taille seule, jamais le flux)
    ├── pending_transactions.json ← transactions publiées en attente
    └── agents.json            ← dernier message des agents de réplication
```

---

## Rapatriement et vérification d'intégrité

```bash
# Côté analyste — après transfert du bundle
sha256sum -c SHA256SUMS
# Toutes les lignes doivent afficher : OK
```

---

## Versions SQL Server validées en live

| Version | Build | État |
|---|---|---|
| SQL Server 2025 | 17.x (17.0.5075.4) | ✅ Validé (instance unique + réplication ; Always On non rejoué) |
| SQL Server 2022 | 16.x | ✅ Validé |
| SQL Server 2019 | 15.x | ✅ Validé |
| SQL Server 2017 | 14.x | ✅ Validé |
| SQL Server 2016 | 13.x | ⚠ HYPOTHÈSE NON LEVÉE |
| Azure SQL DB / MI | — | ⚠ HYPOTHÈSE NON LEVÉE (DMV restreintes) |

> Les versions non validées en live retournent `ERROR` dans `_meta.json`, jamais un `PASS` silencieux.

---

## Licence

MIT. Inclut des inspirations du [First Responder Kit](https://github.com/BrentOzarULTD/SQL-Server-First-Responder-Kit)
(MIT) de Brent Ozar ULTD et de [dbatools](https://github.com/dataplat/dbatools) (MIT).
