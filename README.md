# msBlitzAudit Collect

`msBlitzAudit Collect` is a zero-knowledge SQL Server assessment collector: it
captures the metadata and statistics a DBA needs to review performance,
stability and security, without extracting application data.

## What it collects

- **Instance**: engine version, edition and patch level; `sys.configurations`
  (surface area); logins with type and state, never `password_hash`; server
  roles and members; linked servers (mapped login reported as a boolean);
  cumulative wait stats since startup; memory clerks, PLE and max server
  memory; tempdb files and autogrowth; Resource Governor; active trace flags;
  SQL Server Audit; CLR assemblies; current blocking and running requests
  (snapshot); uptime and sockets.
- **Per database**: options; tables (primary key presence, heaps); index
  definitions; statistics properties; scalar UDF counts; broad database
  permissions; guest account; TDE; Query Store options; encryption of active
  connections; index usage since startup; missing index suggestions; index
  fragmentation (`LIMITED`, no lock escalation); VLF counts per log file; file
  sizes and autogrowth; duplicate and redundant indexes; Query Store top
  queries by average duration; plan-cache volatile queries as a fallback when
  Query Store is off.
- **Plans and distribution**: `plan_summary_top30` (XQuery over
  `sys.dm_exec_query_plan`: operators, spill, implicit-conversion, key-lookup
  flags, estimated vs actual rows) and `stat_histograms` (bounded histogram of
  the largest tables' statistics). Optional `--with-plan-xml` adds the raw
  showplan XML (`plans_db_<db>.json`), sanitized so no query literal leaves the
  server. Every plan/query entry also carries `query_text_normalized`: the
  query text normalized **on the server** (string and numeric literals
  replaced by `?`, comments stripped, whitespace collapsed, truncated to 1200
  characters) so the report can show the shape of a query without ever
  exporting a literal.
- **ADR / PVS / CDC / VLF**: `is_accelerated_database_recovery_on` and
  `is_cdc_enabled` per database (probed; the ADR column is SQL 2019+), the
  persistent version store counters
  (`sys.dm_tran_persistent_version_store_stats`), the active snapshot
  transactions (`sys.dm_tran_active_snapshot_database_transactions`) and the
  log VLF size (`sys.dm_db_log_info`, `max_vlf_size_mb`/`total_vlf_size_mb`).
  The ADR/PVS family is collected **conditionally**: on SQL Server < 2019 the
  section is declared absent (`_present: false`) rather than emitting an empty
  document.
- **Always On advanced / Contained AG**: `hadr/replica_states.json` carries the
  synchronization queues (`log_send_queue_size`, `redo_queue_size`, `redo_rate`,
  `log_send_rate`) and `low_water_mark_for_ghosts` (probed; SQL 2019+);
  `hadr/ag_topology.json` exposes `is_contained` (Contained AG, probed; SQL
  2022+).
- **Replication**: collected only when a distribution database exists. The
  `repl/` family holds publications (`immediate_sync`, `allow_anonymous`),
  the distribution backlog (`MSdistribution_status.UndelivCmdsInDistDB`),
  pending published transactions (`MSrepl_transactions`), replication agents,
  and large-batch sizes from `MSrepl_commands`. **Only the byte size**
  (`DATALENGTH(command)`) of replicated commands is exported — never the binary
  `command` stream itself, which carries replicated row data. Without a
  distribution database the family is declared absent (`_present: false`).
- **Schema DDL**: one schema dump per database.
- **Columnstore / Hekaton / Schedulers**: per database `columnstore_db_<db>.json`
  (physical row groups from `sys.dm_db_column_store_row_group_physical_stats`:
  state, `total_rows`/`deleted_rows`, size, trim reason — columns probed,
  `_present:false` below SQL 2016) and `xtp_db_<db>.json` (Hekaton hash indexes
  from `sys.dm_db_xtp_hash_index_stats`: bucket count and collision chain
  lengths — `_present:false` below SQL 2014); per instance `instance/schedulers.json`
  (per `VISIBLE ONLINE` scheduler: `runnable_tasks_count`, `active_workers_count`,
  `pending_disk_io_count`) and `instance/numa_nodes.json` (same counters
  aggregated per NUMA node). `is_memory_optimized` is added to the catalog
  `tables` section (probed). A `[]` is a real measurement (no columnstore/xtp
  object); only a missing DMV yields `_present:false`.
- **TLS/TDS strict, CHECKDB, auto page repair, TempDB, UDF/PSPO**: the
  `connections_encryption` section carries `protocol_version` and
  `net_transport` — `protocol_version = 0x08000000` is strict TDS 8.0
  (distinguished from classic TLS on TDS 7.x); `last_good_checkdb_time` is read
  per database (`DATABASEPROPERTYEX(<db>,'LastGoodCheckDbTime')`); per instance
  `tempdb_file_space.json` (`sys.dm_db_file_space_usage`: version store and
  user/internal reservations, aggregated over tempdb files),
  `tempdb_session_space.json` and `tempdb_memory_optimized.json`
  (`sys.dm_db_xtp_memory_consumers`); the catalog `scalar_functions` section
  carries `is_inlineable` / `inline_type` / `is_schema_bound` (probed, SQL
  2019+) and a `function_stats` section
  (`sys.dm_exec_function_stats`); a `query_store_variants` section
  (`sys.query_store_query_variant`, SQL 2022+) lists PSPO plan variants.
  Version-dependent sections are probed (`_present:false` + reason when absent),
  never a silent PASS.
- **TempDB governance (Resource Governor, SQL 2025)**: `instance/rg_workload_groups_tempdb.json`
  carries the per-workload-group TempDB caps and accounting
  (`group_max_tempdb_data_mb`/`group_max_tempdb_data_percent`,
  `tempdb_data_space_kb`, `peak_tempdb_data_space_kb`,
  `total_tempdb_data_limit_violation_count`), collected by column probing on
  `sys.resource_governor_workload_groups` + `sys.dm_resource_governor_workload_groups`.
  Below SQL 2025 the columns do not exist, so the section is declared
  `_present:false` with a reason and the `PERF-16` control is NA famille.

## What does not leave the server

Row data, parameter literals and raw query text. Query text is reduced on the
server side to two forms, neither of which is the statement:

- a `HASHBYTES('SHA2_256', ...)` fingerprint (`query_text_sha256` /
  `sql_text_sha256`), unchanged;
- `query_text_normalized`: literals removed — string literals (including `''`
  escapes) and numeric literals replaced by `?`, comments stripped, whitespace
  collapsed, truncated to 1200 characters — computed **server-side in T-SQL**
  (no user function, no permanent table, a session temp table only; runs on
  2017/2019/2022).

The optional `--with-plan-xml` showplan XML is sanitized before leaving the
server: any attribute that can carry query text or a literal
(`StatementText`, `ConstValue`, `ScalarString`, `Expression`, parameter
values, handles) is replaced by `?`. Password hashes are never read: logins are
described by type and state only. Connection strings are not collected.

## Requirements

- SQL Server 2017 or later.
- `sqlcmd` (or `go-sqlcmd`) on the machine running the collector, or inside the
  container when using the Docker option. The official
  `mcr.microsoft.com/mssql/server` images ship
  `/opt/mssql-tools18/bin/sqlcmd`.
- `bash` 4+ and `python3` for the manifest.

## Required privileges

Grant these to a dedicated audit login:

```sql
GRANT VIEW SERVER STATE  TO audit_reader;
GRANT VIEW ANY DEFINITION TO audit_reader;
GRANT VIEW ANY DATABASE    TO audit_reader;
-- plus membership in SQLAgentReaderRole on msdb
```

## Quick start: Linux, macOS, WSL

```bash
export MSSQL_PWD='...'
./ms_collect.sh --host sqlserver.example.com --port 1433 --user audit_reader
```

Use `--database appdb` for a single database, `--output-dir` to choose the
destination, `--no-schema-dump` to skip the DDL export, and
`--read-only-intent` when the target is a readable Always On secondary replica
(connects with `ApplicationIntent=ReadOnly`). `--help` lists every option.

## Quick start: Windows

```powershell
$env:MSSQL_PWD = "..."
.\ms_collect.ps1 -Server sqlserver.example.com -User audit_reader
```

The PowerShell collector mirrors the bash one: all databases by default,
`-Database` for a single one, `-OutputDir` to choose the destination.

## Docker

```bash
./ms_collect.sh --docker-container ms-prod --user sa --password-file /run/secrets/sa
```

The container must provide `sqlcmd`; the official SQL Server images do.

## Supported versions

Minimum: **SQL Server 2017 (14.x)**. SQL Server 2016 is **not** supported: the
collector uses `STRING_AGG` (and `STRING_ESCAPE`), which are absent before
2017.

| Version | General collection | Plans / distribution family | Auth / Always On |
|---|---|---|---|
| SQL Server 2017 (14.x) | Validated live | **Not yet replayed** (to replay) | Validated live |
| SQL Server 2019 (15.x) | Validated live | **Not yet replayed** (to replay) | Validated live |
| SQL Server 2022 (16.x) | Validated live | Validated live | Validated live |
| SQL Server 2025 (17.x) | Validated live (17.0.5075.4) | Validated live, `--with-plan-xml` inclus (17.0.5075.4) | Validated live (Always On 2 replicas, cluster_type NONE) |
| SQL Server 2016 (13.x) | Not supported (`STRING_AGG` absent) | — | — |
| Azure SQL Database / Managed Instance | In scope, not yet live-validated | In scope, not yet live-validated | — |

What is measured vs. announced:

- **General collection** (instance, per-database, backups, Agent, Always On) is
  validated live on 2017, 2019, 2022 and 2025 (17.0.5075.4).
- **SQL Server 2025** (`mcr.microsoft.com/mssql/server:2025-latest`) was
  replayed end to end on a single instance: full seed, collection (0 `WARN`),
  findings harness `47 passés / 2 échoués / 2 ignorés` + 9 `NA` conditionnels,
  `battle-test` `RESULT: PASSED`. `PERF-16` (Resource Governor TempDB
  governance) reports for real for the first time: the 2025 workload-group
  columns (`group_max_tempdb_data_mb`, `tempdb_data_space_kb`,
  `total_tempdb_data_limit_violation_count`) are measured, not declared absent.
  The two failures are measured environment limits, not regressions:
  `PERF-14` (tempdb version store at 0 % on an idle container) and `PLAN-04`
  (plan-cache eviction under the constrained test memory).
- **SQL Server 2025, complements** : `--with-plan-xml` replayed end to end
  (12 `plans_db_*.json`, 78 plans sanitised, sentinel absent, `SHA256SUMS` OK,
  harness = engine `47/2/2` + 9 `NA` conditionnels) and Always On replayed with
  two replicas (`cluster_type = NONE`): `AG-01`, `AG-02`, `AG-04`, `AG-06`,
  `AG-07`, `AG-08`, `AG-09` render a real verdict (`AG-03`, `AG-05`, `AG-10`
  conditional `NA`). Note the SQL Server 2025 image suffers from an
  intermittent startup crash (mssql-docker#974, sqlpal/lsass, errno 11, fixed
  upstream in CU12); the driver now fails fast on an exited container so the
  retry is immediate, and the AG bootstrap casts concatenations to
  `DATABASE_DEFAULT` (2025 collation conflict, Msg 451).
- The **"plans and distribution" family** (`plan_summary_top30`,
  `stat_histograms`, `query_text_normalized`, `--with-plan-xml`) is validated
  live on **2022 and 2025**. The SQL is written to run on 2017+ (no 2019/2022-only
  syntax; a session temp table plus a recursive CTE), but the 2017 and 2019
  containers have not been replayed yet — this is the complement to replay
  (heavy images, tight disk on the dev host).

Validated on Linux containers with `tests/battle-test.sh` and the findings
harness in `tests/mssql/`. Two controls are `NA` on Linux for platform reasons,
both documented in the bundle: `xp_cmdshell` is refused by SQL Server on Linux
(Msg 15392) and the default tempdb comes with two data files.

## Verifying a bundle

```bash
bash tests/battle-test.sh /path/to/bundle
python3 tests/mssql/check_findings.py --bundle /path/to/bundle
```

The first is the generic acceptance verifier shared by every Blitz product
line; the second replays the findings harness against a seeded fixture.

## License

MIT. See [LICENSE](LICENSE).
