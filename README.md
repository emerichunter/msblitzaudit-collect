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
- **Schema DDL**: one schema dump per database.

## What does not leave the server

Row data, parameter literals and query text. Query text is replaced on the
server side by `HASHBYTES('SHA2_256', ...)`, so the bundle carries a
fingerprint, not the statement. Password hashes are never read: logins are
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

| Version | Status |
|---|---|
| SQL Server 2017 (14.x) | Validated live |
| SQL Server 2019 (15.x) | Validated live |
| SQL Server 2022 (16.x) | Validated live |
| Azure SQL Database / Managed Instance | In scope, not yet live-validated |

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
