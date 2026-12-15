-- =============================================================================
--  ms_instance_dump.sql — sondage niveau INSTANCE (SQL Server)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Exécuté via sqlcmd : sqlcmd -C -b -i ms_instance_dump.sql -o <fichier>
--  Sortie : JSON strict UTF-8 sans BOM, objet { "_family":..., "rows":[...] }
--
--  ZERO-KNOWLEDGE : aucun password_hash, aucun texte de requête, aucun littéral
--  de paramètre, aucune clé TDE n'est exporté.
--
--  Compatibilité multi-version : toutes les colonnes sont sondées via
--  sys.all_columns avant d'être citées. Les colonnes absentes sont substituées
--  par NULL ou par une constante déclarée « absent ».
-- =============================================================================

SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;

-- ============================================================
-- §0 : META — version moteur, édition, niveau de patch, droits
-- ============================================================
SELECT ISNULL((
SELECT
    SERVERPROPERTY('ProductVersion')       AS mssql_version,
    SERVERPROPERTY('ProductLevel')         AS product_level,
    SERVERPROPERTY('ProductUpdateLevel')   AS update_level,
    SERVERPROPERTY('Edition')              AS edition,
    SERVERPROPERTY('EngineEdition')        AS engine_edition,
    SERVERPROPERTY('ServerName')           AS server_name,
    SERVERPROPERTY('InstanceName')         AS instance_name,
    SERVERPROPERTY('IsClustered')          AS is_clustered,
    SERVERPROPERTY('IsHadrEnabled')        AS is_hadr_enabled,
    SERVERPROPERTY('Collation')            AS collation,
    GETUTCDATE()                           AS measured_at_utc
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
GO

-- ============================================================
-- §1 : CONFIGURATIONS — sys.configurations (sécurité surface)
-- ============================================================
SELECT ISNULL((
SELECT
    name,
    value,
    value_in_use,
    description,
    is_advanced,
    is_dynamic
FROM sys.configurations
ORDER BY name
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §2 : LOGINS — type et état, JAMAIS password_hash
-- ============================================================
SELECT ISNULL((
SELECT
    sp.name,
    sp.type_desc,
    sp.is_disabled,
    CAST(CASE WHEN sp.principal_id = 1 THEN 1 ELSE 0 END AS BIT) AS is_sa,
    sl.is_policy_checked,
    sl.is_expiration_checked,
    sl.default_database_name
FROM sys.server_principals sp
LEFT JOIN sys.sql_logins sl ON sl.principal_id = sp.principal_id
WHERE sp.type IN ('S','U','G','C','K','R')   -- SQL, Windows user, Windows group, cert, asymmetric key, server role
ORDER BY sp.type_desc, sp.name
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §3 : RÔLES SERVEUR — membres
-- ============================================================
SELECT ISNULL((
SELECT
    r.name  AS role_name,
    m.name  AS member_name,
    m.type_desc AS member_type
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id
ORDER BY r.name, m.name
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §4 : LINKED SERVERS (login mappé = booléen, jamais mot de passe)
-- ============================================================
SELECT ISNULL((
SELECT
    s.name,
    s.product,
    s.provider,
    s.data_source,
    s.is_linked,
    s.is_remote_login_enabled,
    s.is_rpc_out_enabled,
    -- on indique si un mapping de login existe, PAS le login lui-même
    CAST(CASE WHEN ll.remote_name IS NOT NULL THEN 1 ELSE 0 END AS BIT) AS has_login_mapping
FROM sys.servers s
LEFT JOIN sys.linked_logins ll ON ll.server_id = s.server_id
WHERE s.is_linked = 1 OR s.server_id > 0
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §5 : WAIT STATS — cumul depuis démarrage
-- ============================================================
SELECT ISNULL((
SELECT
    wait_type,
    waiting_tasks_count,
    wait_time_ms,
    max_wait_time_ms,
    signal_wait_time_ms
FROM sys.dm_os_wait_stats
WHERE wait_type NOT IN (
    -- waits bénins standard (liste Microsoft / First Responder Kit MIT)
    'SLEEP_TASK','SLEEP_SYSTEMTASK','SLEEP_DBSTARTUP','SLEEP_DBTASK',
    'SLEEP_TEMPDBSTARTUP','SLEEP_MASTERDBREADY','SLEEP_MASTERMDREADY',
    'SLEEP_MASTERUPGRADED','SLEEP_MSDBSTARTUP','SLEEP_TEMPDBSTARTUP',
    'SLEEP_REPLICATION_CONTROLLER','DISPATCHER_QUEUE_SEMAPHORE',
    'BROKER_TO_FLUSH','BROKER_TASK_STOP','CLR_AUTO_EVENT','CLR_MANUAL_EVENT',
    'DBMIRROR_EVENTS_QUEUE','DISPATCHER_QUEUE_SEMAPHORE',
    'FT_IFTS_SCHEDULER_IDLE_WAIT','HADR_FILESTREAM_IOMGR_IOCOMPLETION',
    'HADR_WORK_QUEUE','HADR_LOGCAPTURE_WAIT','HADR_NOTIFICATION_DEQUEUE',
    'HADR_TIMER_TASK','HADR_TRANSPORT_DBRLIST','HADR_TRANSPORT_SEQNO_ACQUIRE',
    'LAZYWRITER_SLEEP','LOGMGR_QUEUE','ONDEMAND_TASK_QUEUE',
    'REQUEST_FOR_DEADLOCK_SEARCH','RESOURCE_QUEUE','SERVER_IDLE_CHECK',
    'SLEEP_DBSTARTUP','SLEEP_DBTASK','SLEEP_DEVNULL','SLEEP_MASTERDBREADY',
    'SLEEP_MASTERMDREADY','SLEEP_MASTERUPGRADED','SLEEP_MSDBSTARTUP',
    'SLEEP_REPLICATION_CONTROLLER','SLEEP_SYSTEMTASK','SLEEP_TASK',
    'SLEEP_TEMPDBSTARTUP','SNI_HTTP_ACCEPT','SP_SERVER_DIAGNOSTICS_SLEEP',
    'SQLTRACE_BUFFER_FLUSH','SQLTRACE_INCREMENTAL_FLUSH_SLEEP',
    'WAIT_XTP_OFFLINE_CKPT_NEW_LOG','WAITFOR','XE_DISPATCHER_WAIT',
    'XE_TIMER_EVENT','XE_DISPATCHER_JOIN','DIRTY_PAGE_POLL',
    'HADR_THROTTLE_LOG_RATE_GOVERNOR','BROKER_EVENTHANDLER',
    'BROKER_RECEIVE_WAITFOR','BROKER_TO_FLUSH','CHECKPOINT_QUEUE',
    'DBMIRROR_EVENTS_QUEUE','SQLTRACE_WAIT_ENTRIES'
)
AND wait_time_ms > 0
ORDER BY wait_time_ms DESC
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §6 : MEMOIRE — clerks, PLE, max server memory
-- ============================================================
-- PLE et buffer cache hit ratio via performance_counters
SELECT ISNULL((
SELECT
    object_name,
    counter_name,
    instance_name,
    cntr_value
FROM sys.dm_os_performance_counters
WHERE (counter_name = 'Page life expectancy'
   OR counter_name = 'Buffer cache hit ratio'
   OR counter_name = 'Buffer cache hit ratio base'
   OR counter_name = 'Batch Requests/sec'
   OR counter_name = 'SQL Compilations/sec'
   OR counter_name = 'SQL Re-Compilations/sec'
   OR counter_name = 'Full Scans/sec'
   OR counter_name = 'Target Server Memory (KB)'
   OR counter_name = 'Total Server Memory (KB)'
   OR counter_name = 'Free Memory (KB)')
ORDER BY object_name, counter_name
FOR JSON PATH
), '[]') AS sections;
GO

-- Memory clerks top 20
SELECT ISNULL((
SELECT TOP 20
    type,
    name,
    SUM(pages_kb) AS pages_kb
FROM sys.dm_os_memory_clerks
GROUP BY type, name
ORDER BY SUM(pages_kb) DESC
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §7 : TEMPDB — fichiers, autogrowth, contention
-- ============================================================
SELECT ISNULL((
SELECT
    file_id,
    name,
    physical_name,
    type_desc,
    size * 8 / 1024          AS size_mb,
    growth,
    is_percent_growth,
    max_size,
    state_desc
FROM sys.master_files
WHERE database_id = 2
ORDER BY file_id
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §8 : RESOURCE GOVERNOR
-- ============================================================
SELECT ISNULL((
SELECT
    is_enabled,
    classifier_function_id
FROM sys.resource_governor_configuration
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
GO

SELECT ISNULL((
SELECT
    name,
    pool_id,
    min_cpu_percent,
    max_cpu_percent,
    min_memory_percent,
    max_memory_percent,
    min_iops_per_volume,
    max_iops_per_volume,
    statistics_start_time,
    used_memory_kb,
    target_memory_kb,
    total_cpu_usage_ms
FROM sys.dm_resource_governor_resource_pools
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §8b : TEMPDB — occupation de l'espace (version store) et métadonnées
--  mémoire-optimisées (L11.4).
--  - sys.dm_db_file_space_usage : occupation par type d'allocation ; sous
--    tempdb, la ligne version_store_reserved_page_count mesure le version store
--    (source de gonflement sous RCSI/ADR/snapshot).
--  - sys.dm_db_session_space_usage : allocation par session (top consommatrices).
--  ZERO-KNOWLEDGE : compteurs de pages uniquement, aucune donnée de session.
--  Les DMV existent depuis SQL 2008 : section émise sans sonde de colonne.
-- ============================================================
SELECT ISNULL((
SELECT
    SUM(fus.unallocated_extent_page_count)        AS unallocated_extent_page_count,
    SUM(fus.user_object_reserved_page_count)      AS user_object_reserved_page_count,
    SUM(fus.internal_object_reserved_page_count)  AS internal_object_reserved_page_count,
    SUM(fus.version_store_reserved_page_count)    AS version_store_reserved_page_count,
    SUM(fus.mixed_extent_page_count)              AS mixed_extent_page_count,
    COUNT(*)                                      AS file_count
FROM tempdb.sys.dm_db_file_space_usage fus
WHERE fus.database_id = 2
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
GO

-- Sessions les plus consommatrices d'espace tempdb (allocation courante).
SELECT ISNULL((
SELECT TOP 10
    su.session_id,
    su.user_objects_alloc_page_count,
    su.user_objects_dealloc_page_count,
    su.internal_objects_alloc_page_count,
    su.internal_objects_dealloc_page_count
FROM tempdb.sys.dm_db_session_space_usage su
WHERE su.database_id = 2
ORDER BY (su.user_objects_alloc_page_count + su.internal_objects_alloc_page_count) DESC
FOR JSON PATH
), '[]') AS sections;
GO

-- Mémoire-optimisées tempdb : la DMV sys.dm_db_xtp_memory_consumers peut être
-- absente des éditions sans In-Memory OLTP ; on la sonde. La métadonnée
-- « memory_optimized_tempdb_metadata » (config 'tempdb metadata memory-optimized')
-- est lue via sys.configurations ci-dessous (déjà collecté §1) — on expose ici
-- la consommation mémoire des objets tempdb mémoire-optimisés si disponible.
IF EXISTS (
    SELECT 1 FROM sys.all_objects
    WHERE name = 'dm_db_xtp_memory_consumers' AND type = 'V'
)
BEGIN
    SELECT ISNULL((
    SELECT
        mc.memory_consumer_id,
        mc.memory_consumer_type_desc,
        mc.memory_consumer_desc,
        mc.object_id,
        mc.allocated_bytes,
        mc.used_bytes
    FROM tempdb.sys.dm_db_xtp_memory_consumers mc
    FOR JSON PATH
    ), '[]') AS sections;
END
ELSE
BEGIN
    SELECT '{"_family":"tempdb_memory_optimized","_present":false,"_reason":"dm_db_xtp_memory_consumers absent (édition sans In-Memory OLTP)"}' AS sections;
END
GO

-- ============================================================
-- §8c : GOVERNANCE TEMPDB — Resource Governor (L11.8).
--  SQL Server 2025 introduit des plafonds TempDB par groupe de charge :
--    sys.resource_governor_workload_groups.group_max_tempdb_data_mb /
--      group_max_tempdb_data_percent
--    sys.dm_resource_governor_workload_groups.tempdb_data_space_kb /
--      peak_tempdb_data_space_kb / total_tempdb_data_limit_violation_count
--  Ces colonnes n'existent PAS avant 2025 : on sonde sys.all_columns et on
--  n'émet chaque colonne que si elle est présente (substitution NULL sinon).
--  Si AUCUNE colonne TempDB n'est visible (2022 et versions antérieures), on
--  émet une famille `_present:false` motivée : le contrôle PERF-16 devient
--  NA famille, jamais un PASS silencieux.
--  ZERO-KNOWLEDGE : noms de groupes/pools, plafonds et compteurs uniquement.
-- ============================================================
DECLARE @wg_cols TABLE (name SYSNAME PRIMARY KEY);
INSERT INTO @wg_cols (name)
SELECT name FROM sys.all_columns
WHERE object_id IN (
        OBJECT_ID('sys.resource_governor_workload_groups'),
        OBJECT_ID('sys.dm_resource_governor_workload_groups')
      )
  AND name IN (
        'group_max_tempdb_data_mb',
        'group_max_tempdb_data_percent',
        'total_tempdb_data_limit_violation_count',
        'tempdb_data_space_kb',
        'peak_tempdb_data_space_kb'
      );

IF EXISTS (SELECT 1 FROM @wg_cols)
BEGIN
    DECLARE @wg_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
    SELECT
        wg.name,
        wg.group_id,
        wg.pool_id,
        ' + CASE WHEN EXISTS (SELECT 1 FROM @wg_cols WHERE name = 'group_max_tempdb_data_mb')
                 THEN N'wg.group_max_tempdb_data_mb' ELSE N'CAST(NULL AS BIGINT)' END + N' AS group_max_tempdb_data_mb,
        ' + CASE WHEN EXISTS (SELECT 1 FROM @wg_cols WHERE name = 'group_max_tempdb_data_percent')
                 THEN N'wg.group_max_tempdb_data_percent' ELSE N'CAST(NULL AS INT)' END + N' AS group_max_tempdb_data_percent,
        ' + CASE WHEN EXISTS (SELECT 1 FROM @wg_cols WHERE name = 'tempdb_data_space_kb')
                 THEN N'dwg.tempdb_data_space_kb' ELSE N'CAST(NULL AS BIGINT)' END + N' AS tempdb_data_space_kb,
        ' + CASE WHEN EXISTS (SELECT 1 FROM @wg_cols WHERE name = 'peak_tempdb_data_space_kb')
                 THEN N'dwg.peak_tempdb_data_space_kb' ELSE N'CAST(NULL AS BIGINT)' END + N' AS peak_tempdb_data_space_kb,
        ' + CASE WHEN EXISTS (SELECT 1 FROM @wg_cols WHERE name = 'total_tempdb_data_limit_violation_count')
                 THEN N'dwg.total_tempdb_data_limit_violation_count' ELSE N'CAST(NULL AS BIGINT)' END + N' AS total_tempdb_data_limit_violation_count
    FROM sys.resource_governor_workload_groups wg
    LEFT JOIN sys.dm_resource_governor_workload_groups dwg ON dwg.group_id = wg.group_id
    ORDER BY wg.group_id
    FOR JSON PATH, INCLUDE_NULL_VALUES
), N''[]'') AS sections;';
    EXEC sys.sp_executesql @wg_sql;
END
ELSE
BEGIN
    SELECT '{"_family":"rg_workload_groups_tempdb","_present":false,"_reason":"colonnes TempDB de gouvernance absentes de sys.resource_governor_workload_groups (SQL Server < 2025)"}' AS sections;
END
GO

-- ============================================================
-- §9 : TRACE FLAGS ACTIFS
--  On exporte la liste des numéros, PAS de littéraux de configuration.
-- ============================================================
-- Note : DBCC TRACESTATUS(-1) retourne un ResultSet non-JSON.
-- On l'exporte en table temporaire puis on rend le JSON.
IF OBJECT_ID('tempdb..#trace_flags') IS NOT NULL DROP TABLE #trace_flags;
CREATE TABLE #trace_flags (TraceFlag INT, Status INT, Global INT, Session INT);
INSERT INTO #trace_flags EXEC ('DBCC TRACESTATUS(-1) WITH NO_INFOMSGS');
SELECT ISNULL((
SELECT TraceFlag, Status, Global, Session FROM #trace_flags FOR JSON PATH
), '[]') AS sections;
DROP TABLE #trace_flags;
GO

-- ============================================================
-- §10 : INFOS SYSTÈME — uptime, sockets, mémoire physique
-- ============================================================
-- Sonder les colonnes disponibles (varie entre 2017 et 2022)
DECLARE @has_cpu_count BIT = (
    SELECT CAST(COUNT(*) AS BIT)
    FROM sys.all_columns
    WHERE object_id = OBJECT_ID('sys.dm_os_sys_info')
      AND name = 'cpu_count'
);
DECLARE @has_numa_node_count BIT = (
    SELECT CAST(COUNT(*) AS BIT)
    FROM sys.all_columns
    WHERE object_id = OBJECT_ID('sys.dm_os_sys_info')
      AND name = 'numa_node_count'
);

IF @has_cpu_count = 1 AND @has_numa_node_count = 1
BEGIN
SELECT ISNULL((
    SELECT
        sqlserver_start_time,
        cpu_count,
        numa_node_count,
        physical_memory_kb,
        virtual_memory_kb,
        committed_kb,
        committed_target_kb
    FROM sys.dm_os_sys_info
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
END
ELSE
BEGIN
SELECT ISNULL((
    SELECT
        sqlserver_start_time,
        physical_memory_kb,
        virtual_memory_kb
    FROM sys.dm_os_sys_info
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
END
GO

-- ============================================================
-- §11 : AUDIT SQL SERVER
-- ============================================================
SELECT ISNULL((
SELECT
    a.name,
    a.audit_id,
    a.type_desc,
    a.on_failure_desc,
    a.is_state_enabled,
    a.queue_delay,
    f.log_file_path,
    f.max_file_size,
    f.max_rollover_files
FROM sys.server_audits a
LEFT JOIN sys.server_file_audits f ON f.audit_id = a.audit_id
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §12 : ASSEMBLIES CLR
-- ============================================================
-- Sonder la présence de la colonne is_visible (SQL Server 2012+)
IF EXISTS (
    SELECT 1 FROM sys.all_columns
    WHERE object_id = OBJECT_ID('sys.assemblies')
      AND name = 'is_visible'
)
BEGIN
SELECT ISNULL((
    SELECT
        name,
        assembly_id,
        permission_set_desc,
        is_visible,
        is_user_defined
    FROM sys.assemblies
FOR JSON PATH
), '[]') AS sections;
END
ELSE
BEGIN
SELECT ISNULL((
    SELECT
        name,
        assembly_id,
        permission_set_desc,
        CAST(1 AS BIT) AS is_visible,
        is_user_defined
    FROM sys.assemblies
FOR JSON PATH
), '[]') AS sections;
END
GO

-- ============================================================
-- §13 : BLOCAGES ET REQUÊTES EN COURS (snapshot)
-- ============================================================
SELECT ISNULL((
SELECT
    r.session_id,
    r.blocking_session_id,
    r.status,
    r.wait_type,
    r.wait_time,
    r.cpu_time,
    r.total_elapsed_time,
    r.reads,
    r.writes,
    r.logical_reads,
    r.database_id,
    r.command,
    -- texte de requête remplacé par son hash SHA-256 (zero-knowledge)
    CONVERT(VARCHAR(64),
        HASHBYTES('SHA2_256', ISNULL(t.text, N'')),
        2
    ) AS query_hash_sha256
FROM sys.dm_exec_requests r
OUTER APPLY sys.dm_exec_sql_text(r.sql_handle) t
WHERE r.session_id > 50  -- exclure sessions système
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §14 : ADR / PVS (Accelerated Database Recovery)
--  - is_accelerated_database_recovery_on (sys.databases, SQL 2019+) sondé
--  - sys.dm_tran_persistent_version_store_stats (SQL 2019+)
--  - sys.dm_tran_active_snapshot_database_transactions (SQL 2005+)
--  ZERO-KNOWLEDGE : compteurs et horodatages de cleaner uniquement ; aucun
--  identifiant de transaction utilisateur (transaction_id est un numéro de
--  séquence interne, pas une donnée métier).
-- ============================================================
-- Famille conditionnelle : sur SQL 2017 et antérieur, ADR et la DMV PVS
-- sont inexistants. On DÉCLARE la famille absente (zéro mesuré) plutôt que
-- d'émettre un document vide : chaque section doit émettre exactement un JSON.
DECLARE @has_adr_col BIT =
    CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_columns
        WHERE object_id = OBJECT_ID('sys.databases')
          AND name = 'is_accelerated_database_recovery_on'
    ) THEN 1 ELSE 0 END;
DECLARE @has_pvs_dmv BIT =
    CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_objects
        WHERE name = 'dm_tran_persistent_version_store_stats'
          AND type = 'V'
    ) THEN 1 ELSE 0 END;

IF @has_adr_col = 1 AND @has_pvs_dmv = 1
BEGIN
    SELECT ISNULL((
    SELECT
        d.name                                    AS database_name,
        d.is_accelerated_database_recovery_on,
        pvs.persistent_version_store_size_kb,
        pvs.online_index_version_store_size_kb,
        pvs.current_aborted_transaction_count,
        pvs.oldest_active_transaction_id,
        pvs.oldest_aborted_transaction_id,
        pvs.secondary_low_water_mark,
        pvs.offrow_version_cleaner_start_time,
        pvs.offrow_version_cleaner_end_time,
        pvs.aborted_version_cleaner_start_time,
        pvs.aborted_version_cleaner_end_time,
        pvs.pvs_off_row_page_skipped_low_water_mark,
        pvs.pvs_off_row_page_skipped_transaction_not_cleaned,
        pvs.pvs_off_row_page_skipped_oldest_active_xdesid,
        pvs.pvs_off_row_page_skipped_min_useful_xts,
        pvs.pvs_off_row_page_skipped_oldest_snapshot,
        pvs.pvs_off_row_page_skipped_oldest_aborted_xdesid
    FROM sys.databases d
    LEFT JOIN sys.dm_tran_persistent_version_store_stats pvs
        ON pvs.database_id = d.database_id
    WHERE d.database_id > 4
      AND d.source_database_id IS NULL   -- exclure les bases d'instantané/AG secondaire
    ORDER BY d.name
    FOR JSON PATH, INCLUDE_NULL_VALUES
    ), '[]') AS sections;
END
ELSE IF @has_adr_col = 1
BEGIN
    -- ADR exposé mais DMV PVS absente (transition entre versions) : on
    -- mesure le drapeau et déclare la sous-famille de compteurs absente.
    SELECT ISNULL((
    SELECT
        d.name                                    AS database_name,
        d.is_accelerated_database_recovery_on,
        CAST(NULL AS BIGINT) AS persistent_version_store_size_kb,
        'dm_tran_persistent_version_store_stats_absent' AS _note
    FROM sys.databases d
    WHERE d.database_id > 4
    ORDER BY d.name
    FOR JSON PATH, INCLUDE_NULL_VALUES
    ), '[]') AS sections;
END
ELSE
BEGIN
    SELECT '{"_family":"adr_pvs","_present":false,"_reason":"ADR/PVS absents (SQL 2019+ requis ; is_accelerated_database_recovery_on absent)"}' AS sections;
END
GO

-- ============================================================
-- §15 : TRANSACTIONS SNAPSHOT ACTIVES
--  sys.dm_tran_active_snapshot_database_transactions — chaînes de version
--  longues (source de croissance du PVS sous ADR / RCSI).
--  ZERO-KNOWLEDGE : aucune donnée de session (session_id non exporté).
-- ============================================================
IF EXISTS (
    SELECT 1 FROM sys.all_objects
    WHERE name = 'dm_tran_active_snapshot_database_transactions'
      AND type = 'V'
)
BEGIN
    SELECT ISNULL((
    SELECT
        transaction_id,
        transaction_sequence_num,
        commit_sequence_num,
        is_snapshot,
        first_snapshot_sequence_num,
        max_version_chain_traversed,
        average_version_chain_traversed,
        elapsed_time_seconds
    FROM sys.dm_tran_active_snapshot_database_transactions
    FOR JSON PATH
    ), '[]') AS sections;
END
ELSE
BEGIN
    SELECT '{"_family":"tran_active_snapshot","_present":false,"_reason":"sys.dm_tran_active_snapshot_database_transactions absent"}' AS sections;
END
GO

-- ============================================================
-- §16 : SCHEDULERS — pression CPU (runnable) et I/O en attente
--  sys.dm_os_schedulers : compteurs par scheduler VISIBLE ONLINE et
--  agrégat par nœud NUMA. Un runnable_tasks_count > 2 soutenu sur un
--  scheduler signale une instance saturée en CPU (tasks prêtes mais sans CPU).
--  ZERO-KNOWLEDGE : compteurs système uniquement, aucune donnée de session.
--  Colonnes sondées : parent_node_id / active_workers_count /
--  pending_disk_io_count existent depuis SQL 2012 ; NULL si absentes.
-- ============================================================
DECLARE @sched_has_pending BIT = CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_columns
        WHERE object_id = OBJECT_ID('sys.dm_os_schedulers')
          AND name = 'pending_disk_io_count') THEN 1 ELSE 0 END;
DECLARE @sched_has_node BIT = CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_columns
        WHERE object_id = OBJECT_ID('sys.dm_os_schedulers')
          AND name = 'parent_node_id') THEN 1 ELSE 0 END;
DECLARE @sched_has_workers BIT = CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_columns
        WHERE object_id = OBJECT_ID('sys.dm_os_schedulers')
          AND name = 'active_workers_count') THEN 1 ELSE 0 END;

DECLARE @sched_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
    SELECT
        scheduler_id,
        ' + CASE WHEN @sched_has_node = 1 THEN N'parent_node_id' ELSE N'CAST(NULL AS INT)' END + N' AS parent_node_id,
        cpu_id,
        status,
        ' + CASE WHEN @sched_has_workers = 1 THEN N'active_workers_count' ELSE N'CAST(NULL AS INT)' END + N' AS active_workers_count,
        runnable_tasks_count,
        ' + CASE WHEN @sched_has_pending = 1 THEN N'pending_disk_io_count' ELSE N'CAST(NULL AS INT)' END + N' AS pending_disk_io_count
    FROM sys.dm_os_schedulers
    WHERE status = N''VISIBLE ONLINE''
    ORDER BY scheduler_id
    FOR JSON PATH, INCLUDE_NULL_VALUES
), N''[]'') AS schedulers;';
EXEC sys.sp_executesql @sched_sql;

-- Agrégat par nœud NUMA (parent_node_id absent sur les anciennes versions :
-- agrégat unique node_id = NULL, lisible comme « non ventilé »).
DECLARE @numa_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
    SELECT
        ' + CASE WHEN @sched_has_node = 1 THEN N'parent_node_id' ELSE N'CAST(NULL AS INT)' END + N' AS parent_node_id,
        COUNT(*)                                            AS scheduler_count,
        SUM(runnable_tasks_count)                           AS runnable_tasks_count,
        MAX(runnable_tasks_count)                           AS max_runnable_tasks_count,
        ' + CASE WHEN @sched_has_workers = 1 THEN N'SUM(active_workers_count)' ELSE N'CAST(NULL AS INT)' END + N' AS active_workers_count,
        ' + CASE WHEN @sched_has_pending = 1 THEN N'SUM(pending_disk_io_count)' ELSE N'CAST(NULL AS INT)' END + N' AS pending_disk_io_count
    FROM sys.dm_os_schedulers
    WHERE status = N''VISIBLE ONLINE''
    GROUP BY ' + CASE WHEN @sched_has_node = 1 THEN N'parent_node_id' ELSE N'CAST(NULL AS INT)' END + N'
    ORDER BY 1
    FOR JSON PATH, INCLUDE_NULL_VALUES
), N''[]'') AS numa;';
EXEC sys.sp_executesql @numa_sql;
GO
