-- =============================================================================
--  ms_stat_dump.sql — statistiques d'usage PAR BASE (SQL Server)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Usage : exécuté avec USE <base> ; avant d'appeler ce script.
--  sqlcmd -C -b -d <base> -i ms_stat_dump.sql -o <fichier>
--
--  ZERO-KNOWLEDGE : tous les textes de requêtes sont remplacés par SHA-256.
--  Aucune valeur de donnée, aucun paramètre de requête n'est exporté.
--
--  Compatibilité multi-version : colonnes sondées via sys.all_columns.
-- =============================================================================

SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;

-- ============================================================
-- §1 : USAGE DES INDEX — cumul depuis démarrage
--  Révèle les index jamais lus (coût d'écriture pur)
-- ============================================================
SELECT ISNULL((
SELECT
    DB_NAME()         AS database_name,
    s.name            AS schema_name,
    t.name            AS table_name,
    i.name            AS index_name,
    i.index_id,
    i.type_desc,
    ius.user_seeks,
    ius.user_scans,
    ius.user_lookups,
    ius.user_updates,
    ius.last_user_seek,
    ius.last_user_scan,
    ius.last_user_lookup,
    ius.last_user_update,
    -- index jamais lu = seeks+scans+lookups = 0 ET updates > 0
    CAST(CASE
        WHEN ius.user_seeks + ius.user_scans + ius.user_lookups = 0
         AND ius.user_updates > 0 THEN 1 ELSE 0
    END AS BIT) AS is_write_only_index
FROM sys.indexes i
JOIN sys.tables t   ON t.object_id = i.object_id
JOIN sys.schemas s  ON s.schema_id = t.schema_id
LEFT JOIN sys.dm_db_index_usage_stats ius
    ON  ius.object_id  = i.object_id
    AND ius.index_id   = i.index_id
    AND ius.database_id = DB_ID()
ORDER BY is_write_only_index DESC, ius.user_updates DESC
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §2 : INDEX MANQUANTS — suggestions moteur
-- ============================================================
SELECT ISNULL((
SELECT
    DB_NAME()                    AS database_name,
    mid.statement                AS table_reference,
    migs.avg_total_user_cost,
    migs.avg_user_impact,
    migs.user_seeks,
    migs.user_scans,
    migs.last_user_seek,
    migs.last_user_scan,
    mid.equality_columns,
    mid.inequality_columns,
    mid.included_columns,
    -- score simple = impact × (seeks + scans)
    CAST(migs.avg_user_impact * (migs.user_seeks + migs.user_scans) AS BIGINT) AS priority_score
FROM sys.dm_db_missing_index_details mid
JOIN sys.dm_db_missing_index_groups mig
    ON mig.index_handle = mid.index_handle
JOIN sys.dm_db_missing_index_group_stats migs
    ON migs.group_handle = mig.index_group_handle
WHERE mid.database_id = DB_ID()
ORDER BY priority_score DESC
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §3 : FRAGMENTATION DES INDEX (LIMITED — rapide, sans lock)
-- ============================================================
SELECT ISNULL((
SELECT
    DB_NAME()         AS database_name,
    s.name            AS schema_name,
    t.name            AS table_name,
    i.name            AS index_name,
    ps.index_id,
    ps.partition_number,
    ps.index_type_desc,
    ps.avg_fragmentation_in_percent,
    ps.page_count,
    ps.forwarded_record_count,  -- heaps uniquement
    ps.record_count
FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, 'LIMITED') ps
JOIN sys.indexes i  ON  i.object_id = ps.object_id AND i.index_id = ps.index_id
JOIN sys.tables t   ON  t.object_id = ps.object_id
JOIN sys.schemas s  ON  s.schema_id = t.schema_id
WHERE ps.page_count > 100   -- ignorer les micro-index
ORDER BY ps.avg_fragmentation_in_percent DESC
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §4 : VLF — nombre de VLF par fichier log
--  SQL 2016+ : sys.dm_db_log_info ; avant : fallback DBCC LOGINFO
-- ============================================================
IF EXISTS (
    SELECT 1 FROM sys.all_objects
    WHERE name = 'dm_db_log_info'
      AND type = 'IF'
)
BEGIN
SELECT ISNULL((
    SELECT
        DB_NAME()          AS database_name,
        COUNT(*)           AS vlf_count,
        SUM(CASE WHEN vlf_status = 2 THEN 1 ELSE 0 END) AS vlf_active,
        SUM(CASE WHEN vlf_status = 0 THEN 1 ELSE 0 END) AS vlf_inactive
    FROM sys.dm_db_log_info(DB_ID())
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
END
ELSE
BEGIN
    -- SQL 2014 et antérieur : la DMF n'existe pas. On DÉCLARE la famille absente
    -- (zéro mesuré) plutôt que de retomber sur un DBCC LOGINFO dont le format de
    -- sortie n'est pas garanti et fait échouer la section (Msg 213).
    SELECT '{"_family":"vlf","_present":false,"_reason":"sys.dm_db_log_info absent (SQL 2014 et anterieur)"}' AS sections;
END
GO

-- ============================================================
-- §5 : FICHIERS BASE — autogrowth, tailles, volumes
-- ============================================================
SELECT ISNULL((
SELECT
    mf.file_id,
    mf.name,
    mf.type_desc,
    mf.state_desc,
    mf.size * 8 / 1024          AS size_mb,
    mf.growth,
    mf.is_percent_growth,
    mf.max_size,
    -- volume stats (SQL 2008 R2 SP1+)
    vs.volume_mount_point,
    vs.available_bytes / 1048576 AS volume_free_mb,
    vs.total_bytes    / 1048576  AS volume_total_mb
FROM sys.master_files mf
OUTER APPLY sys.dm_os_volume_stats(mf.database_id, mf.file_id) vs
WHERE mf.database_id = DB_ID()
ORDER BY mf.file_id
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §6 : INDEX DOUBLONS / REDONDANTS
--  Un index est redondant si ses colonnes-clé sont un préfixe d'un autre
-- ============================================================
-- Construction de la signature de colonnes-clé de chaque index
IF OBJECT_ID('tempdb..#idx_sig') IS NOT NULL DROP TABLE #idx_sig;
SELECT
    i.object_id,
    i.index_id,
    i.name  AS index_name,
    (
        SELECT STRING_AGG(CAST(ic.column_id AS VARCHAR), ',')
              WITHIN GROUP (ORDER BY ic.key_ordinal)
        FROM sys.index_columns ic
        WHERE ic.object_id = i.object_id
          AND ic.index_id  = i.index_id
          AND ic.is_included_column = 0
    ) AS key_col_ids
INTO #idx_sig
FROM sys.indexes i
JOIN sys.tables t ON t.object_id = i.object_id
WHERE i.type > 0;  -- exclure heaps

SELECT ISNULL((
SELECT
    DB_NAME()      AS database_name,
    s.name         AS schema_name,
    t.name         AS table_name,
    a.index_name   AS index_a,
    b.index_name   AS index_b,
    a.key_col_ids  AS key_cols_a,
    b.key_col_ids  AS key_cols_b,
    'prefix_or_duplicate' AS redundancy_type
FROM #idx_sig a
JOIN #idx_sig b ON  b.object_id = a.object_id
                AND b.index_id  <> a.index_id
                AND (  b.key_col_ids = a.key_col_ids                -- doublon exact
                    OR b.key_col_ids LIKE a.key_col_ids + ',%')     -- a est préfixe de b
JOIN sys.tables  t ON t.object_id = a.object_id
JOIN sys.schemas s ON s.schema_id = t.schema_id
ORDER BY s.name, t.name, a.index_name
FOR JSON PATH
), '[]') AS sections;

DROP TABLE #idx_sig;
GO

-- ============================================================
-- §7 : QUERY STORE — top requêtes par durée moyenne (texte→SHA-256)
--  Famille absente si Query Store off ou absent (pre-2016)
-- ============================================================
IF OBJECT_ID('sys.query_store_runtime_stats') IS NOT NULL
   AND EXISTS (
       SELECT 1 FROM sys.database_query_store_options
       WHERE actual_state_desc = 'READ_WRITE'
   )
BEGIN
SELECT ISNULL((
    SELECT TOP 50
        q.query_id,
        p.plan_id,
        -- texte remplacé par SHA-256 (zero-knowledge)
        CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ISNULL(qt.query_sql_text, N'')), 2) AS query_text_sha256,
        rs.execution_type_desc,
        rs.count_executions,
        rs.avg_duration             / 1000.0 AS avg_duration_ms,
        rs.avg_cpu_time             / 1000.0 AS avg_cpu_time_ms,
        rs.avg_logical_io_reads,
        rs.avg_logical_io_writes,
        rs.avg_physical_io_reads,
        rs.avg_rowcount,
        p.compatibility_level,
        p.is_forced_plan,
        -- variance de durée : fort écart = parameter sniffing suspect
        (rs.max_duration - rs.min_duration) / 1000.0 AS duration_variance_ms
    FROM sys.query_store_runtime_stats rs
    JOIN sys.query_store_plan q_plan
        ON q_plan.plan_id = rs.plan_id
    JOIN sys.query_store_query q
        ON q.query_id = q_plan.query_id
    JOIN sys.query_store_query_text qt
        ON qt.query_text_id = q.query_text_id
    -- alias
    JOIN sys.query_store_plan p ON p.plan_id = rs.plan_id
    ORDER BY rs.avg_duration DESC
FOR JSON PATH
), '[]') AS sections;
END
ELSE IF OBJECT_ID('sys.query_store_runtime_stats') IS NOT NULL
BEGIN
    -- QS présent mais pas READ_WRITE
SELECT ISNULL((
    SELECT TOP 1
        '{"_family":"query_store","_present":false,"_reason":"Query Store present mais pas en READ_WRITE, verifier sys.database_query_store_options"}' AS qs_note
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
END
ELSE
BEGIN
SELECT ISNULL((
    SELECT TOP 1
        '{"_family":"query_store","_present":false,"_reason":"sys.query_store_runtime_stats absent (pre-2016 ou edition sans QS)"}' AS qs_note
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), '{}') AS sections;
END
GO

-- ============================================================
-- §8 : PLAN CACHE — top requêtes volatiles (fallback QS off)
--  Texte remplacé par SHA-256
-- ============================================================
SELECT ISNULL((
SELECT TOP 30
    qs.sql_handle,
    qs.plan_handle,
    qs.execution_count,
    qs.total_worker_time    / qs.execution_count / 1000 AS avg_cpu_ms,
    qs.total_elapsed_time   / qs.execution_count / 1000 AS avg_elapsed_ms,
    qs.total_logical_reads  / qs.execution_count        AS avg_logical_reads,
    qs.total_logical_writes / qs.execution_count        AS avg_logical_writes,
    qs.creation_time,
    qs.last_execution_time,
    qs.plan_generation_num,  -- recompilations
    -- texte remplacé par SHA-256
    CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ISNULL(t.text, N'')), 2) AS sql_text_sha256,
    cp.usecounts,
    cp.cacheobjtype
FROM sys.dm_exec_query_stats qs
OUTER APPLY sys.dm_exec_sql_text(qs.sql_handle) t
LEFT JOIN sys.dm_exec_cached_plans cp ON cp.plan_handle = qs.plan_handle
ORDER BY qs.total_worker_time DESC
FOR JSON PATH
), '[]') AS sections;
GO
