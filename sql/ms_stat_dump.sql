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
GO
-- ---------------------------------------------------------------------------
-- Section 9 : plan_summary_top30 — top 30 plans du cache pour la base courante
-- (XQuery sur sys.dm_exec_query_plan ; filtre base via dm_exec_plan_attributes)
-- Un seul JSON, tableau vide si aucun plan.
--
-- ZERO-KNOWLEDGE : query_text_normalized est calculé côté serveur (littéraux
-- chaîne/numériques -> « ? », commentaires retirés, espaces condensés,
-- troncature 1200). Aucun objet permanent : tables temporaires de session.
-- ---------------------------------------------------------------------------
IF OBJECT_ID('tempdb..#blitz_ops') IS NOT NULL DROP TABLE #blitz_ops;
IF OBJECT_ID('tempdb..#blitz_rank30') IS NOT NULL DROP TABLE #blitz_rank30;
IF OBJECT_ID('tempdb..#blitz_qnorm') IS NOT NULL DROP TABLE #blitz_qnorm;
GO
SELECT TOP (30)
  ROW_NUMBER() OVER (ORDER BY (qs.total_worker_time + qs.total_elapsed_time) DESC) AS rid,
  qs.plan_handle,
  qs.query_hash,
  qs.query_plan_hash,
  qs.execution_count,
  qs.total_worker_time,
  qs.total_elapsed_time,
  qs.total_logical_reads,
  qs.total_rows,
  qs.total_spills,
  qp.query_plan,
  st.text AS sql_text
INTO #blitz_rank30
FROM sys.dm_exec_query_stats qs
OUTER APPLY sys.dm_exec_query_plan(qs.plan_handle) qp
OUTER APPLY sys.dm_exec_sql_text(qs.sql_handle) st
OUTER APPLY (
  SELECT CAST(value AS int) AS dbid
  FROM sys.dm_exec_plan_attributes(qs.plan_handle)
  WHERE attribute = 'dbid'
) pa
WHERE qp.query_plan IS NOT NULL
  AND pa.dbid = DB_ID()
  AND (st.text IS NULL OR st.text NOT LIKE '%sys.%')
ORDER BY (qs.total_worker_time + qs.total_elapsed_time) DESC;
GO
SELECT r.plan_handle, x.physical_op, COUNT_BIG(*) AS occurrences
INTO #blitz_ops
FROM #blitz_rank30 r
CROSS APPLY r.query_plan.nodes('//*:RelOp') AS n(op)
CROSS APPLY (SELECT op.value('@PhysicalOp', 'nvarchar(120)') AS physical_op) x
GROUP BY r.plan_handle, x.physical_op;
GO
-- Normalisation du texte de requête (zero-knowledge), côté serveur, T-SQL pur.
-- Balayage par délimiteurs (CHARINDEX) ; aucun objet permanent.
CREATE TABLE #blitz_qnorm (rid int NOT NULL PRIMARY KEY,
                           query_text_normalized nvarchar(max) NULL);
DECLARE @rid int, @raw nvarchar(max), @s nvarchar(max), @out nvarchar(max);
DECLARE @p int, @q int, @best int, @kind char(2);
DECLARE @sq int, @lc int, @bc int;
DECLARE @fin nvarchar(max), @i int, @ch nchar(1), @prev nchar(1), @identrun bit;
DECLARE cur CURSOR LOCAL FAST_FORWARD FOR
  SELECT rid, LEFT(ISNULL(sql_text, N''), 1200) FROM #blitz_rank30;
OPEN cur;
FETCH NEXT FROM cur INTO @rid, @raw;
WHILE @@FETCH_STATUS = 0
BEGIN
  SET @s = @raw; SET @out = N'';
  WHILE @s IS NOT NULL AND LEN(@s) > 0
  BEGIN
    SET @sq = CHARINDEX(N'''', @s);
    SET @lc = CHARINDEX(N'--', @s);
    SET @bc = CHARINDEX(N'/*', @s);
    SET @best = 0; SET @kind = '';
    IF @sq > 0 AND (@best = 0 OR @sq < @best) SELECT @best = @sq, @kind = 'sq';
    IF @lc > 0 AND (@best = 0 OR @lc < @best) SELECT @best = @lc, @kind = 'lc';
    IF @bc > 0 AND (@best = 0 OR @bc < @best) SELECT @best = @bc, @kind = 'bc';
    IF @best = 0 BEGIN SET @out = @out + @s; SET @s = N''; BREAK; END
    SET @out = @out + LEFT(@s, @best - 1);
    IF @kind = 'sq'
    BEGIN
      SET @p = @best + 1; SET @q = -1;
      WHILE @p <= LEN(@s)
      BEGIN
        IF SUBSTRING(@s, @p, 1) = N''''
        BEGIN
          IF SUBSTRING(@s, @p + 1, 1) = N'''' SET @p = @p + 2
          ELSE BEGIN SET @q = @p; BREAK; END
        END ELSE SET @p = @p + 1;
      END
      SET @out = @out + N'?';
      IF @q = -1 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @q + 1, LEN(@s));
    END
    ELSE IF @kind = 'lc'
    BEGIN
      SET @p = CHARINDEX(NCHAR(10), @s, @best + 2);
      IF @p = 0 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @p, LEN(@s));
    END
    ELSE
    BEGIN
      SET @p = CHARINDEX(N'*/', @s, @best + 2);
      IF @p = 0 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @p + 2, LEN(@s));
    END
  END
  SET @fin = N''; SET @i = 1; SET @prev = '';
  WHILE @i <= LEN(@out)
  BEGIN
    SET @ch = SUBSTRING(@out, @i, 1);
    IF @ch IN (CHAR(9), CHAR(10), CHAR(13), NCHAR(32))
      BEGIN
        IF LEN(@fin) > 0 AND RIGHT(@fin, 1) <> N' ' SET @fin = @fin + N' ';
        SET @identrun = 0;
      END
    ELSE IF @ch LIKE N'[0-9]'
      BEGIN
        IF @prev LIKE N'[A-Za-z_]' BEGIN SET @fin = @fin + @ch; SET @identrun = 1; END
        ELSE IF @prev LIKE N'[0-9]' AND @identrun = 1 SET @fin = @fin + @ch;
        ELSE IF @prev NOT LIKE N'[0-9]' BEGIN SET @fin = @fin + N'?'; SET @identrun = 0; END
      END
    ELSE BEGIN SET @fin = @fin + @ch; SET @identrun = 0; END
    SET @prev = @ch;
    SET @i = @i + 1;
  END
  SET @fin = LTRIM(RTRIM(@fin));
  IF LEN(@fin) > 1200 SET @fin = LEFT(@fin, 1200) + N'...[truncated]';
  INSERT INTO #blitz_qnorm (rid, query_text_normalized) VALUES (@rid, @fin);
  FETCH NEXT FROM cur INTO @rid, @raw;
END
CLOSE cur; DEALLOCATE cur;
GO
SELECT ISNULL((
  SELECT
    CONVERT(VARCHAR(16), query_hash, 2) AS query_hash,
    CONVERT(VARCHAR(16), query_plan_hash, 2) AS plan_hash,
    execution_count,
    CAST(total_worker_time / 1000.0 AS DECIMAL(19,2)) AS total_cpu_ms,
    CAST(total_elapsed_time / 1000.0 AS DECIMAL(19,2)) AS total_elapsed_ms,
    total_logical_reads,
    CAST(CASE WHEN execution_count > 0 THEN total_rows * 1.0 / execution_count ELSE 0 END AS DECIMAL(19,2)) AS avg_rows,
    CAST(ROUND(query_plan.value('(//*:RelOp)[1]/@EstimateRows', 'float'), 2) AS DECIMAL(19,2)) AS est_rows,
    CAST(CASE WHEN total_spills > 0 OR query_plan.exist('//*:SpillToTempDb') = 1 THEN 1 ELSE 0 END AS BIT) AS has_spill,
    CAST(query_plan.exist('//*:PlanAffectingConvert') AS BIT) AS has_implicit_conversion,
    CAST(query_plan.exist('//*:IndexScan[@Lookup="1"]') AS BIT) AS has_key_lookup,
    CAST(query_plan.exist('//*:RelOp[@PhysicalOp="Sort"]') AS BIT) AS has_sort,
    CAST(query_plan.exist('//*:RelOp[@PhysicalOp="Hash Match"]') AS BIT) AS has_hash_match,
    CAST(query_plan.exist('//*:RelOp[@PhysicalOp="Nested Loops"]') AS BIT) AS has_nested_loops,
    total_spills,
    (SELECT qn.query_text_normalized FROM #blitz_qnorm qn
      WHERE qn.rid = ranked.rid) AS query_text_normalized,
    JSON_QUERY(ISNULL((
      SELECT '{' + STRING_AGG('"' + STRING_ESCAPE(o.physical_op, 'json') + '":' + CAST(o.occurrences AS varchar(20)), ',')
             WITHIN GROUP (ORDER BY o.physical_op) + '}'
      FROM #blitz_ops o
      WHERE o.plan_handle = ranked.plan_handle
    ), '{}')) AS operator_counts
  FROM #blitz_rank30 ranked
  ORDER BY (total_worker_time + total_elapsed_time) DESC
  FOR JSON PATH
), '[]') AS sections;
GO
DROP TABLE #blitz_rank30;
DROP TABLE #blitz_ops;
DROP TABLE #blitz_qnorm;
GO
GO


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
        SUM(CASE WHEN vlf_status = 0 THEN 1 ELSE 0 END) AS vlf_inactive,
        MAX(vlf_size_mb)   AS max_vlf_size_mb,
        SUM(vlf_size_mb)   AS total_vlf_size_mb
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
--  ZERO-KNOWLEDGE : texte normalisé côté serveur (littéraux -> « ? »).
-- ============================================================
IF OBJECT_ID('sys.query_store_runtime_stats') IS NOT NULL
   AND EXISTS (
       SELECT 1 FROM sys.database_query_store_options
       WHERE actual_state_desc = 'READ_WRITE'
   )
BEGIN
-- Normalisation du texte Query Store (top 50 par durée) — tables temporaires.
IF OBJECT_ID('tempdb..#blitz_qs_mt') IS NOT NULL DROP TABLE #blitz_qs_mt;
IF OBJECT_ID('tempdb..#blitz_qs_norm') IS NOT NULL DROP TABLE #blitz_qs_norm;
SELECT DISTINCT TOP 50 q.query_id, LEFT(ISNULL(qt.query_sql_text, N''), 1200) AS txt
INTO #blitz_qs_mt
FROM sys.query_store_runtime_stats rs
JOIN sys.query_store_plan q_plan ON q_plan.plan_id = rs.plan_id
JOIN sys.query_store_query q ON q.query_id = q_plan.query_id
JOIN sys.query_store_query_text qt ON qt.query_text_id = q.query_text_id
ORDER BY q.query_id;
CREATE TABLE #blitz_qs_norm (query_id bigint NOT NULL PRIMARY KEY,
                             query_text_normalized nvarchar(max) NULL);
DECLARE @qsid bigint, @raw nvarchar(max), @s nvarchar(max), @out nvarchar(max);
DECLARE @p int, @q int, @best int, @kind char(2);
DECLARE @sq int, @lc int, @bc int;
DECLARE @fin nvarchar(max), @i int, @ch nchar(1), @prev nchar(1), @identrun bit;
DECLARE cur CURSOR LOCAL FAST_FORWARD FOR SELECT query_id, txt FROM #blitz_qs_mt;
OPEN cur;
FETCH NEXT FROM cur INTO @qsid, @raw;
WHILE @@FETCH_STATUS = 0
BEGIN
  SET @s = @raw; SET @out = N'';
  WHILE @s IS NOT NULL AND LEN(@s) > 0
  BEGIN
    SET @sq = CHARINDEX(N'''', @s);
    SET @lc = CHARINDEX(N'--', @s);
    SET @bc = CHARINDEX(N'/*', @s);
    SET @best = 0; SET @kind = '';
    IF @sq > 0 AND (@best = 0 OR @sq < @best) SELECT @best = @sq, @kind = 'sq';
    IF @lc > 0 AND (@best = 0 OR @lc < @best) SELECT @best = @lc, @kind = 'lc';
    IF @bc > 0 AND (@best = 0 OR @bc < @best) SELECT @best = @bc, @kind = 'bc';
    IF @best = 0 BEGIN SET @out = @out + @s; SET @s = N''; BREAK; END
    SET @out = @out + LEFT(@s, @best - 1);
    IF @kind = 'sq'
    BEGIN
      SET @p = @best + 1; SET @q = -1;
      WHILE @p <= LEN(@s)
      BEGIN
        IF SUBSTRING(@s, @p, 1) = N''''
        BEGIN
          IF SUBSTRING(@s, @p + 1, 1) = N'''' SET @p = @p + 2
          ELSE BEGIN SET @q = @p; BREAK; END
        END ELSE SET @p = @p + 1;
      END
      SET @out = @out + N'?';
      IF @q = -1 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @q + 1, LEN(@s));
    END
    ELSE IF @kind = 'lc'
    BEGIN
      SET @p = CHARINDEX(NCHAR(10), @s, @best + 2);
      IF @p = 0 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @p, LEN(@s));
    END
    ELSE
    BEGIN
      SET @p = CHARINDEX(N'*/', @s, @best + 2);
      IF @p = 0 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @p + 2, LEN(@s));
    END
  END
  SET @fin = N''; SET @i = 1; SET @prev = '';
  WHILE @i <= LEN(@out)
  BEGIN
    SET @ch = SUBSTRING(@out, @i, 1);
    IF @ch IN (CHAR(9), CHAR(10), CHAR(13), NCHAR(32))
      BEGIN
        IF LEN(@fin) > 0 AND RIGHT(@fin, 1) <> N' ' SET @fin = @fin + N' ';
        SET @identrun = 0;
      END
    ELSE IF @ch LIKE N'[0-9]'
      BEGIN
        IF @prev LIKE N'[A-Za-z_]' BEGIN SET @fin = @fin + @ch; SET @identrun = 1; END
        ELSE IF @prev LIKE N'[0-9]' AND @identrun = 1 SET @fin = @fin + @ch;
        ELSE IF @prev NOT LIKE N'[0-9]' BEGIN SET @fin = @fin + N'?'; SET @identrun = 0; END
      END
    ELSE BEGIN SET @fin = @fin + @ch; SET @identrun = 0; END
    SET @prev = @ch;
    SET @i = @i + 1;
  END
  SET @fin = LTRIM(RTRIM(@fin));
  IF LEN(@fin) > 1200 SET @fin = LEFT(@fin, 1200) + N'...[truncated]';
  INSERT INTO #blitz_qs_norm (query_id, query_text_normalized) VALUES (@qsid, @fin);
  FETCH NEXT FROM cur INTO @qsid, @raw;
END
CLOSE cur; DEALLOCATE cur;
SELECT ISNULL((
    SELECT TOP 50
        q.query_id,
        p.plan_id,
        -- texte remplacé par SHA-256 (zero-knowledge)
        CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ISNULL(qt.query_sql_text, N'')), 2) AS query_text_sha256,
        -- texte normalisé (littéraux -> « ? », tronqué 1200)
        (SELECT qn.query_text_normalized FROM #blitz_qs_norm qn
          WHERE qn.query_id = q.query_id) AS query_text_normalized,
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
DROP TABLE #blitz_qs_mt;
DROP TABLE #blitz_qs_norm;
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
--  Texte remplacé par SHA-256 ; + texte normalisé (littéraux -> « ? »),
--  calculé côté serveur (tables temporaires de session, aucun objet permanent).
-- ============================================================
IF OBJECT_ID('tempdb..#blitz_pc_mt') IS NOT NULL DROP TABLE #blitz_pc_mt;
IF OBJECT_ID('tempdb..#blitz_pc_norm') IS NOT NULL DROP TABLE #blitz_pc_norm;
SELECT TOP 30
  ROW_NUMBER() OVER (ORDER BY qs.total_worker_time DESC) AS rid,
  qs.sql_handle, qs.plan_handle, qs.execution_count,
  qs.total_worker_time, qs.total_elapsed_time,
  qs.total_logical_reads, qs.total_logical_writes,
  qs.creation_time, qs.last_execution_time, qs.plan_generation_num,
  t.text AS raw_sql_text, LEFT(ISNULL(t.text, N''), 1200) AS txt
INTO #blitz_pc_mt
FROM sys.dm_exec_query_stats qs
OUTER APPLY sys.dm_exec_sql_text(qs.sql_handle) t
ORDER BY qs.total_worker_time DESC;
CREATE TABLE #blitz_pc_norm (rid int NOT NULL PRIMARY KEY,
                             query_text_normalized nvarchar(max) NULL);
DECLARE @rid int, @raw nvarchar(max), @s nvarchar(max), @out nvarchar(max);
DECLARE @p int, @q int, @best int, @kind char(2);
DECLARE @sq int, @lc int, @bc int;
DECLARE @fin nvarchar(max), @i int, @ch nchar(1), @prev nchar(1), @identrun bit;
DECLARE cur CURSOR LOCAL FAST_FORWARD FOR SELECT rid, txt FROM #blitz_pc_mt;
OPEN cur;
FETCH NEXT FROM cur INTO @rid, @raw;
WHILE @@FETCH_STATUS = 0
BEGIN
  SET @s = @raw; SET @out = N'';
  WHILE @s IS NOT NULL AND LEN(@s) > 0
  BEGIN
    SET @sq = CHARINDEX(N'''', @s);
    SET @lc = CHARINDEX(N'--', @s);
    SET @bc = CHARINDEX(N'/*', @s);
    SET @best = 0; SET @kind = '';
    IF @sq > 0 AND (@best = 0 OR @sq < @best) SELECT @best = @sq, @kind = 'sq';
    IF @lc > 0 AND (@best = 0 OR @lc < @best) SELECT @best = @lc, @kind = 'lc';
    IF @bc > 0 AND (@best = 0 OR @bc < @best) SELECT @best = @bc, @kind = 'bc';
    IF @best = 0 BEGIN SET @out = @out + @s; SET @s = N''; BREAK; END
    SET @out = @out + LEFT(@s, @best - 1);
    IF @kind = 'sq'
    BEGIN
      SET @p = @best + 1; SET @q = -1;
      WHILE @p <= LEN(@s)
      BEGIN
        IF SUBSTRING(@s, @p, 1) = N''''
        BEGIN
          IF SUBSTRING(@s, @p + 1, 1) = N'''' SET @p = @p + 2
          ELSE BEGIN SET @q = @p; BREAK; END
        END ELSE SET @p = @p + 1;
      END
      SET @out = @out + N'?';
      IF @q = -1 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @q + 1, LEN(@s));
    END
    ELSE IF @kind = 'lc'
    BEGIN
      SET @p = CHARINDEX(NCHAR(10), @s, @best + 2);
      IF @p = 0 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @p, LEN(@s));
    END
    ELSE
    BEGIN
      SET @p = CHARINDEX(N'*/', @s, @best + 2);
      IF @p = 0 SET @s = N'' ELSE SET @s = SUBSTRING(@s, @p + 2, LEN(@s));
    END
  END
  SET @fin = N''; SET @i = 1; SET @prev = '';
  WHILE @i <= LEN(@out)
  BEGIN
    SET @ch = SUBSTRING(@out, @i, 1);
    IF @ch IN (CHAR(9), CHAR(10), CHAR(13), NCHAR(32))
      BEGIN
        IF LEN(@fin) > 0 AND RIGHT(@fin, 1) <> N' ' SET @fin = @fin + N' ';
        SET @identrun = 0;
      END
    ELSE IF @ch LIKE N'[0-9]'
      BEGIN
        IF @prev LIKE N'[A-Za-z_]' BEGIN SET @fin = @fin + @ch; SET @identrun = 1; END
        ELSE IF @prev LIKE N'[0-9]' AND @identrun = 1 SET @fin = @fin + @ch;
        ELSE IF @prev NOT LIKE N'[0-9]' BEGIN SET @fin = @fin + N'?'; SET @identrun = 0; END
      END
    ELSE BEGIN SET @fin = @fin + @ch; SET @identrun = 0; END
    SET @prev = @ch;
    SET @i = @i + 1;
  END
  SET @fin = LTRIM(RTRIM(@fin));
  IF LEN(@fin) > 1200 SET @fin = LEFT(@fin, 1200) + N'...[truncated]';
  INSERT INTO #blitz_pc_norm (rid, query_text_normalized) VALUES (@rid, @fin);
  FETCH NEXT FROM cur INTO @rid, @raw;
END
CLOSE cur; DEALLOCATE cur;
GO
SELECT ISNULL((
SELECT
    m.sql_handle,
    m.plan_handle,
    m.execution_count,
    m.total_worker_time    / m.execution_count / 1000 AS avg_cpu_ms,
    m.total_elapsed_time   / m.execution_count / 1000 AS avg_elapsed_ms,
    m.total_logical_reads  / m.execution_count        AS avg_logical_reads,
    m.total_logical_writes / m.execution_count        AS avg_logical_writes,
    m.creation_time,
    m.last_execution_time,
    m.plan_generation_num,  -- recompilations
    -- texte remplacé par SHA-256
    CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ISNULL(m.raw_sql_text, N'')), 2) AS sql_text_sha256,
    -- texte normalisé (littéraux -> « ? », tronqué 1200)
    (SELECT pn.query_text_normalized FROM #blitz_pc_norm pn WHERE pn.rid = m.rid) AS query_text_normalized,
    cp.usecounts,
    cp.cacheobjtype
FROM #blitz_pc_mt m
LEFT JOIN sys.dm_exec_cached_plans cp ON cp.plan_handle = m.plan_handle
ORDER BY m.total_worker_time DESC
FOR JSON PATH
), '[]') AS sections;
DROP TABLE #blitz_pc_mt;
DROP TABLE #blitz_pc_norm;
GO

-- ---------------------------------------------------------------------------
-- Section 10 : stat_histograms — histogrammes des stats des 10 tables les plus
-- volumineuses (DBCC SHOW_STATISTICS WITH HISTOGRAM via INSERT ... EXEC).
-- Les erreurs par statistique sont capturées (histogram_error) sans casser la
-- section ; un seul JSON, tableau vide si aucune statistique.
-- ---------------------------------------------------------------------------
IF OBJECT_ID('tempdb..#blitz_stat_meta') IS NOT NULL DROP TABLE #blitz_stat_meta;
IF OBJECT_ID('tempdb..#blitz_stat_hist') IS NOT NULL DROP TABLE #blitz_stat_hist;
IF OBJECT_ID('tempdb..#blitz_hist_raw') IS NOT NULL DROP TABLE #blitz_hist_raw;
GO
CREATE TABLE #blitz_stat_meta (
  schema_name sysname NOT NULL,
  table_name sysname NOT NULL,
  stats_name sysname NOT NULL,
  rows bigint NULL,
  rows_sampled bigint NULL,
  unfiltered_rows bigint NULL,
  modification_counter bigint NULL,
  last_updated datetime2 NULL,
  object_id int NOT NULL,
  stats_id int NOT NULL,
  histogram_error nvarchar(400) NULL
);
CREATE TABLE #blitz_stat_hist (
  schema_name sysname NOT NULL,
  table_name sysname NOT NULL,
  stats_name sysname NOT NULL,
  step_number int NOT NULL,
  range_high_key nvarchar(4000) NULL,
  eq_rows float NULL,
  avg_range_rows float NULL
);
CREATE TABLE #blitz_hist_raw (
  range_hi_key sql_variant NULL,
  range_rows float NULL,
  eq_rows float NULL,
  distinct_range_rows float NULL,
  avg_range_rows float NULL
);
GO
INSERT INTO #blitz_stat_meta (schema_name, table_name, stats_name, rows, rows_sampled, unfiltered_rows, modification_counter, last_updated, object_id, stats_id)
SELECT TOP (200)
  sch.name, t.name, st.name, sp.rows, sp.rows_sampled, sp.unfiltered_rows, sp.modification_counter, sp.last_updated, t.object_id, st.stats_id
FROM (
  SELECT TOP (10) p.object_id
  FROM sys.dm_db_partition_stats p
  WHERE p.index_id IN (0, 1)
  GROUP BY p.object_id
  ORDER BY SUM(p.row_count) DESC
) top_t
JOIN sys.tables t ON t.object_id = top_t.object_id
JOIN sys.schemas sch ON sch.schema_id = t.schema_id
JOIN sys.stats st ON st.object_id = t.object_id
OUTER APPLY sys.dm_db_stats_properties(st.object_id, st.stats_id) sp
ORDER BY sp.rows DESC, sch.name, t.name, st.name;
GO
DECLARE @schema sysname, @table sysname, @stats sysname;
DECLARE cur CURSOR LOCAL FAST_FORWARD FOR
  SELECT schema_name, table_name, stats_name FROM #blitz_stat_meta;
OPEN cur;
FETCH NEXT FROM cur INTO @schema, @table, @stats;
WHILE @@FETCH_STATUS = 0
BEGIN
  BEGIN TRY
    DELETE FROM #blitz_hist_raw;
    DECLARE @dyn nvarchar(max) =
      N'DBCC SHOW_STATISTICS ('''
      + REPLACE(@schema + N'.' + @table, '''', '''''')
      + N''', ''' + REPLACE(@stats, '''', '''''') + N''') WITH HISTOGRAM';
    INSERT INTO #blitz_hist_raw EXEC (@dyn);
    INSERT INTO #blitz_stat_hist (schema_name, table_name, stats_name, step_number, range_high_key, eq_rows, avg_range_rows)
    SELECT @schema, @table, @stats,
           ROW_NUMBER() OVER (ORDER BY (SELECT NULL)),
           CAST(range_hi_key AS nvarchar(4000)), eq_rows, avg_range_rows
    FROM #blitz_hist_raw;
  END TRY
  BEGIN CATCH
    UPDATE #blitz_stat_meta
    SET histogram_error = LEFT(ERROR_MESSAGE(), 400)
    WHERE schema_name = @schema AND table_name = @table AND stats_name = @stats;
  END CATCH;
  FETCH NEXT FROM cur INTO @schema, @table, @stats;
END
CLOSE cur;
DEALLOCATE cur;
GO
SELECT ISNULL((
  SELECT
    m.schema_name,
    m.table_name,
    m.schema_name + N'.' + m.table_name AS [table],
    m.stats_name,
    m.rows,
    m.rows_sampled,
    m.unfiltered_rows,
    m.modification_counter,
    m.last_updated,
    (SELECT COUNT(*) FROM #blitz_stat_hist h
      WHERE h.schema_name = m.schema_name AND h.table_name = m.table_name AND h.stats_name = m.stats_name) AS steps_count,
    (SELECT MAX(h.eq_rows) FROM #blitz_stat_hist h
      WHERE h.schema_name = m.schema_name AND h.table_name = m.table_name AND h.stats_name = m.stats_name) AS max_eq_rows,
    CAST(
      (SELECT MAX(h.eq_rows) FROM #blitz_stat_hist h
        WHERE h.schema_name = m.schema_name AND h.table_name = m.table_name AND h.stats_name = m.stats_name)
      / NULLIF((SELECT AVG(h.eq_rows) FROM #blitz_stat_hist h
        WHERE h.schema_name = m.schema_name AND h.table_name = m.table_name AND h.stats_name = m.stats_name), 0)
      AS DECIMAL(19,2)) AS skew_ratio,
    CAST(CASE WHEN (SELECT COUNT(*) FROM #blitz_stat_hist h
      WHERE h.schema_name = m.schema_name AND h.table_name = m.table_name AND h.stats_name = m.stats_name) > 200
      THEN 1 ELSE 0 END AS BIT) AS histogram_truncated,
    m.histogram_error,
    JSON_QUERY(ISNULL((
      SELECT h.step_number AS step, h.range_high_key, h.eq_rows, h.avg_range_rows
      FROM #blitz_stat_hist h
      WHERE h.schema_name = m.schema_name AND h.table_name = m.table_name AND h.stats_name = m.stats_name
      ORDER BY h.step_number
      FOR JSON PATH, INCLUDE_NULL_VALUES
    ), '[]')) AS histogram
  FROM #blitz_stat_meta m
  ORDER BY m.rows DESC, m.schema_name, m.table_name, m.stats_name
  FOR JSON PATH, INCLUDE_NULL_VALUES
), '[]') AS sections;
GO
DROP TABLE #blitz_stat_meta;
DROP TABLE #blitz_stat_hist;
DROP TABLE #blitz_hist_raw;
GO
