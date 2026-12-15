-- =============================================================================
--  ms_plan_summary_dump.sql — résumé XQuery des plans (pré-collecte à chaud)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Miroir de la section 9 de ms_stat_dump.sql, exécuté TÔT par ms_collect.sh
--  (avant la collecte instance et les autres bases) pour éviter l'éviction du
--  cache de plans sous pression mémoire. Un seul JSON (tableau).
-- =============================================================================
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
GO
-- ---------------------------------------------------------------------------
-- Section 9 : plan_summary_top30 — top 30 plans du cache pour la base courante
-- (XQuery sur sys.dm_exec_query_plan ; filtre base via dm_exec_plan_attributes)
-- Un seul JSON, tableau vide si aucun plan.
-- ---------------------------------------------------------------------------
IF OBJECT_ID('tempdb..#blitz_ops') IS NOT NULL DROP TABLE #blitz_ops;
GO
WITH ranked AS (
  SELECT TOP (30)
    qs.plan_handle,
    qp.query_plan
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
  ORDER BY (qs.total_worker_time + qs.total_elapsed_time) DESC
)
SELECT r.plan_handle, x.physical_op, COUNT_BIG(*) AS occurrences
INTO #blitz_ops
FROM ranked r
CROSS APPLY r.query_plan.nodes('//*:RelOp') AS n(op)
CROSS APPLY (SELECT op.value('@PhysicalOp', 'nvarchar(120)') AS physical_op) x
GROUP BY r.plan_handle, x.physical_op;
GO
WITH ranked AS (
  SELECT TOP (30)
    qs.plan_handle,
    qs.query_hash,
    qs.query_plan_hash,
    qs.execution_count,
    qs.total_worker_time,
    qs.total_elapsed_time,
    qs.total_logical_reads,
    qs.total_rows,
    qs.total_spills,
    qp.query_plan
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
  ORDER BY (qs.total_worker_time + qs.total_elapsed_time) DESC
)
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
    JSON_QUERY(ISNULL((
      SELECT '{' + STRING_AGG('"' + STRING_ESCAPE(o.physical_op, 'json') + '":' + CAST(o.occurrences AS varchar(20)), ',')
             WITHIN GROUP (ORDER BY o.physical_op) + '}'
      FROM #blitz_ops o
      WHERE o.plan_handle = ranked.plan_handle
    ), '{}')) AS operator_counts
  FROM ranked
  ORDER BY (total_worker_time + total_elapsed_time) DESC
  FOR JSON PATH
), '[]') AS sections;
GO
DROP TABLE #blitz_ops;
GO
GO
