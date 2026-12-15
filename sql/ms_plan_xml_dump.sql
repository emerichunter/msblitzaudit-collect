-- =============================================================================
--  ms_plan_xml_dump.sql — XML de showplan des 30 plans les plus coûteux
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Usage : exécuté avec -d <base> ; produit UN SEUL JSON (tableau).
--  Activé uniquement par --with-plan-xml. Le collecteur masque ensuite les
--  attributs porteurs de texte/littéraux (StatementText, ConstValue, ...).
--
--  ZERO-KNOWLEDGE : ce fichier ne doit jamais être livré tel quel dans un
--  bundle sans passer par la sanitisation de ms_collect.sh.
-- =============================================================================
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
GO
WITH ranked AS (
  SELECT TOP (30)
    qs.plan_handle,
    qs.query_hash,
    qs.query_plan_hash,
    qs.total_worker_time,
    qs.total_elapsed_time,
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
    CAST(query_plan AS nvarchar(max)) AS plan_xml
  FROM ranked
  ORDER BY (total_worker_time + total_elapsed_time) DESC
  FOR JSON PATH
), '[]') AS sections;
GO
