-- =============================================================================
--  ms_plan_summary_dump.sql — résumé XQuery des plans (pré-collecte à chaud)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Miroir de la section 9 de ms_stat_dump.sql, exécuté TÔT par ms_collect.sh
--  (avant la collecte instance et les autres bases) pour éviter l'éviction du
--  cache de plans sous pression mémoire. Un seul JSON (tableau).
--
--  ZERO-KNOWLEDGE : aucune trace littérale. Le texte de chaque requête est
--  normalisé CÔTÉ SERVEUR (littéraux chaîne et numériques remplacés par « ? »,
--  commentaires retirés, espaces condensés, troncature à 1200 caractères) puis
--  exposé sous query_text_normalized. Aucun objet permanent n'est créé : la
--  transformation utilise des tables temporaires de session uniquement.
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
-- ---------------------------------------------------------------------------
-- Normalisation du texte de requête (zero-knowledge) — côté serveur, T-SQL pur.
-- Littéraux chaîne (y compris échappement '') et numériques → « ? » ;
-- commentaires retirés ; espaces/retours ligne condensés ; troncature à 1200.
-- Balayage par délimiteurs (CHARINDEX) : le texte hors délimiteur est recopié
-- tel quel, chaque littéral devient une seule marque « ? », chaque commentaire
-- est supprimé. Un second balayage remplace les suites de chiffres isolées et
-- condense les espaces. « col1 » (chiffre collé à un identifiant) reste intact.
-- Aucun objet permanent : tables temporaires de session uniquement.
-- ---------------------------------------------------------------------------
IF OBJECT_ID('tempdb..#blitz_qnorm') IS NOT NULL DROP TABLE #blitz_qnorm;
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
  -- (a) retrait des commentaires et remplacement des chaînes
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
  -- (b) littéraux numériques -> ?, espaces condensés, troncature 1200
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
-- 4) Section 9 en JSON.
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
