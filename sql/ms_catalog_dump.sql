-- =============================================================================
--  ms_catalog_dump.sql — sondage catalogue PAR BASE (SQL Server)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Usage : exécuté avec USE <base> ; avant d'appeler ce script.
--  sqlcmd -C -b -d <base> -i ms_catalog_dump.sql -o <fichier>
--
--  ZERO-KNOWLEDGE : aucun password_hash, aucune valeur de donnée,
--  aucune clé TDE exportée.
-- =============================================================================

SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;

-- ============================================================
-- §1 : OPTIONS DE LA BASE
-- ============================================================
-- is_cdc_enabled existe depuis SQL 2008 ; is_accelerated_database_recovery_on
-- (ADR, SQL 2019+) est SONDÉE puis substituée par NULL si absente : citer une
-- colonne absente tuerait la section entière et décalerait les suivantes.
DECLARE @db_has_adr BIT =
    CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_columns
        WHERE object_id = OBJECT_ID('sys.databases')
          AND name = 'is_accelerated_database_recovery_on'
    ) THEN 1 ELSE 0 END;
DECLARE @adr_expr NVARCHAR(128) =
    CASE WHEN @db_has_adr = 1
         THEN N'd.is_accelerated_database_recovery_on'
         ELSE N'CAST(NULL AS BIT)' END;
-- last_good_checkdb_time (L11.4) : horodatage de la dernière DBCC CHECKDB réussie.
-- Exposé par DATABASEPROPERTYEX(<db>,'LastGoodCheckDbTime') (SQL 2016 SP2+ ; la
-- sentinelle 1900-01-01 signifie « jamais exécutée »). On ne peut pas citer la
-- colonne sys.databases (elle n'existe pas sur toutes les versions) — la
-- fonction, elle, est disponible et renvoie NULL si non supportée.
DECLARE @db_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
SELECT
    d.name,
    d.compatibility_level,
    d.collation_name,
    d.recovery_model_desc,
    d.log_reuse_wait_desc,
    d.page_verify_option_desc,
    d.is_auto_close_on,
    d.is_auto_shrink_on,
    d.is_encrypted,
    d.is_trustworthy_on,
    d.is_published,
    d.is_subscribed,
    d.is_cdc_enabled,
    ' + @adr_expr + N' AS is_accelerated_database_recovery_on,
    DATABASEPROPERTYEX(DB_NAME(), ''LastGoodCheckDbTime'') AS last_good_checkdb_time,
    d.state_desc,
    d.snapshot_isolation_state_desc,
    d.is_read_committed_snapshot_on,
    d.target_recovery_time_in_seconds,
    sp.name AS owner_name,
    sp.type_desc AS owner_type_desc,
    -- scoped configurations (SQL 2016+, sondées dynamiquement)
    sc_maxdop.value AS scoped_maxdop,
    sc_lce.value    AS scoped_legacy_cardinality_estimation
FROM sys.databases d
LEFT JOIN sys.server_principals sp ON sp.sid = d.owner_sid
-- scoped configs : existent sur SQL 2016+ (compatibility_level >= 130)
LEFT JOIN sys.database_scoped_configurations sc_maxdop
    ON sc_maxdop.name = ''MAXDOP''
LEFT JOIN sys.database_scoped_configurations sc_lce
    ON sc_lce.name = ''LEGACY_CARDINALITY_ESTIMATION''
WHERE d.name = DB_NAME()
FOR JSON PATH, WITHOUT_ARRAY_WRAPPER
), ''{}'') AS sections;';
EXEC sys.sp_executesql @db_sql;
GO

-- ============================================================
-- §2 : TABLES — présence/absence de PK, heap, propriétés
-- ============================================================
-- is_memory_optimized (L11.3) : drapeau Hekaton de la table, sondé (SQL 2014+).
-- Sur une version antérieure, NULL au lieu de citer une colonne absente.
DECLARE @tbl_memopt_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.tables','is_memory_optimized') IS NOT NULL
         THEN N't.is_memory_optimized'
         ELSE N'CAST(NULL AS BIT)' END;
DECLARE @tbl_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
SELECT
    t.object_id,
    s.name AS schema_name,
    t.name AS table_name,
    t.type_desc,
    -- heap = pas d''index clustered
    CAST(CASE WHEN i_clust.index_id IS NULL THEN 1 ELSE 0 END AS BIT) AS is_heap,
    -- pk absente ?
    CAST(CASE WHEN pk.object_id IS NULL THEN 1 ELSE 0 END AS BIT)     AS no_pk,
    ' + @tbl_memopt_expr + N' AS is_memory_optimized,
    t.create_date,
    t.modify_date
FROM sys.tables t
JOIN sys.schemas s ON s.schema_id = t.schema_id
LEFT JOIN sys.indexes i_clust
    ON i_clust.object_id = t.object_id AND i_clust.index_id = 1
LEFT JOIN (
    SELECT kc.parent_object_id AS object_id
    FROM sys.key_constraints kc WHERE kc.type = ''PK''
) pk ON pk.object_id = t.object_id
ORDER BY s.name, t.name
FOR JSON PATH
), ''[]'') AS sections;';
EXEC sys.sp_executesql @tbl_sql;
GO

-- ============================================================
-- §3 : INDEX — définition (sans fragmentation, sans usage : §stat)
-- ============================================================
SELECT ISNULL((
SELECT
    i.object_id,
    s.name   AS schema_name,
    t.name   AS table_name,
    i.index_id,
    i.name   AS index_name,
    i.type_desc,
    i.is_unique,
    i.is_primary_key,
    i.is_unique_constraint,
    i.has_filter,           -- index filtré (SQL 2008+)
    i.fill_factor,
    -- colonnes-clé (is_included_column = 0)
    (
        SELECT STRING_AGG(c.name + CASE ic2.is_descending_key WHEN 1 THEN ' DESC' ELSE '' END, ',')
              WITHIN GROUP (ORDER BY ic2.key_ordinal)
        FROM sys.index_columns ic2
        JOIN sys.columns c ON c.object_id = ic2.object_id AND c.column_id = ic2.column_id
        WHERE ic2.object_id = i.object_id
          AND ic2.index_id  = i.index_id
          AND ic2.is_included_column = 0
    ) AS key_columns,
    -- colonnes INCLUDE
    (
        SELECT STRING_AGG(c.name, ',')
              WITHIN GROUP (ORDER BY ic3.index_column_id)
        FROM sys.index_columns ic3
        JOIN sys.columns c ON c.object_id = ic3.object_id AND c.column_id = ic3.column_id
        WHERE ic3.object_id = i.object_id
          AND ic3.index_id  = i.index_id
          AND ic3.is_included_column = 1
    ) AS include_columns,
    -- GUID clustered ?
    CAST(CASE
        WHEN i.index_id = 1 AND EXISTS (
            SELECT 1
            FROM sys.index_columns ic4
            JOIN sys.columns col ON col.object_id = ic4.object_id AND col.column_id = ic4.column_id
            WHERE ic4.object_id = i.object_id
              AND ic4.index_id  = 1
              AND ic4.is_included_column = 0
              AND col.system_type_id = 36  -- uniqueidentifier
        ) THEN 1 ELSE 0
    END AS BIT) AS clustered_on_guid
FROM sys.indexes i
JOIN sys.tables t  ON t.object_id = i.object_id
JOIN sys.schemas s ON s.schema_id = t.schema_id
ORDER BY s.name, t.name, i.index_id
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §4 : STATISTIQUES — props et paramétrage auto_update
-- ============================================================
-- Sonder dm_db_stats_properties (SQL 2008R2 SP2+) ET la colonne
-- has_persisted_sample (SQL 2019+) : jamais citée en dur, sinon la section
-- échoue sur SQL 2017 et décale toutes les sections suivantes.
DECLARE @has_persisted_sample BIT =
    CASE WHEN EXISTS (
        SELECT 1 FROM sys.all_columns
        WHERE object_id = OBJECT_ID('sys.stats')
          AND name = 'has_persisted_sample'
    ) THEN 1 ELSE 0 END;

-- Le champ reste dans le contrat JSON : NULL mesuré quand la colonne manque.
DECLARE @persisted_expr NVARCHAR(128) =
    CASE WHEN @has_persisted_sample = 1
         THEN N's.has_persisted_sample'
         ELSE N'CAST(NULL AS BIT)' END;

IF EXISTS (
    SELECT 1 FROM sys.objects
    WHERE object_id = OBJECT_ID('sys.dm_db_stats_properties')
      AND type = 'IF'
)
BEGIN
    DECLARE @stats_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
    SELECT
        s.object_id,
        sc.name AS schema_name,
        t.name  AS table_name,
        s.name  AS stats_name,
        s.stats_id,
        s.auto_created,
        ' + @persisted_expr + N' AS has_persisted_sample,
        sp.last_updated,
        sp.rows,
        sp.rows_sampled,
        sp.modification_counter,
        sp.unfiltered_rows
    FROM sys.stats s
    JOIN sys.tables t  ON t.object_id = s.object_id
    JOIN sys.schemas sc ON sc.schema_id = t.schema_id
    OUTER APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp
    ORDER BY sc.name, t.name, s.name
FOR JSON PATH
), ''[]'') AS sections;';
    EXEC sys.sp_executesql @stats_sql;
END
ELSE
BEGIN
    DECLARE @stats_sql_ng NVARCHAR(MAX) = N'
SELECT ISNULL((
    SELECT
        s.object_id,
        sc.name AS schema_name,
        t.name  AS table_name,
        s.name  AS stats_name,
        s.stats_id,
        s.auto_created,
        ' + @persisted_expr + N' AS has_persisted_sample,
        CAST(NULL AS DATETIME2) AS last_updated,
        CAST(NULL AS BIGINT)    AS rows,
        CAST(NULL AS BIGINT)    AS modification_counter,
        ''dm_db_stats_properties_absent'' AS _note
    FROM sys.stats s
    JOIN sys.tables t  ON t.object_id = s.object_id
    JOIN sys.schemas sc ON sc.schema_id = t.schema_id
    ORDER BY sc.name, t.name, s.name
FOR JSON PATH
), ''[]'') AS sections;';
    EXEC sys.sp_executesql @stats_sql_ng;
END
GO

-- ============================================================
-- §5 : UDF SCALAIRES — comptage par type (zero-knowledge)
--  On exporte le nom de fonction + propriété, PAS le corps
-- ============================================================
-- is_inlineable / inline_type (L11.4) : exposés par sys.sql_modules sur SQL 2019+
-- (inlining scalaire). Sondés : une colonne absente vaut NULL. is_inlineable = 1
-- signifie que la fonction EST éligible à l'inlining automatique ; inline_type
-- distingue NONE / SCALAR_UDF_INLINING (le mode effectif).
DECLARE @fn_inline_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.sql_modules','is_inlineable') IS NOT NULL
         THEN N'm.is_inlineable'
         ELSE N'CAST(NULL AS BIT)' END;
DECLARE @fn_inlinetype_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.sql_modules','inline_type') IS NOT NULL
         THEN N'm.inline_type'
         ELSE N'CAST(NULL AS INT)' END;
DECLARE @fn_schemabound_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.sql_modules','is_schema_bound') IS NOT NULL
         THEN N'm.is_schema_bound'
         ELSE N'CAST(NULL AS BIT)' END;
DECLARE @fn_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
SELECT
    s.name   AS schema_name,
    o.name   AS function_name,
    o.type_desc,
    o.create_date,
    o.modify_date,
    ' + @fn_inline_expr + N' AS is_inlineable,
    ' + @fn_inlinetype_expr + N' AS inline_type,
    ' + @fn_schemabound_expr + N' AS is_schema_bound
FROM sys.objects o
JOIN sys.schemas s ON s.schema_id = o.schema_id
LEFT JOIN sys.sql_modules m ON m.object_id = o.object_id
WHERE o.type = ''FN''   -- Scalar Function
ORDER BY s.name, o.name
FOR JSON PATH
), ''[]'') AS sections;';
EXEC sys.sp_executesql @fn_sql;
GO

-- ============================================================
-- §5b : STATISTIQUES D'EXÉCUTION DES FONCTIONS (L11.4)
--  sys.dm_exec_function_stats (SQL 2016+) : temps d'exécution cumulé par
--  fonction scalaire. Une fonction scalaire à fort total_worker_time confirme
--  l'anti-pattern d'exécution ligne-à-ligne. ZERO-KNOWLEDGE : compteurs
--  uniquement ; le SQL de la fonction est haché, jamais exporté.
-- ============================================================
IF EXISTS (
    SELECT 1 FROM sys.all_objects
    WHERE name = 'dm_exec_function_stats' AND type = 'V'
)
BEGIN
    SELECT ISNULL((
    SELECT
        fs.object_id,
        OBJECT_SCHEMA_NAME(fs.object_id, fs.database_id) AS schema_name,
        OBJECT_NAME(fs.object_id, fs.database_id)      AS function_name,
        fs.database_id,
        fs.cached_time,
        fs.last_execution_time,
        fs.execution_count,
        fs.total_worker_time,
        fs.last_worker_time,
        fs.min_worker_time,
        fs.max_worker_time,
        fs.total_logical_reads,
        fs.total_physical_reads
    FROM sys.dm_exec_function_stats fs
    ORDER BY fs.total_worker_time DESC
    FOR JSON PATH, INCLUDE_NULL_VALUES
    ), '[]') AS sections;
END
ELSE
BEGIN
    SELECT '{"_family":"function_stats","_present":false,"_reason":"sys.dm_exec_function_stats absent (SQL < 2016)"}' AS sections;
END
GO

-- ============================================================
-- §6 : PERMISSIONS BASE — larges (CONTROL, IMPERSONATE, ALTER)
-- ============================================================
SELECT ISNULL((
SELECT
    pr.name           AS principal_name,
    pr.type_desc      AS principal_type,
    perm.class_desc,
    perm.permission_name,
    perm.state_desc
FROM sys.database_permissions perm
JOIN sys.database_principals pr ON pr.principal_id = perm.grantee_principal_id
WHERE perm.permission_name IN (
    'CONTROL','IMPERSONATE','ALTER','TAKE OWNERSHIP',
    'ALTER ANY SCHEMA','ALTER ANY TABLE','ALTER ANY USER',
    'ALTER ANY ROLE','VIEW DEFINITION','EXECUTE'
)
AND pr.name NOT IN ('dbo','sys','information_schema','guest','INFORMATION_SCHEMA')
ORDER BY pr.name, perm.permission_name
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §7 : COMPTE GUEST
-- ============================================================
SELECT ISNULL((
SELECT
    pr.name,
    pr.type_desc,
    pr.authentication_type_desc
FROM sys.database_principals pr
WHERE pr.name = 'guest'
FOR JSON PATH
), '[]') AS sections;
GO

-- ============================================================
-- §8 : CHIFFREMENT TDE
-- ============================================================
-- Sonder la présence de la vue (SQL 2008+) ET de encryption_state_desc
-- (absente sur SQL 2017 : ne jamais la citer en dur, sinon la section n'émet
-- rien et décale query_store_options / connections_encryption).
IF OBJECT_ID('sys.dm_database_encryption_keys') IS NOT NULL
BEGIN
    DECLARE @tde_has_state_desc BIT =
        CASE WHEN EXISTS (
            SELECT 1 FROM sys.all_columns
            WHERE object_id = OBJECT_ID('sys.dm_database_encryption_keys')
              AND name = 'encryption_state_desc'
        ) THEN 1 ELSE 0 END;
    DECLARE @tde_state_desc_expr NVARCHAR(128) =
        CASE WHEN @tde_has_state_desc = 1
             THEN N'ek.encryption_state_desc'
             ELSE N'CAST(NULL AS NVARCHAR(60))' END;
    DECLARE @tde_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
    SELECT
        d.name AS database_name,
        ek.encryption_state,
        ' + @tde_state_desc_expr + N' AS encryption_state_desc,
        ek.key_algorithm,
        ek.key_length,
        ek.encryptor_type
    FROM sys.dm_database_encryption_keys ek
    JOIN sys.databases d ON d.database_id = ek.database_id
    WHERE d.name = DB_NAME()
FOR JSON PATH
), ''[]'') AS sections;';
    EXEC sys.sp_executesql @tde_sql;
END
ELSE
BEGIN
    SELECT '{"_family":"tde","_present":false,"_reason":"sys.dm_database_encryption_keys absent"}';
END
GO

-- ============================================================
-- §9 : QUERY STORE — options et état
-- ============================================================
-- Sonder la présence (SQL 2016+)
IF OBJECT_ID('sys.database_query_store_options') IS NOT NULL
BEGIN
    -- Colonnes SONDÉES, jamais en dur : statistics_capture_mode_desc et
    -- wait_stats_capture_mode_desc n'existent pas sur toutes les versions.
    DECLARE @qs_cols NVARCHAR(MAX);
    SELECT @qs_cols = STRING_AGG(QUOTENAME(c.name), ',') WITHIN GROUP (ORDER BY c.column_id)
    FROM sys.all_columns c
    WHERE c.object_id = OBJECT_ID('sys.database_query_store_options')
      AND c.name IN (
            'actual_state_desc','readonly_reason','current_storage_size_mb',
            'max_storage_size_mb','query_capture_mode_desc','size_based_cleanup_mode_desc',
            'max_plans_per_query','statistics_capture_mode_desc',
            'wait_stats_capture_mode_desc','stale_query_threshold_days');
    IF @qs_cols IS NOT NULL
        EXEC('SELECT ISNULL((SELECT ' + @qs_cols +
             ' FROM sys.database_query_store_options FOR JSON PATH, WITHOUT_ARRAY_WRAPPER), ''{}'') AS sections');
    ELSE
        SELECT '{"_family":"query_store_options","_present":false,"_reason":"aucune colonne lisible"}' AS sections;
END
ELSE
BEGIN
    SELECT '{"_family":"query_store_options","_present":false,"_reason":"sys.database_query_store_options absent (pre-2016 ou edition sans QS)"}' AS sections;
END
GO

-- ============================================================
-- §10 : CONNEXIONS ACTIVES — chiffrement (snapshot, sans données)
--  protocol_version (L11.4) : 0x08000000 = TDS 8.0 (chiffrement strict,
--  TLS établi AVANT la négociation de connexion). Un protocol_version
--  antérieur avec encrypt_option=TRUE est un chiffrement TLS classique (TDS 7.x
--  sur TLS), pas TDS 8.0 strict. On distingue les deux pour le contrôle TLS-01.
--  Colonnes sondées (protocol_version existe depuis SQL 2008 ; net_transport
--  et auth_scheme aussi — sonde défensive).
-- ============================================================
DECLARE @conn_pv_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.dm_exec_connections','protocol_version') IS NOT NULL
         THEN N'protocol_version' ELSE N'CAST(NULL AS INT)' END;
DECLARE @conn_nt_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.dm_exec_connections','net_transport') IS NOT NULL
         THEN N'net_transport' ELSE N'CAST(NULL AS NVARCHAR(40))' END;
DECLARE @conn_as_expr NVARCHAR(128) =
    CASE WHEN COL_LENGTH('sys.dm_exec_connections','auth_scheme') IS NOT NULL
         THEN N'auth_scheme' ELSE N'CAST(NULL AS NVARCHAR(40))' END;
-- TDS 8.0 strict = protocol_version 0x08000000 = 134217728.
DECLARE @conn_sql NVARCHAR(MAX) = N'
SELECT ISNULL((
SELECT
    encrypt_option,
    ' + @conn_nt_expr + N' AS net_transport,
    ' + @conn_as_expr + N' AS auth_scheme,
    ' + @conn_pv_expr + N' AS protocol_version,
    COUNT(*) AS conn_count
FROM sys.dm_exec_connections
GROUP BY encrypt_option,
    ' + @conn_nt_expr + N',
    ' + @conn_as_expr + N',
    ' + @conn_pv_expr + N'
FOR JSON PATH
), ''[]'') AS sections;';
EXEC sys.sp_executesql @conn_sql;
GO

-- ============================================================
-- §11 : QUERY STORE — variantes PSPO (L11.4)
--  sys.query_store_query_variant (SQL 2022+) : variantes de plan liées aux
--  Parameter Sensitive Plan Optimization (PSPO). Chaque variante est une
--  spécialisation de plan pour une plage de cardinalité. ZERO-KNOWLEDGE :
--  identifiants internes du Query Store uniquement, aucun texte de requête.
--  DMV absente (< SQL 2022) → section déclarée absente.
-- ============================================================
IF EXISTS (
    SELECT 1 FROM sys.all_objects
    WHERE name = 'query_store_query_variant' AND type = 'V'
)
BEGIN
    SELECT ISNULL((
    SELECT
        qsv.query_variant_query_id,
        qsv.parent_query_id,
        qsv.dispatcher_plan_id
    FROM sys.query_store_query_variant qsv
    FOR JSON PATH, INCLUDE_NULL_VALUES
    ), '[]') AS sections;
END
ELSE
BEGIN
    SELECT '{"_family":"query_store_variants","_present":false,"_reason":"sys.query_store_query_variant absent (SQL < 2022)"}' AS sections;
END
GO
