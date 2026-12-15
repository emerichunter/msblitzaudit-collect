-- =============================================================================
--  ms_columnstore_dump.sql — row groups Columnstore PAR BASE (SQL Server)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Usage : exécuté avec la base courante ; sqlcmd -C -b -d <base>
--          -i ms_columnstore_dump.sql -o <fichier>
--
--  Sortie : un seul JSON, tableau des row groups physiques Columnstore
--  (sys.dm_db_column_store_row_group_physical_stats). Tableau vide = aucun
--  row group Columnstore dans cette base (mesure valide, PAS une absence).
--
--  Famille Columnstore : la DMV existe depuis SQL Server 2016 (13.x). Sur une
--  version antérieure, la section est déclarée absente (_present:false) par
--  une sonde OBJECT_ID, jamais citée en dur. Les colonnes sont sondées via
--  sys.all_columns : une colonne absente de la version est substituée par NULL
--  au lieu de tuer la section. `state_desc`, `trim_reason_desc` et
--  `transition_to_compressed_state_desc` portent les libellés ; `total_rows`
--  et `deleted_rows` portent les compteurs de la mesure du taux de suppression.
--
--  ZERO-KNOWLEDGE : aucune ligne de données, aucun texte de requête. On ne
--  lit que des compteurs et des libellés de trim reason (constantes système).
--
--  Le filtre `object_id <> 0` exclut l'index columnstore interne (delta store
--  global, object_id = 0) qui n'appartient à aucune table utilisateur.
-- =============================================================================

SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;

-- Sonde : la DMV column store n'existe pas avant SQL Server 2016.
IF OBJECT_ID('sys.dm_db_column_store_row_group_physical_stats') IS NULL
BEGIN
    SELECT N'{"_family":"columnstore","_present":false,"_reason":"DMV sys.dm_db_column_store_row_group_physical_stats absente (SQL Server < 2016)"}' AS sections;
END
ELSE
BEGIN
    -- Colonnes sondées (présence dans la version courante).
    DECLARE @has_deleted BIT =
        CASE WHEN EXISTS (SELECT 1 FROM sys.all_columns
                          WHERE object_id = OBJECT_ID('sys.dm_db_column_store_row_group_physical_stats')
                            AND name = N'deleted_rows') THEN 1 ELSE 0 END;
    DECLARE @has_trim_desc BIT =
        CASE WHEN EXISTS (SELECT 1 FROM sys.all_columns
                          WHERE object_id = OBJECT_ID('sys.dm_db_column_store_row_group_physical_stats')
                            AND name = N'trim_reason_desc') THEN 1 ELSE 0 END;
    DECLARE @has_trim_code BIT =
        CASE WHEN EXISTS (SELECT 1 FROM sys.all_columns
                          WHERE object_id = OBJECT_ID('sys.dm_db_column_store_row_group_physical_stats')
                            AND name = N'trim_reason') THEN 1 ELSE 0 END;
    DECLARE @has_trans_desc BIT =
        CASE WHEN EXISTS (SELECT 1 FROM sys.all_columns
                          WHERE object_id = OBJECT_ID('sys.dm_db_column_store_row_group_physical_stats')
                            AND name = N'transition_to_compressed_state_desc') THEN 1 ELSE 0 END;
    DECLARE @has_trans_code BIT =
        CASE WHEN EXISTS (SELECT 1 FROM sys.all_columns
                          WHERE object_id = OBJECT_ID('sys.dm_db_column_store_row_group_physical_stats')
                            AND name = N'transition_to_compressed_state') THEN 1 ELSE 0 END;

    DECLARE @sql NVARCHAR(MAX) = N'
      SELECT ISNULL((
        SELECT
            rg.object_id,
            rg.index_id,
            rg.partition_number,
            rg.row_group_id,
            rg.state_desc,
            rg.total_rows,
            ' + CASE WHEN @has_deleted = 1 THEN N'rg.deleted_rows' ELSE N'CAST(NULL AS BIGINT)' END + N' AS deleted_rows,
            ' + CASE WHEN @has_trim_code = 1 THEN N'rg.trim_reason' ELSE N'CAST(NULL AS INT)' END + N' AS trim_reason,
            ' + CASE WHEN @has_trim_desc = 1 THEN N'rg.trim_reason_desc' ELSE N'CAST(NULL AS NVARCHAR(60))' END + N' AS trim_reason_desc,
            ' + CASE WHEN @has_trans_code = 1 THEN N'rg.transition_to_compressed_state' ELSE N'CAST(NULL AS TINYINT)' END + N' AS transition_to_compressed_state,
            ' + CASE WHEN @has_trans_desc = 1 THEN N'rg.transition_to_compressed_state_desc' ELSE N'CAST(NULL AS NVARCHAR(60))' END + N' AS transition_to_compressed_state_desc,
            rg.size_in_bytes,
            rg.created_time
        FROM sys.dm_db_column_store_row_group_physical_stats AS rg
        WHERE rg.object_id <> 0
        ORDER BY rg.object_id, rg.index_id, rg.partition_number, rg.row_group_id
        FOR JSON PATH, INCLUDE_NULL_VALUES
      ), N''[]'') AS sections;';
    EXEC sys.sp_executesql @sql;
END
GO