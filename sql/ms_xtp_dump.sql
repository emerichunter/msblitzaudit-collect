-- =============================================================================
--  ms_xtp_dump.sql — index hash Hekaton (In-Memory OLTP) PAR BASE (SQL Server)
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Usage : exécuté avec la base courante ; sqlcmd -C -b -d <base>
--          -i ms_xtp_dump.sql -o <fichier>
--
--  Sortie : un seul JSON, tableau des index hash des tables mémoire-optimisées
--  (sys.dm_db_xtp_hash_index_stats). Tableau vide = aucune table mémoire-
--  optimisée indexée en hash dans cette base (mesure valide, PAS une absence).
--
--  Famille Hekaton : les tables mémoire-optimisées existent depuis SQL Server
--  2014 (12.x). Sur une version antérieure, `sys.dm_db_xtp_hash_index_stats`
--  n'existe pas : la section est déclarée absente (_present:false) par une
--  sonde OBJECT_ID, jamais citée en dur.
--
--  Lecture : total_bucket_count (buckets alloués), empty_bucket_count (buckets
--  vides), avg_chain_length / max_chain_length (longueur des chaînes de
--  collision). Une chaîne longue signale un BUCKET_COUNT sous-dimensionné.
--
--  ZERO-KNOWLEDGE : aucune ligne de données. On joint sys.hash_indexes +
--  sys.objects pour nommer la table et l'index sans exposer de données.
-- =============================================================================

SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;

IF OBJECT_ID('sys.dm_db_xtp_hash_index_stats') IS NULL
BEGIN
    SELECT N'{"_family":"xtp","_present":false,"_reason":"DMV sys.dm_db_xtp_hash_index_stats absente (SQL Server < 2014)"}' AS sections;
END
ELSE
BEGIN
    SELECT ISNULL((
        SELECT
            s.object_id,
            OBJECT_SCHEMA_NAME(s.object_id) + N'.' + OBJECT_NAME(s.object_id) AS table_name,
            i.name AS index_name,
            s.total_bucket_count,
            s.empty_bucket_count,
            s.avg_chain_length,
            s.max_chain_length
        FROM sys.dm_db_xtp_hash_index_stats AS s
        LEFT JOIN sys.hash_indexes AS hi
            ON hi.object_id = s.object_id
           AND hi.index_id = s.index_id
        LEFT JOIN sys.indexes AS i
            ON i.object_id = s.object_id
           AND i.index_id = s.index_id
        ORDER BY s.avg_chain_length DESC, s.max_chain_length DESC,
                 s.object_id, s.index_id
        FOR JSON PATH, INCLUDE_NULL_VALUES
    ), N'[]') AS sections;
END
GO