-- =============================================================================
--  seed-repl.sql — publication de réplication + backlog (L11.2)
--  Ligne msblitzaudit — marque « Audit Sec »
--
--  À exécuter APRÈS tests/mssql/seed-ALL.sql, sur une NOUVELLE connexion
--  sqlcmd. Raison : sp_replicationdboption (option publish activée dans
--  seed-ALL.sql) n'est pas visible par sp_addpublication dans la MÊME session
--  sqlcmd (métadonnées de réplication mises en cache par session). Un second
--  appel sqlcmd ouvre une connexion neuve et voit l'option.
--
--  Usage (via le pilote) :
--    bash drivers/ms-driver.sh runfile msag1 tests/mssql/seed-repl.sql blitz_repl_db
--
--  Idempotence : la présence de la publication est testée dans les métadonnées
--  de la base de distribution (distribution.dbo.MSpublications), disponibles
--  dès que le distributeur est installé (contrairement aux vues syspublications
--  de la base publiée, créées par sp_addpublication lui-même).
--
--  Faiblesses plantées :
--    [REPL-02] publication blitz_pub : immediate_sync = 1 ET allow_anonymous = 1.
--    [REPL-01] backlog : > 10000 commandes non livrées dans
--              distribution.dbo.MSdistribution_status.UndelivCmdsInDistDB.
-- =============================================================================
SET NOCOUNT ON;
GO

-- [REPL-02] publication immediate_sync=1 + allow_anonymous=1.
IF NOT EXISTS (
    SELECT 1 FROM distribution.dbo.MSpublications
    WHERE publication = N'blitz_pub' AND publisher_db = N'blitz_repl_db'
)
BEGIN
    EXEC sp_addpublication @publication = N'blitz_pub', @status = N'active',
        @allow_push = N'true', @allow_pull = N'true', @independent_agent = N'true',
        @immediate_sync = N'true', @allow_anonymous = N'true',
        @repl_freq = N'continuous', @sync_method = N'concurrent';
END
GO
IF NOT EXISTS (
    SELECT 1 FROM distribution.dbo.MSarticles a
    JOIN distribution.dbo.MSpublications p ON p.publication_id = a.publication_id
    WHERE p.publication = N'blitz_pub' AND a.article = N'repl_t'
)
BEGIN
    EXEC sp_addarticle @publication = N'blitz_pub', @article = N'repl_t',
        @source_object = N'repl_t', @type = N'logbased',
        @schema_option = 0x000000000803509F;
END
GO
IF NOT EXISTS (
    SELECT 1 FROM distribution.dbo.MSsubscriptions s
    JOIN distribution.dbo.MSpublications p ON p.publication_id = s.publication_id
    WHERE p.publication = N'blitz_pub'
)
BEGIN
    EXEC sp_addsubscription @publication = N'blitz_pub', @subscriber = @@SERVERNAME,
        @destination_db = N'blitz_repl_db', @subscription_type = N'push',
        @sync_type = N'automatic', @article = N'all', @update_mode = N'read only';
END
GO

-- [REPL-01] backlog : écritures après la publication, sans laisser le
-- Distribution Agent livrer. > 10000 commandes : au-delà du seuil de REPL-01.
-- Idempotent : n'insère que si la table est encore petite.
IF (SELECT COUNT(*) FROM dbo.repl_t) < 11000
BEGIN
    INSERT INTO dbo.repl_t (id, payload)
    SELECT TOP (12000) 1000 + ROW_NUMBER() OVER (ORDER BY (SELECT 1)),
           REPLICATE(N'y', 180)
    FROM sys.all_columns;
END
GO

PRINT 'seed-repl.sql terminé — publication blitz_pub + backlog > 10000 commandes';
GO
