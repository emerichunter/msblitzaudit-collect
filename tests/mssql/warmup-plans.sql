-- Warmup des plans (L8) pour la collecte L11.2 sur l'instance AG.
-- Ré-exécute les requêtes de la section 11 du seed pour repeupler le cache de
-- plans juste avant la collecte (les plans ont pu être évincés depuis le seed).
SET NOCOUNT ON;
GO
USE blitz_plan_db;
GO
DECLARE @c INT = 7;
WHILE @c < 32
BEGIN
    EXEC sp_executesql N'SELECT order_id, customer_id, amount, status, pad FROM dbo.big_orders WITH (INDEX(ix_big_orders_customer), FORCESEEK) WHERE customer_id = @c;',
         N'@c int', @c = @c;
    SET @c = @c + 5;
END
EXEC sp_executesql N'SELECT id, payload FROM dbo.stats_gap WITH (INDEX(ix_stats_gap_bucket), FORCESEEK) WHERE bucket = @b;',
     N'@b int', @b = 1;
EXEC sp_executesql N'SELECT id, payload FROM dbo.conv_test WHERE code = @n;',
     N'@n int', @n = 12345;
SELECT id, payload FROM dbo.skew_table WHERE grp = 42;
SELECT id, payload FROM dbo.spill_src
ORDER BY CHECKSUM(payload), id
OPTION (MAXDOP 1, MAX_GRANT_PERCENT = 1);
GO
USE master;
GO
