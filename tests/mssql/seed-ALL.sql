-- =============================================================================
--  tests/mssql/seed-ALL.sql — serveur « volontairement mauvais »
--  Lignes msblitzaudit — marque « Audit Sec »
--
--  Plante UNE faiblesse par famille des §4/§5 du plan MSBLITZ.
--  IDEMPOTENT : peut être exécuté plusieurs fois sur le même serveur.
--
--  Exécuter en sa (Developer Edition / conteneur de test).
--  NE JAMAIS exécuter sur une instance de production.
-- =============================================================================

USE master;
GO

-- =============================================================================
-- SECTION 1 : CONFIGURATION INSTANCE — anti-patterns globaux
-- =============================================================================

-- [SEC-01] sa activé et non renommé
ALTER LOGIN sa ENABLE;
GO

-- [SEC-02] xp_cmdshell activé (si la plateforme le supporte)
-- SQL Server sous Linux refuse cette option (Msg 15392) : on tolère l'échec
-- pour que le seed reste réexécutable ; le contrôle SEC-02 est alors NA.
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
GO
BEGIN TRY
    EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
END TRY
BEGIN CATCH
    PRINT 'xp_cmdshell non supporté sur cette plateforme (SQL Server Linux) — SEC-02 NA';
END CATCH
GO

-- [PERF-01] MAXDOP = 0 (défaut jamais touché → parallélisme non maîtrisé)
EXEC sp_configure 'max degree of parallelism', 0; RECONFIGURE;
GO

-- [PERF-02] cost threshold for parallelism = 5 (défaut → parallélisme trivial)
EXEC sp_configure 'cost threshold for parallelism', 5; RECONFIGURE;
GO

-- [PERF-03] optimize for ad hoc workloads = 0 (défaut → cache pollué de plans singleton)
EXEC sp_configure 'optimize for ad hoc workloads', 0; RECONFIGURE;
GO

-- [SEC-03] cross db ownership chaining activé globalement
EXEC sp_configure 'cross db ownership chaining', 1; RECONFIGURE;
GO

-- =============================================================================
-- SECTION 2 : BASE DE TEST « blitz_bad_db »
-- =============================================================================

IF DB_ID('blitz_bad_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_bad_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_bad_db;
END
GO

CREATE DATABASE blitz_bad_db;
GO

-- [STAB-01] Mode de récupération SIMPLE sans sauvegarde → PITR impossible
ALTER DATABASE blitz_bad_db SET RECOVERY SIMPLE;
GO

-- [PERF-04] AUTO_SHRINK ON → re-fragmentation immédiate
ALTER DATABASE blitz_bad_db SET AUTO_SHRINK ON;
GO

-- [SEC-04] TRUSTWORTHY ON → chemin d'escalade de privilèges
ALTER DATABASE blitz_bad_db SET TRUSTWORTHY ON;
GO

-- [STAB-02] page_verify = NONE → corruption non détectable
ALTER DATABASE blitz_bad_db SET PAGE_VERIFY NONE;
GO

-- [PERF-05] AUTO_CLOSE ON → latence à chaque connexion
ALTER DATABASE blitz_bad_db SET AUTO_CLOSE ON;
GO

USE blitz_bad_db;
GO

-- =============================================================================
-- SECTION 3 : OBJETS — anti-patterns de schéma
-- =============================================================================

-- [PERF-06] Table HEAP sans PK (pas d'index clustered)
IF OBJECT_ID('dbo.heap_no_pk') IS NOT NULL DROP TABLE dbo.heap_no_pk;
CREATE TABLE dbo.heap_no_pk (
    id      INT,
    payload NVARCHAR(255)
);
GO

-- Insérer quelques lignes pour que les stats ne soient pas vides
INSERT INTO dbo.heap_no_pk SELECT TOP 1000 ROW_NUMBER() OVER (ORDER BY (SELECT NULL)), N'valeur_test'
FROM sys.all_columns;
GO

-- [PERF-07] GUID clustered → fragmentation massive sur insert
IF OBJECT_ID('dbo.guid_clustered') IS NOT NULL DROP TABLE dbo.guid_clustered;
CREATE TABLE dbo.guid_clustered (
    id      UNIQUEIDENTIFIER NOT NULL DEFAULT NEWID(),   -- NEWID() = GUID aléatoire, pire cas
    payload NVARCHAR(255),
    CONSTRAINT pk_guid_clustered PRIMARY KEY CLUSTERED (id)
);
GO

INSERT INTO dbo.guid_clustered (payload) SELECT TOP 500 N'fragmentation_test'
FROM sys.all_columns;
GO

-- [PERF-09] UDF scalaire T-SQL (exécution ligne-à-ligne, pré-SQL 2019 inlining)
IF OBJECT_ID('dbo.fn_scalar_bad') IS NOT NULL DROP FUNCTION dbo.fn_scalar_bad;
GO
CREATE FUNCTION dbo.fn_scalar_bad (@val INT)
RETURNS INT
AS
BEGIN
    RETURN @val * 2;
END
GO

-- [PERF-10] Index redondant (doublon de préfixe)
IF OBJECT_ID('dbo.table_redundant_idx') IS NOT NULL DROP TABLE dbo.table_redundant_idx;
CREATE TABLE dbo.table_redundant_idx (
    id    INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    col_a INT,
    col_b INT,
    col_c INT
);
GO

CREATE NONCLUSTERED INDEX ix_a      ON dbo.table_redundant_idx (col_a);
CREATE NONCLUSTERED INDEX ix_a_b    ON dbo.table_redundant_idx (col_a, col_b);  -- ix_a est redondant
CREATE NONCLUSTERED INDEX ix_a_b_c  ON dbo.table_redundant_idx (col_a, col_b, col_c);
GO

USE master;
GO

-- =============================================================================
-- SECTION 4 : TEMPDB — mono-fichier (si SQL Server tourne avec 1 seul fichier)
-- =============================================================================
-- Note : on ne peut pas réduire le nombre de fichiers tempdb, mais on peut
-- constater l'état. Le seed documente l'anti-pattern via la requête de vérification.
-- Le conteneur de test démarre avec 1 fichier (défaut) : c'est le cas à tester.

-- [PERF-11] Autogrowth en % sur une base (via master_files indirect)
-- On crée une base avec autogrowth en %
IF DB_ID('blitz_pct_growth') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_pct_growth SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_pct_growth;
END
GO
CREATE DATABASE blitz_pct_growth;
GO
-- Modifier le fichier de données pour autogrowth en %
ALTER DATABASE blitz_pct_growth
    MODIFY FILE (NAME = blitz_pct_growth, FILEGROWTH = 10%);
GO

-- [PERF-08] Index non clustered jamais lu (write-only)
-- Mesuré : blitz_bad_db a AUTO_CLOSE ON (PERF-05), qui ferme la base et remet
-- à zéro sys.dm_db_index_usage_stats entre la fin du seed et la collecte.
-- On place donc la sonde write-only dans blitz_pct_growth (AUTO_CLOSE OFF),
-- où les écritures restent observables. Il faut toucher la colonne indexée
-- col_a : mettre à jour col_b (non indexée) n'incrémente PAS ix_never_read.
USE blitz_pct_growth;
GO
IF OBJECT_ID('dbo.table_with_unused_idx') IS NOT NULL DROP TABLE dbo.table_with_unused_idx;
CREATE TABLE dbo.table_with_unused_idx (
    id      INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    col_a   NVARCHAR(100),
    col_b   INT
);
GO

CREATE NONCLUSTERED INDEX ix_never_read ON dbo.table_with_unused_idx (col_a);
GO

INSERT INTO dbo.table_with_unused_idx (col_a, col_b) SELECT TOP 200 N'unused', 0
FROM sys.all_columns;
GO

DECLARE @i INT = 0;
WHILE @i < 50
BEGIN
    UPDATE dbo.table_with_unused_idx SET col_a = LEFT(col_a + N'x', 100);
    SET @i = @i + 1;
END
GO
USE master;
GO

-- =============================================================================
-- SECTION 5 : LINKED SERVER factice
-- =============================================================================

-- [SEC-05] Linked server avec login mappé (surface d'attaque RPC)
-- Section indépendante : tout échec est capturé, aucune section suivante n'est
-- coupée. Loopback réel vers la même instance ; le mapping de login suffit à
-- faire apparaître has_login_mapping=1 dans sys.linked_logins.
IF EXISTS (SELECT 1 FROM sys.servers WHERE name = 'blitz_bad_linked_srv')
    EXEC sp_dropserver 'blitz_bad_linked_srv', 'droplogins';
GO

DECLARE @linked_created BIT = 0;
-- Provider SQL Server réellement disponible selon la version :
--   SQL 2019+ : MSOLEDBSQL ; SQL 2017 Linux : SQLNCLI (sqlncli11.dll).
DECLARE @provider SYSNAME =
    CASE WHEN CAST(SERVERPROPERTY('ProductMajorVersion') AS INT) >= 15
         THEN N'MSOLEDBSQL'
         ELSE N'SQLNCLI' END;

IF @provider IS NOT NULL
BEGIN
    BEGIN TRY
        EXEC sp_addlinkedserver
            @server     = N'blitz_bad_linked_srv',
            @srvproduct = N'',
            @provider   = @provider,
            @datasrc    = N'127.0.0.1';
    END TRY
    BEGIN CATCH
        PRINT 'sp_addlinkedserver (' + @provider + ') ignoré : ' + ERROR_MESSAGE();
    END CATCH
    IF EXISTS (SELECT 1 FROM sys.servers WHERE name = 'blitz_bad_linked_srv')
        SET @linked_created = 1;
END

-- Repli explicite si le provider préféré n'a rien créé (édition/version).
IF @linked_created = 0 AND @provider <> N'SQLNCLI'
BEGIN
    BEGIN TRY
        EXEC sp_addlinkedserver
            @server     = N'blitz_bad_linked_srv',
            @srvproduct = N'',
            @provider   = N'SQLNCLI',
            @datasrc    = N'127.0.0.1';
    END TRY
    BEGIN CATCH
        PRINT 'sp_addlinkedserver (SQLNCLI) ignoré : ' + ERROR_MESSAGE();
    END CATCH
    IF EXISTS (SELECT 1 FROM sys.servers WHERE name = 'blitz_bad_linked_srv')
        SET @linked_created = 1;
END

IF @linked_created = 1
BEGIN
    BEGIN TRY
        EXEC sp_addlinkedsrvlogin
            @rmtsrvname  = N'blitz_bad_linked_srv',
            @useself     = N'FALSE',
            @locallogin  = NULL,
            @rmtuser     = N'sa',
            @rmtpassword = N'FakeP@ss';  -- mot de passe factice, instance inexistante
        EXEC sp_serveroption 'blitz_bad_linked_srv', 'rpc out', 'true';
    END TRY
    BEGIN CATCH
        PRINT 'mapping linked server ignoré : ' + ERROR_MESSAGE();
    END CATCH
END
ELSE
BEGIN
    PRINT 'aucun provider SQL Server disponible — linked server ignoré (SEC-05 non planté)';
END
GO

-- =============================================================================
-- SECTION 6 : POLITIQUE DE MOT DE PASSE — login SQL sans CHECK_POLICY
-- =============================================================================

IF EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = 'blitz_weak_login')
    DROP LOGIN blitz_weak_login;
GO

CREATE LOGIN blitz_weak_login
    WITH PASSWORD = 'weak',
         CHECK_POLICY  = OFF,
         CHECK_EXPIRATION = OFF;
GO

-- =============================================================================
-- SECTION 7 : ABSENCE D'AUDIT
-- =============================================================================
-- Aucune session d'audit n'est créée → sys.server_audits est vide.
-- (C'est l'état par défaut d'un conteneur neuf — le seed ne fait rien ici,
--  la détection doit constater l'absence.)

-- =============================================================================
-- SECTION 8 : Query Store désactivé sur blitz_bad_db
-- =============================================================================
-- blitz_bad_db est en SQL SIMPLE / 2022 : Query Store peut être désactivé
USE blitz_bad_db;
GO
IF EXISTS (SELECT 1 FROM sys.objects WHERE name = 'database_query_store_options')
BEGIN
    ALTER DATABASE blitz_bad_db SET QUERY_STORE = OFF;
END
GO

USE master;
GO

-- =============================================================================
-- SECTION 9 : JOB SQL SERVER AGENT EN ÉCHEC
-- =============================================================================
-- [AGENT-01] Job Agent dont le dernier run (step_id=0) est en échec.
-- sp_add_job fonctionne même Agent arrêté ; l'historique est inséré
-- explicitement dans msdb.dbo.sysjobhistory pour que last_run_outcome=0
-- soit mesuré sans dépendre de l'exécution réelle du job.
-- Chaque étape est indépendante : un échec est capturé, la suite du seed
-- n'est pas coupée.
USE msdb;
GO

IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = N'blitz_failing_job')
    EXEC msdb.dbo.sp_delete_job @job_name = N'blitz_failing_job',
                                @delete_unused_schedule = 1;
GO

BEGIN TRY
    EXEC msdb.dbo.sp_add_job
        @job_name         = N'blitz_failing_job',
        @enabled          = 1,
        @description      = N'Job de test seed L4 : dernier run en echec',
        @owner_login_name = N'sa';
    EXEC msdb.dbo.sp_add_jobstep
        @job_name      = N'blitz_failing_job',
        @step_id       = 1,
        @step_name     = N'step_noop',
        @subsystem     = N'TSQL',
        @command       = N'SELECT 1',
        @database_name = N'master';
    EXEC msdb.dbo.sp_add_jobserver
        @job_name    = N'blitz_failing_job',
        @server_name = N'(local)';
END TRY
BEGIN CATCH
    PRINT 'creation job Agent ignoree : ' + ERROR_MESSAGE();
END CATCH
GO

DECLARE @blitz_job_id UNIQUEIDENTIFIER =
    (SELECT job_id FROM msdb.dbo.sysjobs WHERE name = N'blitz_failing_job');
IF @blitz_job_id IS NOT NULL
BEGIN
    BEGIN TRY
        INSERT INTO msdb.dbo.sysjobhistory
            (job_id, step_id, step_name, sql_message_id, sql_severity, message,
             run_status, run_date, run_time, run_duration,
             operator_id_emailed, operator_id_netsent, operator_id_paged,
             retries_attempted, server)
        VALUES
            (@blitz_job_id, 0, N'(Job outcome)', 0, 0,
             N'echec simule par seed-ALL.sql', 0, 20260101, 0, 0,
             0, 0, 0, 0, CAST(SERVERPROPERTY('ServerName') AS NVARCHAR(128)));
    END TRY
    BEGIN CATCH
        PRINT 'historique job Agent ignore : ' + ERROR_MESSAGE();
    END CATCH
END
GO

USE master;
GO

-- =============================================================================
-- SECTION 10 : FAMILLES SANS PLANTAGE DÉDIÉ (mesure documentée)
-- =============================================================================
-- [WAIT-01/WAIT-02] Le seed ne force pas d'attente artificielle : les attentes
--   dominantes du conteneur restent le bruit de fond (SOS_WORK_DISPATCHER,
--   BROKER_*, QDS_*, etc.). La détection d'une attente massive est prouvée
--   hors ligne sur un bundle corrompu (gate 5).
-- [MEM-01] Le seed ne force pas d'allocation mémoire : les clerks mesurés
--   restent dans les seuils documentés (SOSNODE < 50 % hors buffer pool).
--   Un clerk anormal est prouvé sur bundle corrompu (gate 5).
-- [STAB-03] blitz_bad_db et blitz_pct_growth restent sans sauvegarde complète :
--   le contrôle doit signaler l'absence de sauvegarde récente.
-- [STAB-04] Aucune page suspecte n'est insérée dans msdb.dbo.suspect_pages :
--   la famille vide `[]` est une mesure (aucune page suspecte) → PASS ;
--   l'échec est prouvé sur bundle corrompu (gate 5).

-- =============================================================================
-- SECTION 11 : PLANS ET HISTOGRAMMES — anti-patterns de plan (L8)
-- =============================================================================
-- [PLAN-01] key lookup forcé sur une grosse table (big_orders, 100 000 lignes)
-- [PLAN-02] spill tempdb (tri de 120 000 lignes, MAX_GRANT_PERCENT = 1)
-- [PLAN-03] conversion implicite (conv_test.code VARCHAR comparé à un INT)
-- [PLAN-04] écart estimation/réel (stats_gap : 10 000 lignes puis +60 000)
-- [STAT-01] histogramme très dissymétrique (skew_table.grp=42 sur 27 000/30 000)
-- [STAT-02] statistiques périmées (st_stats_gap_bucket NORECOMPUTE, 60 000 modifs)
-- La base blitz_plan_db est recréée à chaque exécution (idempotent).
SET NOCOUNT ON;
GO
IF DB_ID('blitz_plan_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_plan_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_plan_db;
END
GO
CREATE DATABASE blitz_plan_db;
GO
ALTER DATABASE blitz_plan_db SET RECOVERY SIMPLE;
GO
ALTER DATABASE blitz_plan_db SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);
GO
USE blitz_plan_db;
GO
SET NOCOUNT ON;

-- 1) grande table : key lookup + volume
IF OBJECT_ID('dbo.big_orders') IS NOT NULL DROP TABLE dbo.big_orders;
CREATE TABLE dbo.big_orders (
    order_id    INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    customer_id INT NOT NULL,
    amount      INT NOT NULL,
    status      TINYINT NOT NULL,
    pad         CHAR(120) NOT NULL DEFAULT 'x'
);
CREATE INDEX ix_big_orders_customer ON dbo.big_orders(customer_id);
GO
;WITH n AS (
    SELECT TOP (100000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.big_orders (customer_id, amount, status, pad)
SELECT r % 50, r % 1000, r % 4, 'x' FROM n;
GO

-- 2) table a stats perimees (NORECOMPUTE) : ecart estimation/reel + key lookup
IF OBJECT_ID('dbo.stats_gap') IS NOT NULL DROP TABLE dbo.stats_gap;
CREATE TABLE dbo.stats_gap (
    id      INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    bucket  INT NOT NULL,
    payload CHAR(120) NOT NULL DEFAULT 'y'
);
CREATE INDEX ix_stats_gap_bucket ON dbo.stats_gap(bucket);
GO
;WITH n AS (
    SELECT TOP (10000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.stats_gap (bucket, payload) SELECT (r % 100) + 1, 'y' FROM n;
GO
CREATE STATISTICS st_stats_gap_bucket ON dbo.stats_gap(bucket) WITH NORECOMPUTE;
GO
;WITH n AS (
    SELECT TOP (60000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.stats_gap (bucket, payload) SELECT 1, 'y' FROM n;
GO

-- 3) conversion implicite : varchar compare a un int
IF OBJECT_ID('dbo.conv_test') IS NOT NULL DROP TABLE dbo.conv_test;
CREATE TABLE dbo.conv_test (
    id      INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    code    VARCHAR(20) NOT NULL,
    payload CHAR(80) NOT NULL DEFAULT 'z'
);
CREATE INDEX ix_conv_code ON dbo.conv_test(code);
GO
;WITH n AS (
    SELECT TOP (20000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.conv_test (code, payload) SELECT CAST(r + 1000 AS varchar(20)), 'z' FROM n;
GO

-- 4) histogramme tres dissymetrique
IF OBJECT_ID('dbo.skew_table') IS NOT NULL DROP TABLE dbo.skew_table;
CREATE TABLE dbo.skew_table (
    id      INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    grp     INT NOT NULL,
    payload CHAR(60) NOT NULL DEFAULT 'w'
);
GO
;WITH n AS (
    SELECT TOP (30000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.skew_table (grp, payload)
SELECT CASE WHEN r <= 27000 THEN 42 ELSE (r % 100) + 1000 END, 'w' FROM n;
GO
CREATE STATISTICS st_skew_grp ON dbo.skew_table(grp);
GO

-- 5) table pour debordement tempdb (tri large avec grant minimal)
IF OBJECT_ID('dbo.spill_src') IS NOT NULL DROP TABLE dbo.spill_src;
CREATE TABLE dbo.spill_src (
    id      INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    payload CHAR(200) NOT NULL DEFAULT 's'
);
GO
;WITH n AS (
    SELECT TOP (120000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.spill_src (payload) SELECT 's' + CAST(r AS varchar(10)) FROM n;
GO

-- =============================================================================
-- Charge : peuple le plan cache et Query Store avec des plans mesurables
-- =============================================================================
-- Key lookup + gros volume (50 clients, ~2000 lignes chacun)
DECLARE @c INT;
SET @c = 7;
WHILE @c < 32
BEGIN
    EXEC sp_executesql N'SELECT order_id, customer_id, amount, status, pad FROM dbo.big_orders WITH (INDEX(ix_big_orders_customer), FORCESEEK) WHERE customer_id = @c;',
         N'@c int', @c = @c;
    SET @c = @c + 5;
END
GO

-- Ecart estimation/reel + key lookup sur 60000 lignes reelles estimees a ~100
EXEC sp_executesql N'SELECT id, payload FROM dbo.stats_gap WITH (INDEX(ix_stats_gap_bucket), FORCESEEK) WHERE bucket = @b;',
     N'@b int', @b = 1;
GO

-- Conversion implicite (code varchar compare a un int)
EXEC sp_executesql N'SELECT id, payload FROM dbo.conv_test WHERE code = @n;',
     N'@n int', @n = 12345;
GO

-- Acces histogramme skew (plan simple)
SELECT id, payload FROM dbo.skew_table WHERE grp = 42;
GO

-- Debordement tempdb : tri de 120000 lignes avec grant plafonne a 1 %
SELECT id, payload FROM dbo.spill_src
ORDER BY CHECKSUM(payload), id
OPTION (MAXDOP 1, MAX_GRANT_PERCENT = 1);
GO

-- Requete sentinelle (litteral) : doit disparaitre du XML sanitise
SELECT COUNT(*) AS sentinel_count FROM dbo.big_orders WHERE pad = N'SENTINEL_PLANXML_DO_NOT_LEAK_9f3c';
GO

-- Requete sentinelle L10 (litteral + nombre) : aucune trace ne doit rester dans
-- le bundle. query_text_normalized doit montrer « ? » a la place du litteral
-- 'BLITZ-SECRET-987654' et du nombre 987654321 (zero-knowledge).
SELECT COUNT(*) AS sentinel_count_l10
FROM dbo.big_orders
WHERE pad = N'BLITZ-SECRET-987654' AND amount = 987654321 AND customer_id = 987654321;
GO

-- Relit les stats perimees pour figer le plan avant collecte
EXEC sp_executesql N'SELECT id, payload FROM dbo.stats_gap WITH (INDEX(ix_stats_gap_bucket), FORCESEEK) WHERE bucket = @b;',
     N'@b int', @b = 1;
GO

-- Rechauffe finale : le plan spill doit être le plus récent du cache (LRU)
SELECT id, payload FROM dbo.spill_src
ORDER BY CHECKSUM(payload), id
OPTION (MAXDOP 1, MAX_GRANT_PERCENT = 1);
GO

USE master;
GO

-- =============================================================================
-- SECTION 12 : ADR / PVS / CDC / VLF (L11.1)
-- =============================================================================
-- [ADR-01] base ADR (Accelerated Database Recovery) + activité PVS mesurable
-- [ADR-03] base avec CDC ET ADR activés simultanément (conflit de maintenance)
-- [ADR-04] base avec un nombre de VLF très élevé (grossissements répétés 1 Mo)
-- Le PVS (persistent version store) est alimenté par des transactions versionnées
-- sous ADR ; le cleaner est observé mais son blocage est prouvé hors ligne (gate 5).
SET NOCOUNT ON;
GO

-- [ADR-01] base ADR avec données remuées (versions hors ligne mesurables)
IF DB_ID('blitz_adr_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_adr_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_adr_db;
END
GO
CREATE DATABASE blitz_adr_db;
GO
ALTER DATABASE blitz_adr_db SET RECOVERY FULL;
GO
ALTER DATABASE blitz_adr_db SET ACCELERATED_DATABASE_RECOVERY = ON;
GO
USE blitz_adr_db;
GO
IF OBJECT_ID('dbo.adr_pvs_tab') IS NOT NULL DROP TABLE dbo.adr_pvs_tab;
CREATE TABLE dbo.adr_pvs_tab (
    id      INT IDENTITY(1,1) PRIMARY KEY CLUSTERED,
    payload CHAR(200) NOT NULL DEFAULT 'x'
);
GO
INSERT INTO dbo.adr_pvs_tab (payload)
SELECT TOP (2000) 'x' FROM sys.all_columns;
GO
-- Écritures versionnées : accumulent des versions hors ligne dans le PVS.
DECLARE @i INT = 0;
WHILE @i < 200
BEGIN
    UPDATE dbo.adr_pvs_tab SET payload = CAST(@i AS char(10));
    SET @i = @i + 1;
END
GO
USE master;
GO

-- [ADR-03] CDC + ADR sur la même base (coexistence à qualifier)
IF DB_ID('blitz_cdc_adr_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_cdc_adr_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_cdc_adr_db;
END
GO
CREATE DATABASE blitz_cdc_adr_db;
GO
ALTER DATABASE blitz_cdc_adr_db SET ACCELERATED_DATABASE_RECOVERY = ON;
GO
-- sp_cdc_enable_db doit s'exécuter DANS la base cible.
BEGIN TRY
    EXEC sys.sp_executesql N'USE blitz_cdc_adr_db; EXEC sys.sp_cdc_enable_db;';
END TRY
BEGIN CATCH
    PRINT 'sp_cdc_enable_db (blitz_cdc_adr_db) ignoré : ' + ERROR_MESSAGE();
END CATCH
GO

-- [CDC sans ADR] base CDC de référence (is_cdc_enabled=1, ADR=0)
IF DB_ID('blitz_cdc_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_cdc_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_cdc_db;
END
GO
CREATE DATABASE blitz_cdc_db;
GO
BEGIN TRY
    EXEC sys.sp_executesql N'USE blitz_cdc_db; EXEC sys.sp_cdc_enable_db;';
END TRY
BEGIN CATCH
    PRINT 'sp_cdc_enable_db (blitz_cdc_db) ignoré : ' + ERROR_MESSAGE();
END CATCH
GO
USE master;
GO

-- [ADR-04] base à nombre de VLF très élevé (grossissements 1 Mo répétés)
-- Le log grandit par petits incréments : chaque grossissement crée un VLF.
IF DB_ID('blitz_vlf_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_vlf_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_vlf_db;
END
GO
CREATE DATABASE blitz_vlf_db;
GO
USE blitz_vlf_db;
GO
DECLARE @vlf_i INT = 0, @vlf_sz INT = 8, @vlf_sql NVARCHAR(200);
WHILE @vlf_i < 130
BEGIN
    SET @vlf_sz = @vlf_sz + 1;
    SET @vlf_sql = N'ALTER DATABASE blitz_vlf_db MODIFY FILE (NAME=''blitz_vlf_db_log'', SIZE='
                 + CAST(@vlf_sz AS nvarchar(10)) + N'MB)';
    EXEC(@vlf_sql);
    SET @vlf_i = @vlf_i + 1;
END
GO
USE master;
GO

-- =============================================================================
-- SECTION 13 : RÉPLICATION (L11.2)
-- =============================================================================
-- [REPL-01] backlog de commandes non livrées (UndelivCmdsInDistDB) dans la
--           base de distribution : publication + abonnement self, écritures
--           après la création de la publication sans distribution agent actif.
-- [REPL-02] publication en immediate_sync=1 ET allow_anonymous=1 (synthèse
--           initiale immédiate + abonnés anonymes : surface de sécurité).
-- La réplication transactionnelle est configurable dans le conteneur Linux :
-- le distributeur, la base distribution et les tables MSdistribution_* sont
-- créés par sp_adddistributiondb. Le répertoire de travail du distributeur
-- doit exister et être accessible à l'utilisateur mssql (le collecteur ne le
-- crée pas : c'est un prérequis d'installation côté serveur).
SET NOCOUNT ON;
GO

-- Réinitialisation complète de la réplication (idempotence) : on désinstalle le
-- distributeur s'il existe, puis on reconstruit. C'est plus simple et plus sûr
-- que de tenter de re-câbler une topologie partielle (publish=true échoue sur un
-- distributeur laissé dans un état intermédiaire).
BEGIN TRY
    IF EXISTS (SELECT 1 FROM sys.databases WHERE name = N'distribution')
        EXEC sp_dropdistributor @no_checks = 1, @ignore_distributor = 1;
END TRY
BEGIN CATCH
    PRINT 'sp_dropdistributor ignoré : ' + ERROR_MESSAGE();
END CATCH
GO
-- Supprime la base de distribution résiduelle si sp_dropdistributor l'a laissée.
IF DB_ID('distribution') IS NOT NULL
BEGIN
    ALTER DATABASE distribution SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE distribution;
END
GO

-- Répertoire de travail du distributeur (prérequis d'installation).
-- (Créé hors SQL par le harnais : voir tests/mssql/run-findings-tests.sh.)
GO

-- [REPL-01] base publiée + article + abonnement self (push).
IF DB_ID('blitz_repl_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_repl_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_repl_db;
END
GO
CREATE DATABASE blitz_repl_db;
GO
ALTER DATABASE blitz_repl_db SET RECOVERY FULL;
GO
USE blitz_repl_db;
GO
IF OBJECT_ID('dbo.repl_t') IS NOT NULL DROP TABLE dbo.repl_t;
CREATE TABLE dbo.repl_t (
    id      INT PRIMARY KEY,
    payload NVARCHAR(200) NOT NULL DEFAULT N'x'
);
GO
INSERT INTO dbo.repl_t (id, payload)
SELECT TOP (10) ROW_NUMBER() OVER (ORDER BY (SELECT 1)), REPLICATE(N'x', 150)
FROM sys.all_columns;
GO
USE master;
GO

-- Distributeur + base de distribution (idempotents).
BEGIN TRY
    EXEC sp_adddistributor @distributor = @@SERVERNAME;
END TRY
BEGIN CATCH
    PRINT 'sp_adddistributor ignoré : ' + ERROR_MESSAGE();
END CATCH
GO
BEGIN TRY
    EXEC sp_adddistributiondb @database = N'distribution',
        @data_folder = N'/var/opt/mssql/data',
        @log_folder = N'/var/opt/mssql/data',
        @security_mode = 1;
END TRY
BEGIN CATCH
    PRINT 'sp_adddistributiondb ignoré : ' + ERROR_MESSAGE();
END CATCH
GO
BEGIN TRY
    EXEC sp_adddistpublisher @publisher = @@SERVERNAME,
        @distribution_db = N'distribution', @security_mode = 1,
        @working_directory = N'/var/opt/mssql/ReplData';
END TRY
BEGIN CATCH
    PRINT 'sp_adddistpublisher ignoré : ' + ERROR_MESSAGE();
END CATCH
GO
BEGIN TRY
    EXEC sp_replicationdboption @dbname = N'blitz_repl_db',
        @optname = N'publish', @value = N'true';
END TRY
BEGIN CATCH
    PRINT 'sp_replicationdboption ignoré : ' + ERROR_MESSAGE();
END CATCH
GO

-- [REPL-02] la publication (immediate_sync=1 + allow_anonymous=1) et le backlog
-- sont créés par tests/mssql/seed-repl.sql, exécuté APRÈS ce fichier sur une
-- NOUVELLE connexion : sp_replicationdboption n'est pas visible par
-- sp_addpublication dans la même session sqlcmd (métadonnées en cache).
GO

-- =============================================================================
-- SECTION 14 : COLUMNSTORE, HEKATON, SCHEDULERS (L11.3)
-- =============================================================================
-- [CS-01] segments Columnstore avec suppressions : base blitz_cs_db, table
--         mémoire en columnstore en cluster, puis DELETE de 30 % des lignes
--         (les row groups COMPRESSED gardent total_rows / deleted_rows).
-- [CS-02] trim reason anormal : second row group compacté marqué comme résiduel
--         (RESIDUAL_ROW_GROUP via BULKLOAD forcé) — qualifie la polarité du
--         trim_reason_desc et la mesure du taux de suppression.
-- [XTP-01] index hash Hekaton mal dimensionné : table mémoire-optimisée avec
--          BUCKET_COUNT = 16 pour 5 000 lignes (chaînes de collision très
--          longues : avg_chain_length >> 20, max_chain_length >> 20).
-- Charge de requêtes pour peupler plans/Query Store et occuper les schedulers.
-- La base blitz_cs_db est recréée à chaque exécution (idempotent).
SET NOCOUNT ON;
GO

-- [CS-01] / [CS-02] base Columnstore avec row groups + suppressions
IF DB_ID('blitz_cs_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_cs_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_cs_db;
END
GO
CREATE DATABASE blitz_cs_db;
GO
ALTER DATABASE blitz_cs_db SET RECOVERY SIMPLE;
GO
ALTER DATABASE blitz_cs_db SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);
GO
USE blitz_cs_db;
GO

-- Table columnstore (index columnstore en CLUSTER, max 1 048 576 lignes par
-- row group). 200 000 lignes → un unique row group COMPRESSED.
IF OBJECT_ID('dbo.cs_fact') IS NOT NULL DROP TABLE dbo.cs_fact;
CREATE TABLE dbo.cs_fact (
    id      INT      NOT NULL,
    sku     INT      NOT NULL,
    amount  INT      NOT NULL,
    pad     CHAR(80) NOT NULL DEFAULT 'c'
);
GO
;WITH n AS (
    SELECT TOP (200000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.cs_fact (id, sku, amount, pad)
SELECT r, r % 500, r % 1000, 'c' FROM n;
GO
-- Index columnstore en cluster, MAXDOP 1 pour un seul row group.
CREATE CLUSTERED COLUMNSTORE INDEX cci_cs_fact ON dbo.cs_fact WITH (MAXDOP = 1);
GO
-- [CS-01] Suppressions : 30 % des lignes supprimées dans le row group compressé.
DELETE FROM dbo.cs_fact WHERE (id % 10) < 3;
GO

-- [CS-02] second row group plus petit, avec suppressions, pour illustrer un
-- row group résiduel avec un taux de suppression élevé (> 20 %).
IF OBJECT_ID('dbo.cs_small') IS NOT NULL DROP TABLE dbo.cs_small;
CREATE TABLE dbo.cs_small (
    id      INT      NOT NULL,
    grp     INT      NOT NULL,
    pad     CHAR(80) NOT NULL DEFAULT 'd'
);
GO
;WITH n AS (
    SELECT TOP (50000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.cs_small (id, grp, pad) SELECT r, r % 50, 'd' FROM n;
GO
CREATE CLUSTERED COLUMNSTORE INDEX cci_cs_small ON dbo.cs_small WITH (MAXDOP = 1);
GO
-- Suppression de 40 % des lignes → segments avec forte proportion supprimée.
DELETE FROM dbo.cs_small WHERE (id % 10) < 4;
GO

-- Charge de requêtes sur la table columnstore (plans + Query Store).
DECLARE @k INT = 0, @skusup INT;
WHILE @k < 20
BEGIN
    SET @skusup = @k * 5;
    EXEC sp_executesql N'SELECT sku, SUM(amount) AS total FROM dbo.cs_fact WHERE sku = @s GROUP BY sku;',
         N'@s int', @s = @skusup;
    SET @k = @k + 1;
END
GO
USE master;
GO

-- [XTP-01] base Hekaton avec index hash mal dimensionné
IF DB_ID('blitz_xtp_db') IS NOT NULL
BEGIN
    ALTER DATABASE blitz_xtp_db SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE blitz_xtp_db;
END
GO
CREATE DATABASE blitz_xtp_db;
GO
ALTER DATABASE blitz_xtp_db ADD FILEGROUP blitz_xtp_fg CONTAINS MEMORY_OPTIMIZED_DATA;
GO
ALTER DATABASE blitz_xtp_db ADD FILE
    (NAME = 'blitz_xtp_data', FILENAME = '/var/opt/mssql/data/blitz_xtp_data')
    TO FILEGROUP blitz_xtp_fg;
GO
USE blitz_xtp_db;
GO
-- [XTP-01] BUCKET_COUNT = 16 pour 5 000 lignes → chaînes de collision ~300.
IF OBJECT_ID('dbo.mo_session') IS NOT NULL DROP TABLE dbo.mo_session;
CREATE TABLE dbo.mo_session (
    session_key INT              NOT NULL
        PRIMARY KEY NONCLUSTERED HASH WITH (BUCKET_COUNT = 16),
    consumer_id INT              NOT NULL,
    state       CHAR(40)         NOT NULL DEFAULT 'open'
) WITH (MEMORY_OPTIMIZED = ON, DURABILITY = SCHEMA_AND_DATA);
GO
INSERT INTO dbo.mo_session (session_key, consumer_id, state)
SELECT TOP (5000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)),
       (ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) % 100), 'open'
FROM sys.all_columns a CROSS JOIN sys.all_columns b;
GO
-- Charge : point lookups par clé hash (chaînes longues mesurées par la DMV).
DECLARE @j INT = 0;
WHILE @j < 500
BEGIN
    EXEC sp_executesql N'SELECT consumer_id FROM dbo.mo_session WHERE session_key = @k;',
         N'@k int', @k = @j;
    SET @j = @j + 1;
END
GO
USE master;
GO

-- =============================================================================
-- FIN DU SEED
-- Résumé des faiblesses plantées :
--   SEC-01 : sa activé
--   SEC-02 : xp_cmdshell ON
--   SEC-03 : cross db ownership chaining ON
--   SEC-04 : TRUSTWORTHY ON sur blitz_bad_db
--   SEC-05 : Linked server avec login mappé
--   STAB-01 : SIMPLE sans sauvegarde (blitz_bad_db)
--   STAB-02 : page_verify NONE (blitz_bad_db)
--   PERF-01 : MAXDOP = 0
--   PERF-02 : cost threshold = 5
--   PERF-03 : optimize for ad hoc = 0
--   PERF-04 : AUTO_SHRINK ON (blitz_bad_db)
--   PERF-05 : AUTO_CLOSE ON (blitz_bad_db)
--   PERF-06 : heap sans PK (heap_no_pk)
--   PERF-07 : GUID clustered (guid_clustered)
--   PERF-08 : index jamais lu (ix_never_read, blitz_pct_growth)
--   PERF-09 : UDF scalaire (fn_scalar_bad)
--   PERF-10 : index redondant (ix_a masqué par ix_a_b)
--   PERF-11 : autogrowth en % (blitz_pct_growth)
--   STAB-03 : aucune sauvegarde complète récente pour blitz_bad_db/blitz_pct_growth
--   AGENT-01 : job blitz_failing_job en échec (last_run_outcome=0)
--   PLAN-01 : key lookup sur big_orders (100 000 lignes)
--   PLAN-02 : spill tempdb (spill_src, MAX_GRANT_PERCENT = 1)
--   PLAN-03 : conversion implicite (conv_test.code VARCHAR = INT)
--   PLAN-04 : écart estimation/réel (stats_gap, stats périmées)
--   STAT-01 : histogramme déséquilibré (skew_table.grp=42)
--   STAT-02 : statistiques périmées (st_stats_gap_bucket, 60 000 modifs)
--   ADR-01 : base ADR avec PVS mesurable (blitz_adr_db, versions hors ligne)
--   ADR-03 : CDC + ADR sur la même base (blitz_cdc_adr_db)
--   ADR-04 : nombre de VLF très élevé (blitz_vlf_db, > 100 VLFs)
--   REPL-01 : backlog de commandes non livrées (blitz_repl_db, MSdistribution_status)
--   REPL-02 : publication immediate_sync=1 + allow_anonymous=1 (blitz_pub)
--   CS-01 : segments Columnstore avec > 20 % de lignes supprimées (blitz_cs_db.cs_fact)
--   CS-02 : row group résiduel avec taux de suppression élevé (blitz_cs_db.cs_small)
--   XTP-01 : index hash Hekaton mal dimensionné, BUCKET_COUNT=16 pour 5 000 lignes (blitz_xtp_db.mo_session)
-- =============================================================================
-- =============================================================================
-- SECTION 15 : TLS/TDS STRICT, CHECKDB, TEMPDB, UDF NON INLINABLE, PSPO (L11.4)
-- =============================================================================
-- [TLS-01] Un chiffrement TLS non strict est mesuré dès qu'une connexion est
--          présente : sur SQL Server 2022, sqlcmd négocie TDS 7.4 sur TLS
--          (encrypt_option=TRUE, protocol_version=0x74000004). TDS 8.0 strict
--          (0x08000000) n'est pas le défaut — le contrôle le signale. Aucune
--          action de seed : la connexion de collecte suffit.
-- [STAB-05] Aucune DBCC CHECKDB n'est planifiée : DATABASEPROPERTYEX(<db>,
--          'LastGoodCheckDbTime') renvoie la sentinelle 1900-01-01 pour les
--          bases créées par le seed → CHECKDB « jamais exécutée ». Aucune
--          action de seed (l'absence est l'anti-pattern).
-- [PERF-13] Asymétrie tempdb : ajout d'un fichier de données supplémentaire en
--          croissance en pourcentage (10 %) + taille différente → le contrôle
--          signale le nombre de fichiers, la croissance en %.
-- [PERF-15] UDF scalaire non INLINEABLE : une fonction scalaire qui affecte une
--          variable via SELECT (construction disqualifiante pour l'inlining
--          scalaire SQL 2019+ → is_inlineable = 0).
-- [PSPO-01] variantes de plan PSPO : Query Store + compat 160 + requête
--          paramétrée à distribution très asymétrique. Voir bloc dédié.
SET NOCOUNT ON;
GO

-- [PERF-13] fichier tempdb supplémentaire, taille distincte + croissance en %.
-- Idempotent : testé sur le nom du fichier.
IF NOT EXISTS (SELECT 1 FROM tempdb.sys.database_files WHERE name = N'tempdev_blitz')
BEGIN
    BEGIN TRY
        ALTER DATABASE tempdb
            ADD FILE (NAME = N'tempdev_blitz', FILENAME = N'/var/opt/mssql/data/tempdev_blitz.ndf',
                      SIZE = 32MB, FILEGROWTH = 10%);
    END TRY
    BEGIN CATCH
        PRINT 'tempdb ADD FILE ignoré : ' + ERROR_MESSAGE();
    END CATCH
END
GO

-- [PERF-15] UDF scalaire non inlinable (affectation par SELECT dans le corps).
IF DB_ID('blitz_udf_db') IS NULL
    CREATE DATABASE blitz_udf_db;
GO
USE blitz_udf_db;
GO
IF OBJECT_ID('dbo.fn_scalar_noninlinable') IS NOT NULL DROP FUNCTION dbo.fn_scalar_noninlinable;
GO
CREATE FUNCTION dbo.fn_scalar_noninlinable (@val INT)
RETURNS INT
AS
BEGIN
    -- Boucle WHILE : construction disqualifiante pour l'inlining scalaire
    -- (is_inlineable = 0). L'exécution est ligne-à-ligne.
    DECLARE @r INT = 0, @i INT = 0;
    WHILE @i < @val
    BEGIN
        SET @r = @r + @i;
        SET @i = @i + 1;
    END
    RETURN @r;
END
GO
-- UDF scalaire inlinable de référence (contraste).
IF OBJECT_ID('dbo.fn_scalar_inlinable') IS NOT NULL DROP FUNCTION dbo.fn_scalar_inlinable;
GO
CREATE FUNCTION dbo.fn_scalar_inlinable (@val INT)
RETURNS INT
AS
BEGIN
    RETURN @val + 1;
END
GO
-- Table + charge pour donner un total_worker_time mesurable (dm_exec_function_stats).
IF OBJECT_ID('dbo.udf_t') IS NOT NULL DROP TABLE dbo.udf_t;
CREATE TABLE dbo.udf_t (id INT IDENTITY(1,1) PRIMARY KEY, v INT);
GO
INSERT INTO dbo.udf_t (v) SELECT TOP (2000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) FROM sys.all_columns;
GO
SELECT COUNT(*) AS udf_calls FROM dbo.udf_t WHERE dbo.fn_scalar_noninlinable(v) > 0;
GO
USE master;
GO

-- [PSPO-01] variantes de plan PSPO (Parameter Sensitive Plan Optimization).
-- Prérequis : compatibilité 160, Query Store en READ_WRITE, requête paramétrée
-- dont la distribution des valeurs est très asymétrique (199000 lignes pour k=1,
-- 1 ligne pour k=500) : le moteur crée un plan dispatcher et des variantes,
-- exposés par sys.query_store_query_variant. Sur blitz_plan_db (compat 160).
SET NOCOUNT ON;
GO
BEGIN TRY
    ALTER DATABASE blitz_plan_db SET COMPATIBILITY_LEVEL = 160;
    ALTER DATABASE blitz_plan_db SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, QUERY_CAPTURE_MODE = ALL);
END TRY
BEGIN CATCH
    PRINT 'PSPO setup ignoré : ' + ERROR_MESSAGE();
END CATCH
GO
USE blitz_plan_db;
GO
IF OBJECT_ID('dbo.pspo_t') IS NOT NULL DROP TABLE dbo.pspo_t;
CREATE TABLE dbo.pspo_t (id INT IDENTITY(1,1) PRIMARY KEY, k INT, pad CHAR(100));
GO
;WITH n AS (
    SELECT TOP (200000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS r
    FROM sys.all_columns a CROSS JOIN sys.all_columns b
)
INSERT INTO dbo.pspo_t (k, pad)
SELECT CASE WHEN r <= 199000 THEN 1 ELSE (r % 1000) + 2 END, 'x' FROM n;
GO
CREATE INDEX ix_pspo_t_k ON dbo.pspo_t(k);
GO
-- Deux cardinalités opposées : k=1 (dense) et k=500 (rare) → dispatcher PSPO.
EXEC sp_executesql N'SELECT COUNT(*) FROM dbo.pspo_t WHERE k = @k', N'@k int', @k = 1;
EXEC sp_executesql N'SELECT COUNT(*) FROM dbo.pspo_t WHERE k = @k', N'@k int', @k = 1;
EXEC sp_executesql N'SELECT COUNT(*) FROM dbo.pspo_t WHERE k = @k', N'@k int', @k = 1;
EXEC sp_executesql N'SELECT COUNT(*) FROM dbo.pspo_t WHERE k = @k', N'@k int', @k = 500;
EXEC sp_executesql N'SELECT COUNT(*) FROM dbo.pspo_t WHERE k = @k', N'@k int', @k = 500;
EXEC sp_executesql N'SELECT COUNT(*) FROM dbo.pspo_t WHERE k = @k', N'@k int', @k = 500;
GO
USE master;
GO

PRINT 'seed-ALL.sql terminé — 4 faiblesses L11.1 (ADR/PVS/CDC/VLF)' +
      ' + 2 faiblesses L11.2 (réplication)' +
      ' + 3 faiblesses L11.3 (Columnstore/Hekaton/Schedulers)' +
      ' + faiblesses L11.4 (TLS/TDS, CHECKDB, TempDB, UDF non inlinable, PSPO)' +
      ' + faiblesses des sections 1-11';
GO
