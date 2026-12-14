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
-- =============================================================================
PRINT 'seed-ALL.sql terminé — 20 faiblesses plantées';
GO
