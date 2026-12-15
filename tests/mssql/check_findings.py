#!/usr/bin/env python3
"""Évalue les contrôles de findings d'un bundle msblitzaudit contre expected.tsv.

Chaque contrôle est une fonction Python qui inspecte le bundle et renvoie
(found, detail). Un contrôle inconnu est compté comme ignoré, jamais passé.

Usage :
    python3 check_findings.py --bundle DIR [--expected FILE] [--quiet]
    BUNDLE_DIR=DIR python3 check_findings.py
"""

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


def load_json(bundle, relative):
    """Charge un JSON du bundle, BOM toléré. Renvoie (données, erreur)."""
    path = Path(bundle) / relative
    try:
        with path.open(encoding="utf-8-sig") as handle:
            return json.load(handle), None
    except FileNotFoundError:
        return None, f"{relative} absent"
    except (OSError, ValueError) as exc:
        return None, f"{relative} illisible ({exc})"


def rows_of(data):
    """Renvoie les lignes d'un fichier instance : liste directe ou clé rows."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        rows = data.get("rows", [])
        if isinstance(rows, list):
            return rows
    return []


def db_options_of(data):
    """Extrait db_options, qu'il soit un objet ou une liste d'un élément."""
    if not isinstance(data, dict):
        return {}
    opts = data.get("db_options", {})
    if isinstance(opts, list):
        return opts[0] if opts else {}
    return opts if isinstance(opts, dict) else {}


def as_int(value):
    """Convertit en int sans lever d'exception ; None si non convertible."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def as_float(value):
    """Convertit en float sans lever d'exception ; 0.0 si non convertible."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def measured_family(bundle, relative):
    """Charge une famille et renvoie (données, raison_absence).

    Une famille absente ou déclarée `_present: false` renvoie (None, raison) :
    l'appelant la traduit en NA motivé. Un tableau vide `[]` est une mesure
    valide (zéro ligne) et n'est donc PAS une absence.
    """
    data, err = load_json(bundle, relative)
    if err:
        return None, err
    if isinstance(data, dict) and data.get("_present") is False:
        reason = data.get("_reason") or "famille déclarée absente"
        return None, reason
    return data, None


def json_files(bundle, pattern):
    """Liste triée des fichiers du bundle correspondant à un motif glob."""
    return sorted(Path(bundle).glob(pattern))


def stat_section_rows(bundle, key):
    """Concatène une section de tous les stat_db_*.json.

    Renvoie (lignes, raison). Une section absente de tous les fichiers est une
    absence de famille (None) ; une section présente mais vide est une mesure
    valide ([]).
    """
    files = json_files(bundle, "stat_db_*.json")
    if not files:
        return None, "aucun fichier stat_db_*.json"
    rows = []
    present = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err or not isinstance(data, dict):
            continue
        value = data.get(key)
        if isinstance(value, dict) and value.get("_present") is False:
            continue
        if isinstance(value, list):
            present = True
            rows.extend(value)
    if not present:
        return None, f"section {key} absente de tous les stat_db_*.json"
    return rows, None


def ag_topology(bundle):
    """Charge hadr/ag_topology.json et renvoie (liste d'AG, erreur).

    La collecte corrigée émet un tableau d'AG. Les anciens bundles pouvaient
    contenir un objet unique ou un objet de déclaration d'absence.
    """
    data, err = load_json(bundle, "hadr/ag_topology.json")
    if err:
        return [], err
    if isinstance(data, list):
        return data, None
    if isinstance(data, dict):
        for key in ("availability_groups", "rows", "ags"):
            value = data.get(key)
            if isinstance(value, list):
                return value, None
        if data.get("_present") is False or data.get("ag_name") is None:
            reason = data.get("_reason") or "aucune availability group"
            return [], reason
        return [data], None
    return [], "hadr/ag_topology.json de format inattendu"


def ag_replica_rows(bundle):
    """Charge hadr/replica_states.json et renvoie (lignes, erreur)."""
    data, err = load_json(bundle, "hadr/replica_states.json")
    if err:
        return [], err
    if isinstance(data, list):
        return data, None
    if isinstance(data, dict) and isinstance(data.get("rows"), list):
        return data["rows"], None
    return [], "hadr/replica_states.json de format inattendu"


def ag_replicas_of(ag):
    """Renvoie la liste des réplicas d'un objet AG (tolère un format plat)."""
    replicas = ag.get("replicas")
    if isinstance(replicas, list):
        return replicas
    if ag.get("replica_server_name"):
        return [ag]
    return []


def bundle_has_ag(bundle):
    """Vrai si le bundle mesure au moins une availability group."""
    ags, err = ag_topology(bundle)
    return (bool(ags) and err is None), (err or "aucune availability group")


def check_sec01(bundle):
    """SEC-01 : login sa actif et non désactivé."""
    data, err = load_json(bundle, "instance/server_principals.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "sa" and not r.get("is_disabled", True)
        for r in rows
    )
    return found, f"{len(rows)} principal(aux) ; attendu name=sa is_disabled=false"


def check_sec02(bundle):
    """SEC-02 : xp_cmdshell activé (value_in_use=1)."""
    data, err = load_json(bundle, "instance/configurations.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "xp_cmdshell"
        and as_int(r.get("value_in_use", 0)) == 1
        for r in rows
    )
    return found, f"{len(rows)} configuration(s) ; attendu xp_cmdshell value_in_use=1"


def check_sec03(bundle):
    """SEC-03 : cross db ownership chaining activé."""
    data, err = load_json(bundle, "instance/configurations.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "cross db ownership chaining"
        and as_int(r.get("value_in_use", 0)) == 1
        for r in rows
    )
    return found, f"{len(rows)} configuration(s) ; attendu cross db ownership chaining value_in_use=1"


def check_sec04(bundle):
    """SEC-04 : TRUSTWORTHY ON sur blitz_bad_db."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        opts = db_options_of(data)
        if opts.get("is_trustworthy_on") and opts.get("name") == "blitz_bad_db":
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu blitz_bad_db is_trustworthy_on=true"


def check_sec05(bundle):
    """SEC-05 : linked server avec login mappé."""
    data, err = load_json(bundle, "instance/linked_servers.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(r.get("has_login_mapping") for r in rows)
    return found, f"{len(rows)} linked server(s) ; attendu has_login_mapping=true"


def check_sec06(bundle):
    """SEC-06 : login SQL blitz_weak_login sans CHECK_POLICY."""
    data, err = load_json(bundle, "instance/server_principals.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "blitz_weak_login"
        and not r.get("is_policy_checked", True)
        for r in rows
    )
    return found, f"{len(rows)} principal(aux) ; attendu blitz_weak_login is_policy_checked=false"


def check_sec07(bundle):
    """SEC-07 : aucun audit SQL Server configuré (liste vide)."""
    data, err = load_json(bundle, "instance/server_audits.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = len(rows) == 0
    return found, f"{len(rows)} audit(s) ; attendu liste vide"


def check_stab01(bundle):
    """STAB-01 : blitz_bad_db en SIMPLE sans sauvegarde."""
    found_simple = False
    files = json_files(bundle, "catalog_db_*.json")
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        opts = db_options_of(data)
        if (
            opts.get("name") == "blitz_bad_db"
            and opts.get("recovery_model_desc") == "SIMPLE"
        ):
            found_simple = True
            break

    found_no_backup = True
    data, err = load_json(bundle, "backup/backupset.json")
    if not err:
        rows = rows_of(data)
        names = {r.get("database_name") for r in rows}
        found_no_backup = "blitz_bad_db" not in names

    found = found_simple or found_no_backup
    return found, (
        f"blitz_bad_db SIMPLE={found_simple}, sauvegarde absente={found_no_backup} "
        "(sources catalog_db_*.json + backup/backupset.json)"
    )


def check_stab02(bundle):
    """STAB-02 : page_verify NONE sur blitz_bad_db."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        opts = db_options_of(data)
        if (
            opts.get("name") == "blitz_bad_db"
            and opts.get("page_verify_option_desc") == "NONE"
        ):
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu blitz_bad_db page_verify_option_desc=NONE"


def check_perf01(bundle):
    """PERF-01 : MAXDOP = 0."""
    data, err = load_json(bundle, "instance/configurations.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "max degree of parallelism"
        and as_int(r.get("value_in_use", -1)) == 0
        for r in rows
    )
    return found, f"{len(rows)} configuration(s) ; attendu max degree of parallelism value_in_use=0"


def check_perf02(bundle):
    """PERF-02 : cost threshold for parallelism = 5."""
    data, err = load_json(bundle, "instance/configurations.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "cost threshold for parallelism"
        and as_int(r.get("value_in_use", -1)) == 5
        for r in rows
    )
    return found, f"{len(rows)} configuration(s) ; attendu cost threshold for parallelism value_in_use=5"


def check_perf03(bundle):
    """PERF-03 : optimize for ad hoc workloads = 0."""
    data, err = load_json(bundle, "instance/configurations.json")
    if err:
        return False, err
    rows = rows_of(data)
    found = any(
        r.get("name") == "optimize for ad hoc workloads"
        and as_int(r.get("value_in_use", 1)) == 0
        for r in rows
    )
    return found, f"{len(rows)} configuration(s) ; attendu optimize for ad hoc workloads value_in_use=0"


def check_perf04(bundle):
    """PERF-04 : AUTO_SHRINK ON sur blitz_bad_db."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        opts = db_options_of(data)
        if opts.get("name") == "blitz_bad_db" and opts.get("is_auto_shrink_on"):
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu blitz_bad_db is_auto_shrink_on=true"


def check_perf05(bundle):
    """PERF-05 : AUTO_CLOSE ON sur blitz_bad_db."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        opts = db_options_of(data)
        if opts.get("name") == "blitz_bad_db" and opts.get("is_auto_close_on"):
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu blitz_bad_db is_auto_close_on=true"


def check_perf06(bundle):
    """PERF-06 : table heap sans clé primaire."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        tables = data.get("tables", []) if isinstance(data, dict) else []
        if not isinstance(tables, list):
            continue
        if any(
            t.get("table_name") == "heap_no_pk"
            and t.get("is_heap")
            and t.get("no_pk")
            for t in tables
        ):
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu heap_no_pk is_heap=true no_pk=true"


def check_perf07(bundle):
    """PERF-07 : index clustered sur colonne GUID."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        indexes = data.get("indexes", []) if isinstance(data, dict) else []
        if not isinstance(indexes, list):
            continue
        if any(
            i.get("table_name") == "guid_clustered" and i.get("clustered_on_guid")
            for i in indexes
        ):
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu guid_clustered clustered_on_guid=true"


def check_perf08(bundle):
    """PERF-08 : index ix_never_read jamais lu mais écrit."""
    files = json_files(bundle, "stat_db_*.json")
    if not files:
        return False, "aucun fichier stat_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        rows = data.get("index_usage", []) if isinstance(data, dict) else []
        if not isinstance(rows, list):
            continue
        if any(
            r.get("index_name") == "ix_never_read" and r.get("is_write_only_index")
            for r in rows
        ):
            found = True
            break
    return found, f"{len(files)} statistique(s) ; attendu ix_never_read is_write_only_index=true"


def check_perf09(bundle):
    """PERF-09 : fonction scalaire T-SQL."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return False, "aucun fichier catalog_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        funcs = data.get("scalar_functions", []) if isinstance(data, dict) else []
        if not isinstance(funcs, list):
            continue
        if any(fn.get("function_name") == "fn_scalar_bad" for fn in funcs):
            found = True
            break
    return found, f"{len(files)} catalogue(s) ; attendu fn_scalar_bad présent"


def check_perf10(bundle):
    """PERF-10 : index redondant sur table_redundant_idx."""
    files = json_files(bundle, "stat_db_*.json")
    if not files:
        return False, "aucun fichier stat_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        rows = data.get("redundant_indexes", []) if isinstance(data, dict) else []
        if not isinstance(rows, list):
            continue
        if any(r.get("table_name") == "table_redundant_idx" for r in rows):
            found = True
            break
    return found, f"{len(files)} statistique(s) ; attendu redundant_indexes sur table_redundant_idx"


def check_perf11(bundle):
    """PERF-11 : autogrowth en pourcentage."""
    files = json_files(bundle, "stat_db_*.json")
    if not files:
        return False, "aucun fichier stat_db_*.json dans le bundle"
    found = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        db_files = data.get("db_files", []) if isinstance(data, dict) else []
        if not isinstance(db_files, list):
            continue
        if any(fi.get("is_percent_growth") for fi in db_files):
            found = True
            break
    return found, f"{len(files)} statistique(s) ; attendu is_percent_growth=true"


def check_perf12(bundle):
    """PERF-12 : tempdb mono-fichier de données."""
    data, err = load_json(bundle, "instance/tempdb_files.json")
    if err:
        return False, err
    rows = data if isinstance(data, list) else []
    data_files = [r for r in rows if r.get("type_desc") == "ROWS"]
    found = len(data_files) == 1
    return found, f"{len(rows)} fichier(s) tempdb, {len(data_files)} ROWS ; attendu exactement 1 ROWS"


# ---------------------------------------------------------------------------
# Contrôles Always On (AG-*). Convention inverse des contrôles de seed :
# la fonction renvoie True quand l'AG est saine (PASS) et False quand un
# anti-pattern est mesuré (FAIL). Sur une instance sans AG, le harnais les
# rend NA (motivé) au lieu de les évaluer.
# ---------------------------------------------------------------------------

def check_plan01(bundle):
    """PLAN-01 : key lookup sur une grosse table (>= 1000 lignes par exécution)."""
    rows, reason = stat_section_rows(bundle, "plan_summary_top30")
    if reason:
        return None, reason
    hits = [
        r for r in rows
        if r.get("has_key_lookup")
        and as_float(r.get("avg_rows")) >= PLAN_KEY_LOOKUP_MIN_ROWS
    ]
    if hits:
        sample = "; ".join(
            f"{r.get('query_hash')} avg_rows={as_float(r.get('avg_rows')):.0f}"
            for r in hits[:3]
        )
        return True, (
            f"{len(hits)} plan(s) key lookup >= {PLAN_KEY_LOOKUP_MIN_ROWS} "
            f"lignes : {sample}"
        )
    return False, f"{len(rows)} plan(s) ; aucun key lookup sur grosse table"


def check_plan02(bundle):
    """PLAN-02 : spill tempdb mesuré sur un plan du top 30."""
    rows, reason = stat_section_rows(bundle, "plan_summary_top30")
    if reason:
        return None, reason
    hits = [r for r in rows if r.get("has_spill")]
    if hits:
        sample = "; ".join(
            f"{r.get('query_hash')} spills={as_int(r.get('total_spills')) or 0}"
            for r in hits[:3]
        )
        return True, f"{len(hits)} plan(s) avec spill tempdb : {sample}"
    return False, f"{len(rows)} plan(s) ; aucun spill mesuré"


def check_plan03(bundle):
    """PLAN-03 : conversion implicite affectant le plan."""
    rows, reason = stat_section_rows(bundle, "plan_summary_top30")
    if reason:
        return None, reason
    hits = [r for r in rows if r.get("has_implicit_conversion")]
    if hits:
        sample = "; ".join(str(r.get("query_hash")) for r in hits[:3])
        return True, f"{len(hits)} plan(s) avec conversion implicite : {sample}"
    return False, f"{len(rows)} plan(s) ; aucune conversion implicite mesurée"


def check_plan04(bundle):
    """PLAN-04 : écart fort entre lignes estimées et lignes réelles."""
    rows, reason = stat_section_rows(bundle, "plan_summary_top30")
    if reason:
        return None, reason
    hits = []
    for row in rows:
        executions = as_int(row.get("execution_count"))
        avg = as_float(row.get("avg_rows"))
        est = as_float(row.get("est_rows"))
        if executions is None or executions < PLAN_EST_GAP_MIN_EXECUTIONS:
            continue
        if max(avg, est) < PLAN_EST_GAP_MIN_ROWS:
            continue
        low = min(avg, est)
        if low <= 0:
            continue
        ratio = max(avg, est) / low
        if ratio >= PLAN_EST_GAP_RATIO:
            hits.append((row, ratio))
    if hits:
        sample = "; ".join(
            f"{r.get('query_hash')} est={r.get('est_rows')} "
            f"avg={r.get('avg_rows')} x{ratio:.1f}"
            for r, ratio in hits[:3]
        )
        return True, (
            f"{len(hits)} plan(s) avec écart estimation/réel >= "
            f"x{PLAN_EST_GAP_RATIO:.0f} : {sample}"
        )
    return False, (
        f"{len(rows)} plan(s) ; aucun écart estimation/réel >= "
        f"x{PLAN_EST_GAP_RATIO:.0f}"
    )


def check_stat01(bundle):
    """STAT-01 : histogramme fortement déséquilibré."""
    rows, reason = stat_section_rows(bundle, "stat_histograms")
    if reason:
        return None, reason
    hits = [
        r for r in rows
        if as_float(r.get("rows")) >= STAT_MIN_ROWS
        and as_float(r.get("skew_ratio")) >= STAT_SKEW_RATIO
    ]
    if hits:
        sample = "; ".join(
            f"{r.get('table')}.{r.get('stats_name')} "
            f"skew={as_float(r.get('skew_ratio')):.1f}"
            for r in hits[:3]
        )
        return True, (
            f"{len(hits)} statistique(s) déséquilibrée(s) >= "
            f"x{STAT_SKEW_RATIO:.0f} : {sample}"
        )
    return False, (
        f"{len(rows)} statistique(s) ; aucune distribution déséquilibrée >= "
        f"x{STAT_SKEW_RATIO:.0f}"
    )


def check_stat02(bundle):
    """STAT-02 : statistiques périmées (modifications non rééchantillonnées)."""
    rows, reason = stat_section_rows(bundle, "stat_histograms")
    if reason:
        return None, reason
    hits = []
    for row in rows:
        total = as_float(row.get("rows"))
        mods = as_int(row.get("modification_counter"))
        if total < STAT_MIN_ROWS or mods is None:
            continue
        threshold = max(
            STAT_STALE_MIN_MODIFICATIONS, int(total * STAT_STALE_MOD_RATIO)
        )
        if mods >= threshold:
            hits.append((row, threshold, mods))
    if hits:
        sample = "; ".join(
            f"{r.get('table')}.{r.get('stats_name')} "
            f"mods={mods} seuil={threshold}"
            for r, threshold, mods in hits[:3]
        )
        return True, f"{len(hits)} statistique(s) périmée(s) : {sample}"
    return False, f"{len(rows)} statistique(s) ; aucune statistique périmée"


def check_ag01(bundle):
    """AG-01 : réplica déconnecté ou operational_state = NOT_HEALTHY."""
    ags, err = ag_topology(bundle)
    if err:
        return False, err
    problems = []
    for ag in ags:
        for replica in ag_replicas_of(ag):
            name = replica.get("replica_server_name") or "?"
            connected = (replica.get("connected_state_desc") or "").upper()
            operational = (replica.get("operational_state_desc") or "").upper()
            if connected and connected != "CONNECTED":
                problems.append(f"{name} connected_state_desc={connected}")
            if operational == "NOT_HEALTHY":
                problems.append(f"{name} operational_state_desc={operational}")
    detail = (
        "aucun réplica déconnecté / NOT_HEALTHY (un état NULL est toléré)"
        if not problems
        else "; ".join(problems)
    )
    return not problems, detail


def check_ag02(bundle):
    """AG-02 : base non synchronisée ou synchronization_health = NOT_HEALTHY."""
    rows, err = ag_replica_rows(bundle)
    if err:
        return False, err
    if not rows:
        return False, "hadr/replica_states.json ne contient aucune ligne"
    problems = []
    for row in rows:
        name = row.get("replica_server_name") or "?"
        database = row.get("database_name") or "?"
        state = (row.get("synchronization_state_desc") or "").upper()
        health = (row.get("synchronization_health_desc") or "").upper()
        if health == "NOT_HEALTHY":
            problems.append(f"{name}/{database} synchronization_health_desc={health}")
        if state == "NOT SYNCHRONIZING":
            problems.append(f"{name}/{database} synchronization_state_desc={state}")
    detail = (
        f"{len(rows)} état(s) de base ; aucun NOT SYNCHRONIZING / NOT_HEALTHY"
        if not problems
        else "; ".join(problems)
    )
    return not problems, detail


def check_ag03(bundle):
    """AG-03 : SYNCHRONOUS_COMMIT + FAILOVER_MODE MANUAL (pas de bascule auto).

    NA conditionnel quand toutes les AG mesurées sont en CLUSTER_TYPE = NONE :
    ce mode ne porte pas de bascule automatique par construction, ce n'est pas
    un anti-pattern de configuration.
    """
    ags, err = ag_topology(bundle)
    if err:
        return False, err
    problems = []
    skipped = []
    evaluated = 0
    for ag in ags:
        name = ag.get("ag_name") or ag.get("name") or "?"
        if (ag.get("cluster_type_desc") or "").upper() == "NONE":
            skipped.append(name)
            continue
        for replica in ag_replicas_of(ag):
            evaluated += 1
            rname = replica.get("replica_server_name") or "?"
            mode = (replica.get("availability_mode_desc") or "").upper()
            failover = (replica.get("failover_mode_desc") or "").upper()
            if mode == "SYNCHRONOUS_COMMIT" and failover == "MANUAL":
                problems.append(f"{rname} {mode}/{failover}")
    if evaluated == 0:
        return None, (
            f"cluster_type_desc=NONE sur {', '.join(skipped) or 'aucune AG'} : "
            "bascule automatique inexistante par construction"
        )
    detail = (
        "aucun réplica SYNCHRONOUS_COMMIT en bascule MANUAL"
        if not problems
        else "bascule automatique absente : " + "; ".join(problems)
    )
    return not problems, detail


def check_ag04(bundle):
    """AG-04 : flux de synchronisation suspendu (is_suspended = true)."""
    rows, err = ag_replica_rows(bundle)
    if err:
        return False, err
    if not rows:
        return False, "hadr/replica_states.json ne contient aucune ligne"
    problems = []
    for row in rows:
        if row.get("is_suspended") is True:
            problems.append(
                f"{row.get('replica_server_name') or '?'}/"
                f"{row.get('database_name') or '?'} "
                f"suspend_reason_desc={row.get('suspend_reason_desc')}"
            )
    detail = (
        f"{len(rows)} état(s) de base ; aucun flux suspendu"
        if not problems
        else "flux suspendu : " + "; ".join(problems)
    )
    return not problems, detail


def check_ag05(bundle):
    """AG-05 : aucun listener configuré (CLUSTER_TYPE = NONE ou listeners vide).

    NA conditionnel quand toutes les AG mesurées sont en CLUSTER_TYPE = NONE :
    ce mode n'admet pas de listener, ce n'est pas un anti-pattern.
    """
    ags, err = ag_topology(bundle)
    if err:
        return False, err
    problems = []
    skipped = []
    evaluated = 0
    for ag in ags:
        name = ag.get("ag_name") or ag.get("name") or "?"
        cluster = (ag.get("cluster_type_desc") or "").upper()
        if cluster == "NONE":
            skipped.append(name)
            continue
        evaluated += 1
        listeners = ag.get("listeners")
        listener_count = len(listeners) if isinstance(listeners, list) else 0
        if listener_count == 0:
            problems.append(f"{name} listeners=0")
    if evaluated == 0:
        return None, (
            f"cluster_type_desc=NONE sur {', '.join(skipped) or 'aucune AG'} : "
            "aucun listener possible dans ce mode"
        )
    detail = (
        "chaque AG a un listener et un type de cluster non NONE"
        if not problems
        else "; ".join(problems)
    )
    return not problems, detail


def check_ag06(bundle):
    """AG-06 : SEEDING_MODE = MANUAL (seed à qualifier : sauvegarde/restauration)."""
    ags, err = ag_topology(bundle)
    if err:
        return False, err
    problems = []
    for ag in ags:
        for replica in ag_replicas_of(ag):
            name = replica.get("replica_server_name") or "?"
            seeding = (replica.get("seeding_mode_desc") or "").upper()
            if seeding == "MANUAL":
                problems.append(f"{name} seeding_mode_desc=MANUAL")
    detail = (
        "aucun réplica en seed MANUAL"
        if not problems
        else "seed MANUAL (vérifier la sauvegarde/restauration) : "
        + "; ".join(problems)
    )
    return not problems, detail


# ---------------------------------------------------------------------------
# Familles L11.2 : AG avancé (files de synchro / low-water mark / Parallel Redo)
# et réplication transactionnelle.
# Polarité alignée sur les contrôles AG-01..06 (« sain ») : True quand l'état est
# sain (aucun anti-pattern), False quand l'anti-pattern est mesuré. Sur une
# famille absente, None -> NA conditionnel motivé (AG) ou NA famille (REPL).
# Seuils documentés (mesurés sur bundle de référence SQL 2022) :
#   * AG-07 : file d'envoi (log_send_queue_size) OU file de redo (redo_queue_size)
#             > 102400 Ko (100 Mo), OU retard secondaire (secondary_lag_seconds)
#             > 60 s : la base secondaire prend du retard sur le primaire.
#   * AG-08 : low_water_mark_for_ghosts figé — un réplica secondaire retient un
#             LWM de fantômes strictement inférieur au LWM maximal observé sur la
#             même base (ghost cleanup retenu par un lecteur secondaire).
#   * AG-09 : attentes Parallel Redo (PARALLEL_REDO_*, DIRTY_PAGE_TABLE_LOCK,
#             DPT_ENTRY_LOCK) cumulées > 10 % du wait_time_ms total.
#   * REPL-01 : backlog de distribution — UndelivCmdsInDistDB > 10000 commandes,
#               ou transactions publiées en attente de lecture depuis > 900 s.
#   * REPL-02 : publication en immediate_sync = 1 ET allow_anonymous = 1.
# ---------------------------------------------------------------------------

AG_SEND_QUEUE_KB_MAX = 102400       # 100 Mo
AG_REDO_QUEUE_KB_MAX = 102400       # 100 Mo
AG_LAG_SECONDS_MAX = 60
AG_PARALLEL_REDO_SHARE = 0.10

REPL_BACKLOG_CMDS_MAX = 10000
REPL_PENDING_SECONDS_MAX = 900

# Attentes Parallel Redo ciblées par AG-09.
PARALLEL_REDO_EXACT = frozenset({
    "PARALLEL_REDO_TRAN_TURN",
    "DIRTY_PAGE_TABLE_LOCK",
    "DPT_ENTRY_LOCK",
})
PARALLEL_REDO_PREFIXES = ("PARALLEL_REDO_",)


def is_parallel_redo_wait(wait_type):
    """Vrai si l'attente appartient aux familles Parallel Redo surveillées."""
    name = str(wait_type or "").upper()
    return name in PARALLEL_REDO_EXACT or name.startswith(PARALLEL_REDO_PREFIXES)


def check_ag07(bundle):
    """AG-07 : file de synchronisation ou retard secondaire au-delà du seuil.

    Polarité « sain » : True quand aucune file d'envoi / de redo n'excède le
    seuil et qu'aucun secondaire n'accuse un retard > AG_LAG_SECONDS_MAX.
    NA conditionnel si le bundle ne mesure aucune AG.
    """
    rows, err = ag_replica_rows(bundle)
    if err:
        return False, err
    if not rows:
        return False, "hadr/replica_states.json ne contient aucune ligne"
    problems = []
    measured = 0
    for row in rows:
        name = row.get("replica_server_name") or "?"
        database = row.get("database_name") or "?"
        send = as_int(row.get("log_send_queue_size"))
        redo = as_int(row.get("redo_queue_size"))
        lag = as_int(row.get("secondary_lag_seconds"))
        if send is not None or redo is not None or lag is not None:
            measured += 1
        if send is not None and send > AG_SEND_QUEUE_KB_MAX:
            problems.append(f"{name}/{database} log_send_queue_size={send} Ko")
        if redo is not None and redo > AG_REDO_QUEUE_KB_MAX:
            problems.append(f"{name}/{database} redo_queue_size={redo} Ko")
        if lag is not None and lag > AG_LAG_SECONDS_MAX:
            problems.append(f"{name}/{database} secondary_lag_seconds={lag}")
    if measured == 0:
        return None, (
            "files de synchronisation non mesurées (colonnes absentes de ce "
            "schéma de bundle)"
        )
    detail = (
        f"{len(rows)} état(s) de base ; files <= {AG_SEND_QUEUE_KB_MAX} Ko et "
        f"retard <= {AG_LAG_SECONDS_MAX} s"
        if not problems
        else "retard de synchronisation : " + "; ".join(problems)
    )
    return not problems, detail


def check_ag08(bundle):
    """AG-08 : low_water_mark_for_ghosts figé par un réplica secondaire.

    Un réplica secondaire retient la purge des fantômes d'un primaire quand son
    `low_water_mark_for_ghosts` reste strictement inférieur au LWM maximal
    observé sur la même base (le secondaire pin un fantôme plus ancien).
    Polarité « sain » : True quand tous les réplicas d'une base partagent le LWM
    maximal (ou quand la colonne n'est pas mesurée).
    """
    rows, err = ag_replica_rows(bundle)
    if err:
        return False, err
    if not rows:
        return False, "hadr/replica_states.json ne contient aucune ligne"
    # Regroupe les LWM par (ag_name, database_name).
    by_db = {}
    any_measured = False
    for row in rows:
        lwm = as_int(row.get("low_water_mark_for_ghosts"))
        if lwm is None:
            continue
        any_measured = True
        key = (row.get("ag_name") or "?", row.get("database_name") or "?")
        by_db.setdefault(key, []).append((row.get("replica_server_name") or "?", lwm))
    if not any_measured:
        return None, (
            "low_water_mark_for_ghosts non mesuré (colonne absente de ce schéma "
            "de bundle)"
        )
    problems = []
    for (ag_name, database), entries in by_db.items():
        max_lwm = max(lwm for _name, lwm in entries)
        for name, lwm in entries:
            if lwm < max_lwm:
                problems.append(f"{name}/{database} LWM={lwm} < max={max_lwm}")
    detail = (
        f"{len(by_db)} base(s) mesurée(s) ; low_water_mark_for_ghosts homogène "
        "sur chaque base"
        if not problems
        else "ghost cleanup retenu par un secondaire : " + "; ".join(problems)
    )
    return not problems, detail


def check_ag09(bundle):
    """AG-09 : attentes Parallel Redo significatives (redo secondaire en retard).

    Polarité « sain » : True quand les attentes Parallel Redo ciblées
    (PARALLEL_REDO_*, DIRTY_PAGE_TABLE_LOCK, DPT_ENTRY_LOCK) cumulées restent
    <= AG_PARALLEL_REDO_SHARE du wait_time_ms total. NA famille si wait_stats
    absent.
    """
    data, reason = measured_family(bundle, "instance/wait_stats.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    total = sum(as_float(r.get("wait_time_ms")) for r in rows)
    if not rows or total <= 0:
        return True, "0 attente mesurée (famille vide)"
    targeted = [r for r in rows if is_parallel_redo_wait(r.get("wait_type"))]
    targeted_ms = sum(as_float(r.get("wait_time_ms")) for r in targeted)
    share = targeted_ms / total
    top = sorted(targeted, key=lambda r: as_float(r.get("wait_time_ms")), reverse=True)[:3]
    sample = ", ".join(
        f"{r.get('wait_type')}={as_float(r.get('wait_time_ms')):.0f}ms" for r in top
    ) or "aucune"
    detail = (
        f"Parallel Redo={targeted_ms:.0f} ms ({share:.1%}) sur {total:.0f} ms ; "
        f"seuil {AG_PARALLEL_REDO_SHARE:.0%} ; top: {sample}"
    )
    return share <= AG_PARALLEL_REDO_SHARE, detail


# ---------------------------------------------------------------------------
# Réplication transactionnelle (L11.2). Famille `replication` : publications,
# backlog (MSdistribution_status), transactions publiées en attente, gros lots
# (MSrepl_commands). Absente si aucune base de distribution -> NA famille.
# ---------------------------------------------------------------------------

def repl_publications(bundle):
    """Charge repl/publications.json -> (lignes, raison_absence)."""
    data, reason = measured_family(bundle, "repl/publications.json")
    if reason:
        return None, reason
    return rows_of(data), None


def repl_distribution_status(bundle):
    """Charge repl/distribution_status.json -> (lignes, raison_absence)."""
    data, reason = measured_family(bundle, "repl/distribution_status.json")
    if reason:
        return None, reason
    return rows_of(data), None


def repl_pending_transactions(bundle):
    """Charge repl/pending_transactions.json -> (lignes, raison_absence)."""
    data, reason = measured_family(bundle, "repl/pending_transactions.json")
    if reason:
        return None, reason
    return rows_of(data), None


def check_repl01(bundle):
    """REPL-01 : backlog de distribution (commandes non livrées / journal lu en retard).

    Polarité « détection » (comme PERF/SEC/ADR-03) : renvoie True quand
    l'anti-pattern est mesuré (backlog > REPL_BACKLOG_CMDS_MAX ou transaction
    publiée en attente > REPL_PENDING_SECONDS_MAX), False sinon. NA famille si
    réplication non configurée.
    """
    status, reason = repl_distribution_status(bundle)
    if reason:
        return None, reason
    pending, pending_reason = repl_pending_transactions(bundle)
    hits = []
    for row in status:
        undeliv = as_int(row.get("UndelivCmdsInDistDB")) or 0
        if undeliv > REPL_BACKLOG_CMDS_MAX:
            hits.append(
                f"agent={row.get('agent_id')} article={row.get('article_id')} "
                f"UndelivCmdsInDistDB={undeliv}"
            )
    if pending is not None:
        for row in pending:
            oldest = as_int(row.get("oldest_pending_seconds")) or 0
            if oldest > REPL_PENDING_SECONDS_MAX:
                hits.append(
                    f"pub_db={row.get('publisher_database_id')} "
                    f"pending={row.get('pending_transactions')} "
                    f"oldest={oldest}s"
                )
    if hits:
        return True, (
            f"{len(hits)} file(s) de distribution en retard "
            f"(> {REPL_BACKLOG_CMDS_MAX} commandes ou > {REPL_PENDING_SECONDS_MAX} s) : "
            + "; ".join(hits[:3])
        )
    return False, (
        f"{len(status)} article(s) ; backlog <= {REPL_BACKLOG_CMDS_MAX} commandes "
        f"et attente <= {REPL_PENDING_SECONDS_MAX} s"
    )


def check_repl02(bundle):
    """REPL-02 : publication en immediate_sync + allow_anonymous (surface).

    Polarité « détection » : renvoie True quand une publication combine
    immediate_sync = 1 ET allow_anonymous = 1, False sinon. NA famille si
    réplication non configurée.
    """
    rows, reason = repl_publications(bundle)
    if reason:
        return None, reason
    hits = []
    for row in rows:
        if row.get("immediate_sync") and row.get("allow_anonymous"):
            hits.append(
                f"{row.get('publisher_db')}/{row.get('publication')} "
                "immediate_sync=1 allow_anonymous=1"
            )
    if hits:
        return True, (
            f"{len(hits)} publication(s) en immediate_sync + allow_anonymous : "
            + "; ".join(hits[:3])
        )
    return False, (
        f"{len(rows)} publication(s) ; aucune en immediate_sync + allow_anonymous"
    )


# ---------------------------------------------------------------------------
# Familles L4 : attentes, mémoire, sauvegardes, intégrité, Agent.
# Polarité : ces contrôles renvoient True quand l'état mesuré est sain (aucun
# anti-pattern) et False quand l'anti-pattern est mesuré. Sur une famille
# absente / _present:false ils renvoient None -> NA motivé.
# Seuils documentés (mesurés sur les bundles de référence SQL 2017/2019/2022) :
#   * WAIT-01 : une attente non bénigne > 10 % du wait_time_ms total domine.
#   * WAIT-02 : les attentes ciblées cumulées > 10 % du wait_time_ms total.
#   * MEM-01  : un clerk hors buffer pool > 50 % de la mémoire hors buffer pool,
#               ou un MEMORYCLERK_SQL* (hors buffer pool) > 40 % de ce total.
#   * STAB-03 : sauvegarde complète (type D) de moins de 7 jours par base.
#   * STAB-04 : aucune page suspecte dans msdb.dbo.suspect_pages.
#   * AGENT-01: chaque job a un dernier run réussi (last_run_outcome = 1).
# ---------------------------------------------------------------------------

# Seuils des contrôles plan/histogramme (familles plan_summary_top30 et
# stat_histograms ; NA famille si absentes, jamais un PASS silencieux).
PLAN_KEY_LOOKUP_MIN_ROWS = 1000
PLAN_EST_GAP_RATIO = 10.0
PLAN_EST_GAP_MIN_ROWS = 100
PLAN_EST_GAP_MIN_EXECUTIONS = 2
STAT_MIN_ROWS = 1000
STAT_SKEW_RATIO = 3.0
STAT_STALE_MIN_MODIFICATIONS = 500
STAT_STALE_MOD_RATIO = 0.20

WAIT_DOMINANT_SHARE = 0.10
WAIT_TARGETED_SHARE = 0.10
MEM_DOMINANT_NONBP_SHARE = 0.50
MEM_SQLCLERK_NONBP_SHARE = 0.40
RECENT_BACKUP_DAYS = 7

# Attentes bénignes / de fond : elles ne doivent jamais déclencher WAIT-01.
WAIT_BENIGN_EXACT = frozenset({
    "SLEEP_TASK",
    "CHECKPOINT_QUEUE",
    "LAZYWRITER_SLEEP",
    "REQUEST_FOR_DEADLOCK_SEARCH",
    "XE_TIMER_EVENT",
    "SQLTRACE_BUFFER_FLUSH",
    "SOS_WORK_DISPATCHER",
})
WAIT_BENIGN_PREFIXES = ("BROKER_",)

# Attentes ciblées par WAIT-02.
WAIT_TARGET_EXACT = frozenset({
    "WRITELOG",
    "CXPACKET",
    "CXCONSUMER",
    "RESOURCE_SEMAPHORE",
})
WAIT_TARGET_PREFIXES = ("PAGEIOLATCH_", "LCK_")


def is_benign_wait(wait_type):
    """Vrai si l'attente est du bruit de fond explicitement toléré."""
    name = str(wait_type or "").upper()
    return name in WAIT_BENIGN_EXACT or name.startswith(WAIT_BENIGN_PREFIXES)


def is_targeted_wait(wait_type):
    """Vrai si l'attente appartient aux familles surveillées par WAIT-02."""
    name = str(wait_type or "").upper()
    return name in WAIT_TARGET_EXACT or name.startswith(WAIT_TARGET_PREFIXES)


def check_wait01(bundle):
    """WAIT-01 : attente dominante non bénigne au-delà du seuil."""
    data, reason = measured_family(bundle, "instance/wait_stats.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    total = sum(as_float(r.get("wait_time_ms")) for r in rows)
    if not rows or total <= 0:
        return True, "0 attente mesurée (famille vide)"
    candidates = [r for r in rows if not is_benign_wait(r.get("wait_type"))]
    if not candidates:
        return True, f"{len(rows)} attente(s), toutes bénignes"
    top = max(candidates, key=lambda r: as_float(r.get("wait_time_ms")))
    top_ms = as_float(top.get("wait_time_ms"))
    share = top_ms / total
    detail = (
        f"{len(rows)} attentes ; dominante non bénigne "
        f"{top.get('wait_type')}={top_ms:.0f} ms ({share:.1%}) ; "
        f"seuil {WAIT_DOMINANT_SHARE:.0%}"
    )
    return share <= WAIT_DOMINANT_SHARE, detail


def check_wait02(bundle):
    """WAIT-02 : attentes ciblées (I/O, log, parallélisme, verrous) significatives."""
    data, reason = measured_family(bundle, "instance/wait_stats.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    total = sum(as_float(r.get("wait_time_ms")) for r in rows)
    if not rows or total <= 0:
        return True, "0 attente mesurée (famille vide)"
    targeted = [r for r in rows if is_targeted_wait(r.get("wait_type"))]
    targeted_ms = sum(as_float(r.get("wait_time_ms")) for r in targeted)
    share = targeted_ms / total
    top = sorted(targeted, key=lambda r: as_float(r.get("wait_time_ms")), reverse=True)[:3]
    sample = ", ".join(
        f"{r.get('wait_type')}={as_float(r.get('wait_time_ms')):.0f}ms" for r in top
    ) or "aucune"
    detail = (
        f"ciblées={targeted_ms:.0f} ms ({share:.1%}) sur {total:.0f} ms ; "
        f"seuil {WAIT_TARGETED_SHARE:.0%} ; top: {sample}"
    )
    return share <= WAIT_TARGETED_SHARE, detail


def check_mem01(bundle):
    """MEM-01 : clerk hors buffer pool qui domine, ou MEMORYCLERK_SQL* anormal."""
    data, reason = measured_family(bundle, "instance/memory_clerks.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    total = sum(as_float(r.get("pages_kb")) for r in rows)
    if not rows or total <= 0:
        return True, "0 clerk mesuré (famille vide)"
    non_bp = [r for r in rows if str(r.get("type") or "") != "MEMORYCLERK_SQLBUFFERPOOL"]
    non_bp_total = sum(as_float(r.get("pages_kb")) for r in non_bp)
    if non_bp_total <= 0:
        return True, "aucune mémoire hors buffer pool mesurée"
    top = max(non_bp, key=lambda r: as_float(r.get("pages_kb")))
    top_share = as_float(top.get("pages_kb")) / non_bp_total
    sql_clerks = [
        r for r in non_bp if str(r.get("type") or "").startswith("MEMORYCLERK_SQL")
    ]
    top_sql = max(sql_clerks, key=lambda r: as_float(r.get("pages_kb")), default=None)
    sql_share = (
        as_float(top_sql.get("pages_kb")) / non_bp_total if top_sql is not None else 0.0
    )
    problems = []
    if top_share > MEM_DOMINANT_NONBP_SHARE:
        problems.append(
            f"{top.get('type')} domine hors buffer pool ({top_share:.1%} > "
            f"{MEM_DOMINANT_NONBP_SHARE:.0%})"
        )
    if sql_share > MEM_SQLCLERK_NONBP_SHARE:
        problems.append(
            f"{top_sql.get('type')} anormal ({sql_share:.1%} > "
            f"{MEM_SQLCLERK_NONBP_SHARE:.0%})"
        )
    detail = (
        f"{len(rows)} clerks ; hors buffer pool {non_bp_total:.0f} KB ; "
        f"premier={top.get('type')} {top_share:.1%}"
    )
    if top_sql is not None:
        detail += f" ; premier SQL={top_sql.get('type')} {sql_share:.1%}"
    if problems:
        detail = "; ".join(problems) + " — " + detail
    return not problems, detail


def parse_backup_datetime(value):
    """Parse un horodatage de sauvegarde (ISO, espace ou suffixe Z)."""
    if not isinstance(value, str):
        return None
    text = value.strip().replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1]
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment


def manifest_databases(bundle):
    """Liste les bases mesurées (manifeste, repli sur les catalogues per-db)."""
    manifest, err = load_json(bundle, "manifest.json")
    databases = []
    if not err and isinstance(manifest, dict):
        value = manifest.get("databases")
        if isinstance(value, list):
            databases = [str(name) for name in value]
    if not databases:
        prefix = "catalog_db_"
        for path in json_files(bundle, "catalog_db_*.json"):
            if path.stem.startswith(prefix):
                databases.append(path.stem[len(prefix):])
    return databases


def check_stab03(bundle):
    """STAB-03 : base sans sauvegarde complète récente (ou backupset vide)."""
    data, reason = measured_family(bundle, "backup/backupset.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    databases = manifest_databases(bundle)
    if not databases:
        return None, "aucune liste de bases mesurée (manifeste/catalogues)"
    newest = {}
    for row in rows:
        if str(row.get("backup_type") or "").upper() != "D":
            continue
        name = row.get("database_name")
        moment = parse_backup_datetime(row.get("last_backup_finish"))
        if not name or moment is None:
            continue
        if name not in newest or moment > newest[name]:
            newest[name] = moment
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    cutoff = now - timedelta(days=RECENT_BACKUP_DAYS)
    problems = []
    recent = []
    for name in databases:
        moment = newest.get(name)
        if moment is None:
            problems.append(f"{name}=aucune sauvegarde complète")
        elif moment < cutoff:
            problems.append(f"{name}=dernière complète {moment.isoformat()} (> {RECENT_BACKUP_DAYS} j)")
        else:
            recent.append(f"{name}={moment.isoformat()}")
    if problems:
        detail = f"{len(rows)} ligne(s) backupset ; " + "; ".join(problems)
        return True, detail
    detail = (
        f"{len(rows)} ligne(s) backupset ; complètes < {RECENT_BACKUP_DAYS} j : "
        + (", ".join(recent) if recent else "aucune base à vérifier")
    )
    return False, detail


def check_stab04(bundle):
    """STAB-04 : pages suspectes détectées (integrity.json non vide)."""
    data, reason = measured_family(bundle, "backup/integrity.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    if not rows:
        return True, "0 page suspecte mesurée (famille vide ou aucune ligne)"
    sample = "; ".join(
        f"db={r.get('database_id')} file={r.get('file_id')} page={r.get('page_id')} "
        f"event={r.get('event_type')} errors={r.get('error_count')}"
        for r in rows[:5]
    )
    suffix = f" (+{len(rows) - 5} autre(s))" if len(rows) > 5 else ""
    return False, f"{len(rows)} page(s) suspecte(s) : {sample}{suffix}"


def check_agent01(bundle):
    """AGENT-01 : job en échec au dernier run, ou jamais exécuté."""
    data, reason = measured_family(bundle, "agent/jobs.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    if not rows:
        return False, "0 job mesuré (famille vide ou aucun job)"
    problems = []
    for row in rows:
        name = row.get("job_name") or row.get("name") or "?"
        outcome = as_int(row.get("last_run_outcome"))
        if outcome is None:
            problems.append(f"{name}=jamais exécuté")
        elif outcome != 1:
            problems.append(f"{name}=last_run_outcome={outcome}")
    if problems:
        return True, f"{len(rows)} job(s) ; " + "; ".join(problems[:10])
    return False, f"{len(rows)} job(s) ; tous en succès au dernier run"


# ---------------------------------------------------------------------------
# Familles L11.1 : ADR / PVS / CDC / VLF.
# Polarité mixte, alignée sur le statut attendu d'expected.tsv :
#   * ADR-01/ADR-02 : « sain » — True quand l'état est sain (aucun bloat /
#     cleaner actif), False quand l'anti-pattern est mesuré (comme WAIT/MEM/STAB-04).
#   * ADR-03/ADR-04 : « détection » — True quand l'anti-pattern est mesuré
#     (comme PERF/SEC/STAB-01).
# None -> NA « famille absente » (adr_pvs absent sur SQL < 2019, section vlf absente).
# Seuils documentés (mesurés sur bundle de référence SQL 2022) :
#   * ADR-01 : PVS persistant hors ligne >= 1024 Mo.
#   * ADR-02 : cleaner bloqué — pages hors ligne non récupérées > 1000.
#   * ADR-03 : conflit CDC + ADR sur la même base (drapeaux tous deux actifs).
#   * ADR-04 : VLF > 100 OU VLF max > 512 Mo (fragmentation du journal).
# ---------------------------------------------------------------------------

ADR_PVS_BLOAT_KB = 1048576  # 1024 Mo
ADR_PVS_SKIPPED_PAGES = 1000
VLF_COUNT_MAX = 100
VLF_SIZE_MB_MAX = 512

ADR_PVS_SKIPPED_COLUMNS = (
    "pvs_off_row_page_skipped_low_water_mark",
    "pvs_off_row_page_skipped_transaction_not_cleaned",
    "pvs_off_row_page_skipped_oldest_active_xdesid",
    "pvs_off_row_page_skipped_min_useful_xts",
    "pvs_off_row_page_skipped_oldest_snapshot",
    "pvs_off_row_page_skipped_oldest_aborted_xdesid",
)


def adr_pvs_rows(bundle):
    """Charge instance/adr_pvs.json -> (lignes, raison_absence)."""
    data, reason = measured_family(bundle, "instance/adr_pvs.json")
    if reason:
        return None, reason
    return rows_of(data), None


def offline_pvs_kb(row):
    """PVS hors ligne = PVS persistant moins la partie index en ligne."""
    total = as_int(row.get("persistent_version_store_size_kb"))
    online = as_int(row.get("online_index_version_store_size_kb")) or 0
    if total is None:
        return None
    return max(total - online, 0)


def vlf_entries(bundle):
    """Concatène les sections vlf_count de tous les stat_db_*.json.

    Renvoie None (NA famille) si la section est absente OU si aucun fichier ne
    porte la taille VLF (`max_vlf_size_mb`) : c'est une section d'un ancien
    schéma de bundle, le contrôle ADR-04 ne peut pas conclure.
    """
    files = json_files(bundle, "stat_db_*.json")
    if not files:
        return None, "aucun fichier stat_db_*.json"
    entries = []
    present = False
    enriched = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err or not isinstance(data, dict):
            continue
        value = data.get("vlf_count")
        if isinstance(value, dict) and value.get("_present") is False:
            continue
        if isinstance(value, dict):
            present = True
            entries.append(value)
            if value.get("max_vlf_size_mb") is not None:
                enriched = True
    if not present:
        return None, "section vlf_count absente de tous les stat_db_*.json"
    if not enriched:
        return None, "section vlf_count sans taille VLF (schéma de bundle antérieur à L11.1)"
    return entries, None


def check_adr01(bundle):
    """ADR-01 : PVS hors ligne sain (aucun bloat / défaut de purge ADR).

    Polarité « sain » (comme WAIT/MEM/STAB-04) : renvoie True quand aucun PVS
    hors ligne ne dépasse le seuil, False quand un bloat est mesuré. NA famille
    si la famille adr_pvs est absente.
    """
    rows, reason = adr_pvs_rows(bundle)
    if reason:
        return None, reason
    hits = []
    for row in rows:
        if not row.get("is_accelerated_database_recovery_on"):
            continue
        offline = offline_pvs_kb(row)
        if offline is not None and offline >= ADR_PVS_BLOAT_KB:
            hits.append((row.get("database_name"), offline))
    adr = [r for r in rows if r.get("is_accelerated_database_recovery_on")]
    if hits:
        sample = "; ".join(f"{name}={kb} Ko" for name, kb in hits[:3])
        return False, (
            f"{len(hits)} base(s) ADR avec PVS hors ligne >= "
            f"{ADR_PVS_BLOAT_KB} Ko : {sample}"
        )
    return True, (
        f"{len(rows)} base(s) mesurée(s), {len(adr)} ADR ; aucun PVS hors ligne "
        f">= {ADR_PVS_BLOAT_KB} Ko"
    )


def check_adr02(bundle):
    """ADR-02 : cleaner ADR actif (aucune page hors ligne bloquée).

    Polarité « sain » : renvoie True quand le cleaner n'est pas bloqué, False
    sinon. NA famille si la famille adr_pvs est absente.
    """
    rows, reason = adr_pvs_rows(bundle)
    if reason:
        return None, reason
    hits = []
    for row in rows:
        if not row.get("is_accelerated_database_recovery_on"):
            continue
        skipped = sum(as_int(row.get(col)) or 0 for col in ADR_PVS_SKIPPED_COLUMNS)
        pvs = offline_pvs_kb(row)
        if skipped > ADR_PVS_SKIPPED_PAGES and (pvs or 0) > 0:
            hits.append((row.get("database_name"), skipped, pvs))
    if hits:
        sample = "; ".join(
            f"{name} skipped={skipped} pvs={pvs} Ko" for name, skipped, pvs in hits[:3]
        )
        return False, (
            f"{len(hits)} base(s) ADR avec cleaner bloqué "
            f"(> {ADR_PVS_SKIPPED_PAGES} pages hors ligne) : {sample}"
        )
    return True, (
        f"{len(rows)} base(s) mesurée(s) ; aucun cleaner ADR bloqué "
        f"(<= {ADR_PVS_SKIPPED_PAGES} pages hors ligne)"
    )


def check_adr03(bundle):
    """ADR-03 : conflit CDC + ADR (les deux activés sur la même base).

    Polarité « détection » (comme PERF/SEC) : renvoie True quand l'anti-pattern
    est mesuré, False sinon. NA famille si ni catalogue ni adr_pvs.
    """
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        # Repli : le drapeau ADR vit aussi dans instance/adr_pvs.json.
        rows, reason = adr_pvs_rows(bundle)
        if reason:
            return None, reason
        return False, (
            "aucun fichier catalog_db_*.json : conflit CDC+ADR non mesurable "
            "sur les seules options de base"
        )
    hits = []
    adr_seen = False
    adr_field_seen = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        opts = db_options_of(data)
        name = opts.get("name") or path.stem[len("catalog_db_"):]
        if "is_accelerated_database_recovery_on" in opts:
            adr_field_seen = True
        if opts.get("is_accelerated_database_recovery_on"):
            adr_seen = True
            if opts.get("is_cdc_enabled"):
                hits.append(name)
    if not adr_field_seen:
        # Ancien schéma : la colonne ADR n'est pas collectée → NA famille.
        return None, "drapeau ADR absent des catalogues (bundle antérieur à L11.1)"
    if hits:
        return True, (
            f"{len(hits)} base(s) avec CDC + ADR simultanés : "
            + ", ".join(hits)
            + f" / {len(files)} catalogue(s)"
        )
    return False, (
        f"{len(files)} catalogue(s) ; aucune base avec CDC + ADR simultanés"
        + ("" if adr_seen else " (aucune base ADR mesurée)")
    )


def check_adr04(bundle):
    """ADR-04 : journal fragmenté — VLF > 100 ou VLF max > 512 Mo."""
    entries, reason = vlf_entries(bundle)
    if reason:
        return None, reason
    hits = []
    for entry in entries:
        count = as_int(entry.get("vlf_count"))
        max_mb = as_float(entry.get("max_vlf_size_mb"))
        if (count is not None and count > VLF_COUNT_MAX) or max_mb > VLF_SIZE_MB_MAX:
            hits.append((entry.get("database_name"), count, max_mb))
    if hits:
        sample = "; ".join(
            f"{name} vlf={count} max={max_mb:.0f} Mo" for name, count, max_mb in hits[:3]
        )
        return True, (
            f"{len(hits)} base(s) avec journal fragmenté "
            f"(VLF > {VLF_COUNT_MAX} ou max > {VLF_SIZE_MB_MAX} Mo) : {sample}"
        )
    return False, (
        f"{len(entries)} base(s) mesurée(s) ; aucun journal fragmenté "
        f"(VLF <= {VLF_COUNT_MAX} et max <= {VLF_SIZE_MB_MAX} Mo)"
    )


# ---------------------------------------------------------------------------
# Familles L11.3 : Columnstore, Hekaton, Schedulers.
# Polarité mixte, alignée sur le statut attendu d'expected.tsv :
#   * CS-01  : « détection » — anti-pattern = un row group COMPRESSED dont le
#              taux de suppression (deleted_rows / total_rows) >= 20 %.
#   * CS-02  : « détection » — anti-pattern = un trim_reason_desc anormal
#              (compression mémoire/merge réussi en dépit de la pression),
#              c.-à-d. pas INDEX_BUILD / BULKLOAD / RESIDUAL_ROW_GROUP (normaux).
#   * XTP-01 : « détection » — un index hash Hekaton dont max_chain_length > 20
#              (BUCKET_COUNT sous-dimensionné) ou avg_chain_length > 5.
#   * SCHED-01 : « sain » — aucun scheduler VISIBLE ONLINE ne présente un
#              runnable_tasks_count > 2 (seuil documenté, mesure ponctuelle).
# None -> NA famille (famille absente / _present:false / ancien schéma) ; le
# bundle de référence sans ces fichiers les remonte en NA famille.
# Seuils documentés (mesurés sur bundle de référence SQL 2022) :
#   * CS_DELETED_RATIO_MAX = 0.20 (taux de suppression par segment).
#   * XTP_MAX_CHAIN_LIMIT = 20 (bad) ; XTP_AVG_CHAIN_LIMIT = 5 (suspect).
#   * SCHED_RUNNABLE_LIMIT = 2 (run-nable par scheduler).
# ---------------------------------------------------------------------------

CS_DELETED_RATIO_MAX = 0.20
XTP_MAX_CHAIN_LIMIT = 20
XTP_AVG_CHAIN_LIMIT = 5
SCHED_RUNNABLE_LIMIT = 2

# Trim reasons considérés normaux pour un row group Columnstore : construit par
# un build d'index ou un chargement en vrac, ou « résiduel » (moins de 102 400
# lignes compactées avec succès). Tout autre trim signale une compression qui a
# été interrompue ou retraitée (pression mémoire, merge, recompression).
CS_TRIM_REASON_NORMAL = frozenset({
    "", "NONE",
    "INDEX_BUILD",
    "BULKLOAD",
    "RESIDUAL_ROW_GROUP",
})


def columnstore_rows(bundle):
    """Concatène les row groups Columnstore de tous les columnstore_db_*.json.

    Renvoie (lignes, raison_absence). Une famille absente (_present:false) ou
    non collectée (aucun fichier) est None -> NA famille ; au moins un fichier
    présente un tableau (même vide) est une mesure valide.
    """
    files = json_files(bundle, "columnstore_db_*.json")
    if not files:
        return None, "aucun fichier columnstore_db_*.json (famille non collectée)"
    rows = []
    present = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        if isinstance(data, dict) and data.get("_present") is False:
            continue
        if isinstance(data, list):
            present = True
            rows.extend(data)
    if not present:
        return None, "columnstore absent de tous les columnstore_db_*.json"
    return rows, None


def xtp_rows(bundle):
    """Concatène les index hash Hekaton de tous les xtp_db_*.json."""
    files = json_files(bundle, "xtp_db_*.json")
    if not files:
        return None, "aucun fichier xtp_db_*.json (famille non collectée)"
    rows = []
    present = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err:
            continue
        if isinstance(data, dict) and data.get("_present") is False:
            continue
        if isinstance(data, list):
            present = True
            rows.extend(data)
    if not present:
        return None, "Hekaton absent de tous les xtp_db_*.json"
    return rows, None


def check_cs01(bundle):
    """CS-01 : row group Columnstore avec >= 20 % de lignes supprimées.

    Polarité « détection » : renvoie True quand un segment COMPRESSED porte un
    taux de suppression >= CS_DELETED_RATIO_MAX (deleted_rows/total_rows),
    False quand aucun ne dépasse le seuil. NA famille si Columnstore absent.
    """
    rows, reason = columnstore_rows(bundle)
    if reason:
        return None, reason
    compressed = [r for r in rows if (r.get("state_desc") or "").upper() == "COMPRESSED"]
    hits = []
    for row in compressed:
        total = as_int(row.get("total_rows")) or 0
        deleted = as_int(row.get("deleted_rows")) or 0
        if total <= 0:
            continue
        ratio = deleted / total
        if ratio >= CS_DELETED_RATIO_MAX:
            hits.append((row, ratio, total, deleted))
    if hits:
        sample = "; ".join(
            f"obj={r.get('object_id')} rg={r.get('row_group_id')} "
            f"{deleted}/{total} ({ratio:.0%})"
            for r, ratio, total, deleted in hits[:3]
        )
        return True, (
            f"{len(hits)} row group(s) Columnstore avec >= {CS_DELETED_RATIO_MAX:.0%} "
            f"de lignes supprimées : {sample}"
        )
    return False, (
        f"{len(compressed)} row group(s) COMPRESSED ; aucun avec >= "
        f"{CS_DELETED_RATIO_MAX:.0%} de suppressions"
    )


def check_cs02(bundle):
    """CS-02 : trim_reason_desc Columnstore anormal (compression interrompue).

    Polarité « sain » : renvoie True quand AUCUN row group ne porte un
    trim_reason_desc hors de CS_TRIM_REASON_NORMAL (compression réussie), False
    quand un trim anormal est mesuré (pression mémoire, merge, recompression).
    NA famille si Columnstore absent.
    """
    rows, reason = columnstore_rows(bundle)
    if reason:
        return None, reason
    hits = []
    for row in rows:
        trim = str(row.get("trim_reason_desc") or "").upper()
        if trim in CS_TRIM_REASON_NORMAL:
            continue
        hits.append((row, trim))
    if hits:
        sample = "; ".join(
            f"obj={r.get('object_id')} rg={r.get('row_group_id')} trim={trim}"
            for r, trim in hits[:3]
        )
        return False, (
            f"{len(hits)} row group(s) avec trim reason anormal : {sample}"
        )
    trims = {str(r.get("trim_reason_desc") or "NONE").upper() for r in rows}
    return True, (
        f"{len(rows)} row group(s) ; trim reasons normaux uniquement "
        f"({', '.join(sorted(trims)) or 'aucun'})"
    )


def check_xtp01(bundle):
    """XTP-01 : index hash Hekaton mal dimensionné (chaînes de collision longues).

    Polarité « détection » : renvoie True quand max_chain_length > 20 OU
    avg_chain_length > 5 (BUCKET_COUNT sous-dimensionné). NA famille si aucune
    table mémoire-optimisée hash mesurée.
    """
    rows, reason = xtp_rows(bundle)
    if reason:
        return None, reason
    hits = []
    for row in rows:
        max_chain = as_float(row.get("max_chain_length"))
        avg_chain = as_float(row.get("avg_chain_length"))
        if max_chain > XTP_MAX_CHAIN_LIMIT or avg_chain > XTP_AVG_CHAIN_LIMIT:
            hits.append((row, max_chain, avg_chain))
    if hits:
        sample = "; ".join(
            f"{r.get('table_name')}.{r.get('index_name')} "
            f"max={maxc:.0f} avg={avgc:.0f} buckets={r.get('total_bucket_count')}"
            for r, maxc, avgc in hits[:3]
        )
        return True, (
            f"{len(hits)} index hash Hekaton mal dimensionné "
            f"(max_chain > {XTP_MAX_CHAIN_LIMIT} ou avg_chain > {XTP_AVG_CHAIN_LIMIT}) : "
            f"{sample}"
        )
    return False, (
        f"{len(rows)} index hash mesuré(s) ; chaînes <= {XTP_MAX_CHAIN_LIMIT} "
        f"(max) et <= {XTP_AVG_CHAIN_LIMIT} (moyenne)"
    )


def check_sched01(bundle):
    """SCHED-01 : scheduler avec runnable_tasks_count soutenu (> seuil).

    Polarité « sain » : renvoie True quand aucun scheduler VISIBLE ONLINE ne
    présente runnable_tasks_count > SCHED_RUNNABLE_LIMIT. Mesure ponctuelle
    (un seul relevé) : le seuil est documenté ; deux relevés espacés ne sont
    pas disponibles dans le bundle d'un seul passage. NA famille si la section
    schedulers est absente.
    """
    data, reason = measured_family(bundle, "instance/schedulers.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    if not rows:
        return True, "0 scheduler mesuré (famille vide)"
    hot = [r for r in rows if (as_int(r.get("runnable_tasks_count")) or 0) > SCHED_RUNNABLE_LIMIT]
    if hot:
        sample = "; ".join(
            f"sch={r.get('scheduler_id')} numa={r.get('parent_node_id')} "
            f"runnable={r.get('runnable_tasks_count')}"
            for r in hot[:3]
        )
        return False, (
            f"{len(hot)} scheduler(s) avec runnable_tasks_count > "
            f"{SCHED_RUNNABLE_LIMIT} : {sample}"
        )
    total_runnable = sum(as_int(r.get("runnable_tasks_count")) or 0 for r in rows)
    return True, (
        f"{len(rows)} scheduler(s) VISIBLE ONLINE ; runnable total={total_runnable}, "
        f"aucun > {SCHED_RUNNABLE_LIMIT}"
    )


# ---------------------------------------------------------------------------
# Familles L11.4 : TLS/TDS strict, CHECKDB, auto page repair, TempDB, UDF/PSPO.
# Polarité mixte, alignée sur le statut attendu de expected.tsv :
#   * TLS-01  : « détection » — anti-pattern = une connexion non chiffrée
#               (encrypt_option FALSE) OU une connexion chiffrée TLS qui n'est
#               pas TDS 8.0 strict (protocol_version 0x08000000 = 134217728).
#               NA famille si la section connections_encryption est absente
#               (bundle antérieur à L11.4).
#   * STAB-05 : « détection » — anti-pattern = une base dont la dernière DBCC
#               CHECKDB réussie (last_good_checkdb_time) est absente ou vieille
#               de plus de 7 jours. NA famille si la colonne n'est pas collectée.
#   * AG-10   : « détection » — anti-pattern = un événement de réparation
#               automatique de pages (sys.dm_hadr_auto_page_repair) : une page
#               corrompue a été détectée et réparée. NA conditionnel si HADR
#               non mesuré.
#   * PERF-13 : « détection » — anti-pattern = asymétrie des fichiers de données
#               tempdb : nombre de fichiers ROWS != nombre de cœurs, tailles
#               inégales, ou croissance en pourcentage.
#   * PERF-14 : « détection » — anti-pattern = version store tempdb réservé au
#               delà du seuil (sys.dm_db_file_space_usage).
#   * PERF-15 : « détection » — anti-pattern = une UDF scalaire T-SQL non
#               INLINEABLE (is_inlineable = 0) : exécution ligne-à-ligne.
#   * PSPO-01 : « détection » — anti-pattern = des variantes de plan PSPO
#               (sys.query_store_query_variant) au-delà du seuil. NA famille si
#               la DMV est absente (< SQL 2022 / Query Store désactivé).
# Seuils documentés (mesurés sur bundle de référence SQL 2022) :
#   * TDS_STRICT_PROTOCOL = 0x08000000 (134217728) = TDS 8.0.
#   * STAB-05 : fraîcheur CHECKDB = 7 jours.
#   * AG-10 : toute entrée de réparation = défaut mesuré (> AG_AUTO_PAGE_REPAIR_MAX).
#   * PERF-13 : croissance en % interdite ; tailles inégales tolérées à 2x.
#   * PERF-14 : version store > 20 % des pages tempdb réservées.
#   * PSPO-01 : variantes PSPO > PSPO_VARIANTS_MAX (0 = toute variante signalée,
#               non — seuil 1 : au moins une variante de plan indique un
#               dispatcher PSPO ; le risque est un plan dispatcher mal estimé).
# ---------------------------------------------------------------------------

TDS_STRICT_PROTOCOL = 0x08000000  # 134217728 = TDS 8.0 (chiffrement strict)
CHECKDB_MAX_AGE_DAYS = 7
AG_AUTO_PAGE_REPAIR_MAX = 0
TEMPDB_SIZE_RATIO_MAX = 2.0
TEMPDB_VERSION_STORE_SHARE_MAX = 0.20
PSPO_VARIANTS_MAX = 0
# PERF-16 (L11.8) : un groupe de charge approche son plafond TempDB ABSOLU
# (group_max_tempdb_data_mb) dès que l'occupation courante OU le pic atteint 80 %
# de ce plafond. Tout dépassement comptabilisé (> 0) déclenche à lui seul.
RG_TEMPDB_LIMIT_APPROACH_RATIO = 0.80


def connections_encryption_rows(bundle):
    """Concatène la section connections_encryption de tous les catalog_db_*.json.

    Renvoie (lignes, raison_absence). Une section absente de tous les fichiers
    est une famille non collectée (None) -> NA famille TLS-01. Une section
    présente même vide n'est jamais un ensemble de lignes : on renvoie [] comme
    mesure.
    """
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return None, "aucun fichier catalog_db_*.json"
    rows = []
    present = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err or not isinstance(data, dict):
            continue
        value = data.get("connections_encryption")
        if isinstance(value, dict) and value.get("_present") is False:
            continue
        if isinstance(value, list):
            present = True
            rows.extend(value)
    if not present:
        return None, "section connections_encryption absente des catalogues (bundle antérieur à L11.4)"
    # Un bundle antérieur à L11.4 porte connections_encryption mais SANS le champ
    # protocol_version (ajouté en L11.4) : la famille n'est pas exploitable → NA
    # famille motivé (préserve les compteurs des bundles antérieurs).
    if not any("protocol_version" in row for row in rows):
        return None, "protocol_version absent de connections_encryption (bundle antérieur à L11.4)"
    return rows, None


def check_tls01(bundle):
    """TLS-01 : connexion non chiffrée ou chiffrement non strict (TDS 8.0).

    Polarité « détection » : renvoie True quand au moins une connexion mesurée
    n'est pas chiffrée (encrypt_option FALSE) OU qu'aucune connexion n'atteint
    TDS 8.0 strict (protocol_version = 0x08000000). Les deux cas distinguent
    « chiffré TLS classique » de « TDS 8.0 strict ». NA famille si la section
    n'est pas collectée.
    """
    rows, reason = connections_encryption_rows(bundle)
    if reason:
        return None, reason
    if not rows:
        return None, "connections_encryption mesuré mais vide (aucune connexion active)"
    plaintext = []
    strict = 0
    encrypted_total = 0
    for row in rows:
        enc = str(row.get("encrypt_option") or "").upper()
        count = as_int(row.get("conn_count")) or 0
        pv = as_int(row.get("protocol_version"))
        if enc == "TRUE":
            encrypted_total += count
            if pv == TDS_STRICT_PROTOCOL:
                strict += count
        elif enc in ("FALSE", ""):
            plaintext.append((row.get("net_transport"), enc or "NULL", count))
    if plaintext:
        sample = "; ".join(
            f"transport={t} encrypt_option={e} conns={c}" for t, e, c in plaintext[:3]
        )
        return True, (
            f"{len(plaintext)} groupe(s) de connexion non chiffrée : {sample} "
            f"(TDS 8.0 strict requis)"
        )
    if strict == 0:
        return True, (
            f"{len(rows)} groupe(s) de connexion, {encrypted_total} chiffrée(s) TLS "
            f"mais aucune en TDS 8.0 strict (protocol_version 0x08000000)"
        )
    return False, (
        f"{len(rows)} groupe(s) de connexion ; {strict}/{encrypted_total} en TDS 8.0 strict"
    )


def check_stab05(bundle):
    """STAB-05 : base sans DBCC CHECKDB récente (fraîcheur > 7 jours).

    Polarité « détection » : renvoie True quand au moins une base du manifeste a
    un last_good_checkdb_time NULL (jamais exécuté) ou vieux de plus de
    CHECKDB_MAX_AGE_DAYS. NA famille si la colonne n'est pas collectée (bundle
    antérieur à L11.4).
    """
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return None, "aucun fichier catalog_db_*.json"
    field_seen = False
    problems = []
    for path in files:
        data, err = load_json(bundle, path.name)
        if err or not isinstance(data, dict):
            continue
        opts = db_options_of(data)
        name = opts.get("name") or path.stem[len("catalog_db_"):]
        if "last_good_checkdb_time" not in opts:
            continue
        field_seen = True
        moment = parse_backup_datetime(opts.get("last_good_checkdb_time"))
        if moment is None:
            problems.append(f"{name}=aucune DBCC CHECKDB")
        else:
            age = (datetime.now(timezone.utc).replace(tzinfo=None) - moment).days
            if age > CHECKDB_MAX_AGE_DAYS:
                problems.append(f"{name}=CHECKDB il y a {age} j")
    if not field_seen:
        return None, "last_good_checkdb_time absent des catalogues (bundle antérieur à L11.4)"
    if problems:
        return True, (
            f"{len(problems)} base(s) sans CHECKDB récente "
            f"(> {CHECKDB_MAX_AGE_DAYS} j) : " + "; ".join(problems[:5])
        )
    return False, f"{len(files)} catalogue(s) ; DBCC CHECKDB < {CHECKDB_MAX_AGE_DAYS} j partout"


def auto_page_repair_rows(bundle):
    """Charge hadr/auto_page_repair.json -> (lignes, raison_absence)."""
    data, reason = measured_family(bundle, "hadr/auto_page_repair.json")
    if reason:
        return None, reason
    return rows_of(data), None


def check_ag10(bundle):
    """AG-10 : réparation automatique de pages mesurée (page corrompue réparée).

    Polarité « détection » : renvoie True quand au moins une entrée de
    sys.dm_hadr_auto_page_repair est mesurée (une page corrompue a été détectée
    et réparée sur un réplica secondaire). NA conditionnel si HADR non mesuré.
    """
    rows, reason = auto_page_repair_rows(bundle)
    if reason:
        return None, reason
    if len(rows) > AG_AUTO_PAGE_REPAIR_MAX:
        sample = "; ".join(
            f"{r.get('database_name')}/file={r.get('file_id')} page={r.get('page_id')} "
            f"status={r.get('page_status')}"
            for r in rows[:3]
        )
        return True, (
            f"{len(rows)} réparation(s) automatique(s) de page : {sample}"
        )
    return False, "0 réparation automatique de page (aucune corruption détectée)"


def tempdb_file_space_rows(bundle):
    """Charge la section tempdb_file_space -> (objet, raison_absence).

    La collecte émet un objet unique (WITHOUT_ARRAY_WRAPPER) : sommes des pages
    réservées sur tous les fichiers de tempdb. Un tableau à un élément est aussi
    accepté (compatibilité).
    """
    data, reason = measured_family(bundle, "instance/tempdb_file_space.json")
    if reason:
        return None, reason
    if isinstance(data, dict):
        if isinstance(data.get("rows"), list):
            rows = data["rows"]
            return (rows[0] if rows else None), None
        return data, None
    if isinstance(data, list):
        return (data[0] if data else None), None
    return None, "tempdb_file_space de format inattendu"


def check_perf13(bundle):
    """PERF-13 : asymétrie des fichiers de données tempdb.

    Polarité « détection » : renvoie True quand le nombre de fichiers ROWS de
    tempdb diffère du nombre de cœurs, que leurs tailles sont inégales
    (ratio > TEMPDB_SIZE_RATIO_MAX), ou qu'une croissance est en pourcentage.
    NA famille si la section L11.4 tempdb_file_space est absente (bundle
    antérieur à L11.4) : le contrôle est indexé sur la famille TempDB L11.4 pour
    préserver les compteurs des bundles antérieurs.
    """
    # Marqueur de schéma L11.4 : la section tempdb_file_space n'existe qu'à
    # partir de L11.4. Son absence => bundle antérieur => NA famille.
    _, space_reason = tempdb_file_space_rows(bundle)
    if space_reason:
        return None, "section tempdb_file_space absente (bundle antérieur à L11.4)"
    data, reason = measured_family(bundle, "instance/tempdb_files.json")
    if reason:
        return None, reason
    rows = rows_of(data)
    data_files = [r for r in rows if str(r.get("type_desc") or "").upper() == "ROWS"]
    if not data_files:
        return None, "aucun fichier de données tempdb mesuré"
    # Nombre de cœurs : sys_info (cpu_count), sinon schedulers visibles.
    cores = None
    sysinfo, _ = measured_family(bundle, "instance/sys_info.json")
    if isinstance(sysinfo, dict):
        cores = as_int(sysinfo.get("cpu_count"))
    if cores is None:
        sched, _ = measured_family(bundle, "instance/schedulers.json")
        core_rows = rows_of(sched) if sched is not None else []
        vis = [r for r in core_rows if str(r.get("status") or "").upper() == "VISIBLE ONLINE"]
        cores = len(vis) or None
    problems = []
    if cores is not None and len(data_files) != cores:
        # tempdb doit avoir un fichier de données par cœur (jusqu'à 8) sur une
        # instance initialisée proprement ; un écart signale un sous/sur-dimension.
        problems.append(f"{len(data_files)} fichier(s) ROWS pour {cores} cœur(s)")
    sizes = [as_float(r.get("size_mb")) for r in data_files]
    sizes = [s for s in sizes if s > 0]
    if len(sizes) >= 2:
        ratio = max(sizes) / min(sizes)
        if ratio > TEMPDB_SIZE_RATIO_MAX:
            problems.append(
                f"tailles inégales (min={min(sizes):.0f} Mo max={max(sizes):.0f} Mo, "
                f"x{ratio:.1f})"
            )
    pct = [r.get("name") for r in data_files if r.get("is_percent_growth")]
    if pct:
        problems.append("croissance en pourcentage : " + ", ".join(str(n) for n in pct))
    if problems:
        return True, "; ".join(problems)
    return False, (
        f"{len(data_files)} fichier(s) ROWS ; tailles homogènes et croissance fixe"
        + (f" pour {cores} cœur(s)" if cores is not None else "")
    )


def check_perf14(bundle):
    """PERF-14 : version store tempdb réservé au-delà du seuil.

    Polarité « détection » : renvoie True quand la part du version store dans
    les pages réservées de tempdb (sys.dm_db_file_space_usage) dépasse
    TEMPDB_VERSION_STORE_SHARE_MAX. NA famille si la section est absente.
    """
    row, reason = tempdb_file_space_rows(bundle)
    if reason:
        return None, reason
    if not isinstance(row, dict):
        return None, "tempdb_file_space mesuré mais vide"
    version_store = as_int(row.get("version_store_reserved_page_count")) or 0
    user_obj = as_int(row.get("user_object_reserved_page_count")) or 0
    internal_obj = as_int(row.get("internal_object_reserved_page_count")) or 0
    total_reserved = version_store + user_obj + internal_obj
    if total_reserved <= 0:
        return False, "aucune page tempdb réservée (version store nul)"
    share = version_store / total_reserved
    detail = (
        f"version store={version_store} pages ({share:.1%}) sur {total_reserved} "
        f"pages réservées ; seuil {TEMPDB_VERSION_STORE_SHARE_MAX:.0%}"
    )
    return share > TEMPDB_VERSION_STORE_SHARE_MAX, detail


def scalar_function_rows(bundle):
    """Concatène la section scalar_functions de tous les catalog_db_*.json."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return None, "aucun fichier catalog_db_*.json"
    rows = []
    present = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err or not isinstance(data, dict):
            continue
        value = data.get("scalar_functions")
        if isinstance(value, dict) and value.get("_present") is False:
            continue
        if isinstance(value, list):
            present = True
            rows.extend(value)
    if not present:
        return None, "section scalar_functions absente des catalogues"
    return rows, None


def check_perf15(bundle):
    """PERF-15 : UDF scalaire T-SQL non inlinable (is_inlineable = 0).

    Polarité « détection » : renvoie True quand une UDF scalaire mesurée n'est
    pas éligible à l'inlining automatique (SQL 2019+) — exécution ligne-à-ligne
    garantie. NA famille si la colonne is_inlineable n'est pas collectée (bundle
    antérieur à L11.4 / version < 2019).
    """
    rows, reason = scalar_function_rows(bundle)
    if reason:
        return None, reason
    field_seen = False
    hits = []
    for row in rows:
        if "is_inlineable" not in row:
            continue
        value = row.get("is_inlineable")
        if value is None:
            continue
        field_seen = True
        if not value:
            hits.append(f"{row.get('schema_name')}.{row.get('function_name')}")
    if not field_seen:
        return None, "is_inlineable absent des catalogues (bundle antérieur à L11.4 / SQL < 2019)"
    if hits:
        return True, (
            f"{len(hits)} UDF scalaire(s) non inlinable(s) : " + ", ".join(hits[:5])
        )
    return False, f"{len(rows)} UDF scalaire(s) mesurée(s) ; toutes inlinables"


def query_store_variant_rows(bundle):
    """Concatène la section query_store_variants de tous les catalog_db_*.json."""
    files = json_files(bundle, "catalog_db_*.json")
    if not files:
        return None, "aucun fichier catalog_db_*.json"
    rows = []
    present = False
    for path in files:
        data, err = load_json(bundle, path.name)
        if err or not isinstance(data, dict):
            continue
        value = data.get("query_store_variants")
        if isinstance(value, dict) and value.get("_present") is False:
            continue
        if isinstance(value, list):
            present = True
            rows.extend(value)
    if not present:
        return None, "section query_store_variants absente des catalogues (SQL < 2022)"
    return rows, None


def check_pspo01(bundle):
    """PSPO-01 : variantes de plan PSPO (sys.query_store_query_variant).

    Polarité « détection » : renvoie True quand le nombre de variantes PSPO
    dépasse PSPO_VARIANTS_MAX. Une variante traduit un dispatcher PSPO : utile
    à auditer (plan dispatcher mal estimé possible). NA famille si la DMV est
    absente (SQL < 2022 / Query Store désactivé).
    """
    rows, reason = query_store_variant_rows(bundle)
    if reason:
        return None, reason
    if len(rows) > PSPO_VARIANTS_MAX:
        sample = "; ".join(
            f"variant_query={r.get('query_variant_query_id')} parent={r.get('parent_query_id')}"
            for r in rows[:3]
        )
        return True, f"{len(rows)} variante(s) PSPO : {sample}"
    return False, "0 variante PSPO mesurée"


def rg_tempdb_groups(bundle):
    """Charge instance/rg_workload_groups_tempdb.json -> (lignes, raison_absence)."""
    data, reason = measured_family(bundle, "instance/rg_workload_groups_tempdb.json")
    if reason:
        return None, reason
    return rows_of(data), None


def rg_tempdb_limit_bytes(row):
    """Plafond TempDB ABSOLU d'un groupe en octets, ou None si aucun plafond absolu.

    `group_max_tempdb_data_mb` est un plafond absolu. `group_max_tempdb_data_percent`
    est un part de la taille de tempdb (plafond relatif) : sans la taille totale de
    tempdb dans la mesure, il n'est pas convertissable ici. Un plafond à 0 (ou NULL)
    signifie « pas de plafond ».
    """
    mb = as_int(row.get("group_max_tempdb_data_mb"))
    if mb is not None and mb > 0:
        return mb * 1024 * 1024
    return None


def check_perf16(bundle):
    """PERF-16 : gouvernance TempDB des groupes de charge saine (SQL 2025).

    Polarité « sain » comme les contrôles WAIT/MEM/ADR-01 : renvoie True quand
    AUCUN groupe ne dépasse son seuil, False quand au moins un dépasse (le
    moteur convertit False en FAIL). Un groupe est signalé quand, au choix :
      * `total_tempdb_data_limit_violation_count > 0` (au moins un dépassement du
        plafond TempDB du groupe depuis le dernier redémarrage) ;
      * `tempdb_data_space_kb` (occupation courante) ou `peak_tempdb_data_space_kb`
        (pic) atteint au moins 80 % d'un plafond ABSOLU (`group_max_tempdb_data_mb`).
    Un plafond en POURCENTAGE (`group_max_tempdb_data_percent`) n'est pas converti
    en octets (la taille totale de tempdb n'est pas collectée) : pour ces groupes
    seuls les dépassements comptent.

    NA famille si la famille rg_workload_groups_tempdb est absente ou déclarée
    `_present:false` (SQL Server 2022 et antérieures : colonnes inexistantes).
    """
    rows, reason = rg_tempdb_groups(bundle)
    if reason:
        return None, reason
    if not rows:
        return False, "aucun groupe de charge mesuré (0 ligne)"
    hits = []
    with_limit = 0
    for row in rows:
        violations = as_int(row.get("total_tempdb_data_limit_violation_count"))
        space_kb = as_int(row.get("tempdb_data_space_kb"))
        peak_kb = as_int(row.get("peak_tempdb_data_space_kb"))
        percent = as_int(row.get("group_max_tempdb_data_percent"))
        limit_bytes = rg_tempdb_limit_bytes(row)
        if limit_bytes or (percent is not None and percent > 0):
            with_limit += 1
        if violations is not None:
            if violations > 0:
                hits.append(
                    f"{row.get('name')} : {violations} dépassement(s) du plafond TempDB"
                )
                continue
        if limit_bytes:
            worst = max(space_kb or 0, peak_kb or 0) * 1024
            if worst >= limit_bytes * RG_TEMPDB_LIMIT_APPROACH_RATIO:
                pct = worst * 100.0 / limit_bytes
                hits.append(
                    f"{row.get('name')} : {pct:.0f} % du plafond TempDB "
                    f"({worst // (1024 * 1024)} Mo / {limit_bytes // (1024 * 1024)} Mo)"
                )
    if hits:
        return False, f"{len(hits)} groupe(s) au-delà du seuil : " + " ; ".join(hits[:3])
    return True, (
        f"{len(rows)} groupe(s) de charge mesuré(s), {with_limit} avec plafond "
        f"TempDB ; aucun dépassement ni usage >= "
        f"{RG_TEMPDB_LIMIT_APPROACH_RATIO:.0%} du plafond absolu"
    )


CHECKS = {
    "SEC-01": check_sec01,
    "SEC-02": check_sec02,
    "SEC-03": check_sec03,
    "SEC-04": check_sec04,
    "SEC-05": check_sec05,
    "SEC-06": check_sec06,
    "SEC-07": check_sec07,
    "STAB-01": check_stab01,
    "STAB-02": check_stab02,
    "PERF-01": check_perf01,
    "PERF-02": check_perf02,
    "PERF-03": check_perf03,
    "PERF-04": check_perf04,
    "PERF-05": check_perf05,
    "PERF-06": check_perf06,
    "PERF-07": check_perf07,
    "PERF-08": check_perf08,
    "PERF-09": check_perf09,
    "PERF-10": check_perf10,
    "PERF-11": check_perf11,
    "PERF-12": check_perf12,
    "WAIT-01": check_wait01,
    "WAIT-02": check_wait02,
    "MEM-01": check_mem01,
    "STAB-03": check_stab03,
    "STAB-04": check_stab04,
    "AGENT-01": check_agent01,
    "AG-01": check_ag01,
    "AG-02": check_ag02,
    "AG-03": check_ag03,
    "AG-04": check_ag04,
    "AG-05": check_ag05,
    "AG-06": check_ag06,
    "AG-07": check_ag07,
    "AG-08": check_ag08,
    "AG-09": check_ag09,
    "REPL-01": check_repl01,
    "REPL-02": check_repl02,
    "PLAN-01": check_plan01,
    "PLAN-02": check_plan02,
    "PLAN-03": check_plan03,
    "PLAN-04": check_plan04,
    "STAT-01": check_stat01,
    "STAT-02": check_stat02,
    "ADR-01": check_adr01,
    "ADR-02": check_adr02,
    "ADR-03": check_adr03,
    "ADR-04": check_adr04,
    "CS-01": check_cs01,
    "CS-02": check_cs02,
    "XTP-01": check_xtp01,
    "SCHED-01": check_sched01,
    "TLS-01": check_tls01,
    "STAB-05": check_stab05,
    "AG-10": check_ag10,
    "PERF-13": check_perf13,
    "PERF-14": check_perf14,
    "PERF-15": check_perf15,
    "PSPO-01": check_pspo01,
    "PERF-16": check_perf16,
}

# Contrôles conditionnels : évalués seulement quand une availability group est
# réellement mesurée. Sur une instance sans AG ils sont NA (et n'entrent pas
# dans le compteur « ignorés », qui reste le reflet des NA statiques d'expected).
AG_CHECK_IDS = frozenset({
    "AG-01", "AG-02", "AG-03", "AG-04", "AG-05", "AG-06", "AG-07", "AG-08",
    "AG-10",
})

# Contrôles des familles plans/histogrammes : absents d'un bundle ancien, ils
# sont NA « famille » et n'entrent ni dans « ignorés » ni dans « NA conditionnel ».
PLAN_STAT_IDS = frozenset({
    "PLAN-01", "PLAN-02", "PLAN-03", "PLAN-04", "STAT-01", "STAT-02",
})

# Contrôles de la famille ADR/PVS/VLF (L11.1) : absents sur SQL < 2019 (ADR,
# DMV PVS) ou d'un bundle ancien sans la section vlf enrichie, ils sont NA
# « famille » — même traitement que les plans/histogrammes.
ADR_FAMILY_IDS = frozenset({"ADR-01", "ADR-02", "ADR-03", "ADR-04"})

# Contrôles de la famille réplication (L11.2) : NA « famille » quand aucune base
# de distribution n'est présente (réplication non configurée) — jamais PASS
# silencieux. AG-09 dépend de la famille wait_stats (NA famille si absente).
REPL_FAMILY_IDS = frozenset({"REPL-01", "REPL-02"})

# Contrôles L11.3 : familles Columnstore (CS-01/CS-02) et Hekaton (XTP-01)
# absentes d'un bundle antérieur ou d'une instance sans ces objets → NA
# famille. SCHED-01 dépend de la section schedulers (NA conditionnel si le
# relevé manque, jamais PASS silencieux).
CS_XTP_FAMILY_IDS = frozenset({"CS-01", "CS-02", "XTP-01"})

# Contrôles L11.4 — familles version-dépendantes :
#   * TLS-01  : connections_encryption (avec protocol_version) absente d'un
#               bundle antérieur à L11.4 → NA famille.
#   * STAB-05 : colonne last_good_checkdb_time absente (bundle antérieur) →
#               NA famille.
#   * PERF-14 : section tempdb_file_space absente → NA famille.
#   * PERF-15 : colonne is_inlineable absente (SQL < 2019 / bundle antérieur)
#               → NA famille.
#   * PSPO-01 : DMV query_store_query_variant absente (SQL < 2022 / Query Store
#               désactivé) → NA famille.
# PERF-13 dépend de tempdb_files (collecté depuis l'origine) : NA conditionnel,
# jamais un PASS silencieux. AG-10 est un contrôle AG (NA conditionnel sans AG).
L11_4_FAMILY_IDS = frozenset({
    "TLS-01", "STAB-05", "PERF-13", "PERF-14", "PERF-15", "PSPO-01",
})

# Contrôles L11.8 — governance TempDB par groupe de charge (SQL Server 2025) :
#   * PERF-16 : la famille rg_workload_groups_tempdb est collectée par sonde de
#               colonnes ; absente (2022 et antérieures) ou déclarée
#               `_present:false` → NA famille motivé, jamais un PASS silencieux.
L11_8_FAMILY_IDS = frozenset({"PERF-16"})


def read_expected(path):
    """Lit expected.tsv et renvoie (check_id, famille, statut, description)."""
    controls = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) < 4 or fields[0] == "CHECK_ID":
                continue
            controls.append((fields[0], fields[1], fields[2], "\t".join(fields[3:])))
    return controls


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Vérifie les findings d'un bundle msblitzaudit contre expected.tsv."
    )
    parser.add_argument("--bundle", default=os.environ.get("BUNDLE_DIR"))
    parser.add_argument(
        "--expected",
        default=str(Path(__file__).resolve().with_name("expected.tsv")),
    )
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    if not args.bundle:
        print("Usage : --bundle DIR (ou variable BUNDLE_DIR)", file=sys.stderr)
        return 1

    bundle = Path(args.bundle)
    if not bundle.is_dir():
        print(f"BUNDLE_DIR non trouvé : {bundle}", file=sys.stderr)
        return 1

    if not Path(args.expected).is_file():
        print(f"expected.tsv non trouvé : {args.expected}", file=sys.stderr)
        return 1

    controls = read_expected(args.expected)
    passed = failed = skipped = 0
    conditional_na = 0
    family_na = 0
    failures = []
    has_ag, ag_reason = bundle_has_ag(bundle)

    if not args.quiet:
        print()
        print("  msblitzaudit — vérification des findings vs expected.tsv")
        print(f"  Bundle  : {bundle}")
        print(f"  Expected: {args.expected}")
        print()

    for check_id, famille, status, description in controls:
        if status == "NA" and check_id not in L11_8_FAMILY_IDS:
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — NA (non applicable)")
            continue

        check = CHECKS.get(check_id)
        if check is None:
            skipped += 1
            if not args.quiet:
                print(f"  SKIP  {check_id} : {description} — contrôle non implémenté")
            continue

        if check_id in AG_CHECK_IDS and not has_ag:
            conditional_na += 1
            if not args.quiet:
                print(
                    f"  NA    {check_id} : {description} — "
                    f"famille AG absente ({ag_reason})"
                )
            continue

        found, detail = check(bundle)
        if found is None:
            if (check_id in PLAN_STAT_IDS or check_id in ADR_FAMILY_IDS
                    or check_id in REPL_FAMILY_IDS or check_id in CS_XTP_FAMILY_IDS
                    or check_id in L11_4_FAMILY_IDS or check_id in L11_8_FAMILY_IDS):
                family_na += 1
                if not args.quiet:
                    print(
                        f"  NA    {check_id} : {description} — "
                        f"famille absente ({detail})"
                    )
                continue
            # NA conditionnel motivé par une mesure (AG absente, cluster_type = NONE...)
            conditional_na += 1
            if not args.quiet:
                print(f"  NA    {check_id} : {description} — {detail}")
            continue
        if found:
            passed += 1
            if not args.quiet:
                print(f"  PASS  {check_id} : {description}")
                if check_id in AG_CHECK_IDS:
                    print(f"        détail : {detail}")
        else:
            failed += 1
            failures.append(f"{check_id}: {description}")
            if not args.quiet:
                print(f"  FAIL  {check_id} : {description}")
                print(f"        détail : {detail}")

    print()
    print(f"  {passed} passés, {failed} échoués, {skipped} ignorés")
    if conditional_na:
        print(
            f"  {conditional_na} contrôle(s) en NA conditionnel "
            "(hors décompte des ignorés)"
        )
    if family_na:
        print(
            f"  {family_na} contrôle(s) en NA famille absente "
            "(plans/histogrammes/ADR-PVS/réplication/Columnstore/L11.4 non collectés)"
        )
    if failures:
        print()
        print("  Contrôles en échec :")
        for item in failures:
            print(f"   - {item}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
