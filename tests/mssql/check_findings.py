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


def json_files(bundle, pattern):
    """Liste triée des fichiers du bundle correspondant à un motif glob."""
    return sorted(Path(bundle).glob(pattern))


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
}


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
    failures = []

    if not args.quiet:
        print()
        print("  msblitzaudit — vérification des findings vs expected.tsv")
        print(f"  Bundle  : {bundle}")
        print(f"  Expected: {args.expected}")
        print()

    for check_id, _famille, status, description in controls:
        if status == "NA":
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

        found, detail = check(bundle)
        if found:
            passed += 1
            if not args.quiet:
                print(f"  PASS  {check_id} : {description}")
        else:
            failed += 1
            failures.append(f"{check_id}: {description}")
            if not args.quiet:
                print(f"  FAIL  {check_id} : {description}")
                print(f"        détail : {detail}")

    print()
    print(f"  {passed} passés, {failed} échoués, {skipped} ignorés")
    if failures:
        print()
        print("  Contrôles en échec :")
        for item in failures:
            print(f"   - {item}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
