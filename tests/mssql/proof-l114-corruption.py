#!/usr/bin/env python3
"""Preuve de bascule (R5) des contrôles L11.4 : chaque nouveau contrôle doit
basculer en FAIL sur un bundle volontairement corrompu, et le harnais ET le
moteur doivent donner le même verdict.

Couvre TLS-01, STAB-05, AG-10, PERF-13, PERF-14, PERF-15, PSPO-01.

Pour un contrôle de DÉTECTION (renvoie True quand l'anti-pattern est mesuré),
la bascule consiste à RETIRER l'anti-pattern : le contrôle doit alors passer en
FAIL. AG-10 est conditionnel (famille AG) : le bundle L11.4 n'a pas d'AG, on
injecte donc une topologie AG + une entrée de réparation (PASS) puis une
topologie AG sans réparation (FAIL).

Usage : python3 proof-l114-corruption.py [BUNDLE_SRC]
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/ms_l11_4")
HARNESS = Path("/root/work/msblitz/collect/tests/mssql/check_findings.py")
ENGINE = Path("/root/work/msblitz/engine/ms_report.py")


def load(path):
    with path.open(encoding="utf-8-sig") as f:
        return json.load(f)


def save(path, data):
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f)


def make_case(name):
    dst = Path(f"/tmp/corrupt_l114_{name}")
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(SRC, dst)
    return dst


def catalog_files(bundle):
    return sorted(Path(bundle).glob("catalog_db_*.json"))


def run_harness(bundle):
    return subprocess.run(
        [sys.executable, str(HARNESS), "--bundle", str(bundle)],
        capture_output=True, text=True,
    ).stdout


def harness_status(out, cid):
    for line in out.splitlines():
        s = line.strip()
        if s.startswith(("PASS  " + cid, "FAIL  " + cid, "NA    " + cid, "SKIP  " + cid)):
            return s.split()[0]
    return "ABSENT"


def run_engine(bundle):
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "--bundle", str(bundle), "--json"],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return {}
    return {f["id"]: f["status"] for f in data.get("findings", [])}


def engine_detail(bundle, cid):
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "--bundle", str(bundle), "--json"],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return ""
    for f in data.get("findings", []):
        if f.get("id") == cid:
            return f.get("evidence", "")
    return ""


cases = []

# TLS-01 : toutes les connexions en TDS 8.0 strict (plus d'anti-pattern) → FAIL.
b = make_case("tls01")
for path in catalog_files(b):
    data = load(path)
    if isinstance(data, dict) and isinstance(data.get("connections_encryption"), list):
        for row in data["connections_encryption"]:
            row["encrypt_option"] = "TRUE"
            row["protocol_version"] = 0x08000000
        save(path, data)
cases.append(("TLS-01", b))

# STAB-05 : CHECKDB récent partout (plus d'anti-pattern) → FAIL.
b = make_case("stab05")
from datetime import datetime, timezone
now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
for path in catalog_files(b):
    data = load(path)
    if isinstance(data, dict) and isinstance(data.get("db_options"), dict):
        data["db_options"]["last_good_checkdb_time"] = now
        save(path, data)
cases.append(("STAB-05", b))

# PERF-13 : tempdb symétrique, croissance fixe (plus d'anti-pattern) → FAIL.
b = make_case("perf13")
d = load(b / "instance/tempdb_files.json")
rows = d if isinstance(d, list) else d.get("rows", [])
rows_data = [r for r in rows if r.get("type_desc") == "ROWS"]
rows_log = [r for r in rows if r.get("type_desc") == "LOG"]
# Nombre de cœurs = 2 (coupe à 2 fichiers ROWS), tailles égalisées, croissance fixe.
for r in rows_data:
    r["size_mb"] = 8
    r["is_percent_growth"] = False
    r["growth"] = 8192
save(b / "instance/tempdb_files.json", rows_data[:2] + rows_log)
cases.append(("PERF-13", b))

# PERF-14 : version store sous le seuil (plus d'anti-pattern) → FAIL.
b = make_case("perf14")
# Le bundle L11.4 est déjà sain (version store 0 %) → pour prouver la bascule on
# part d'un état corrompu sain, donc on écrit explicitement un version store nul.
save(b / "instance/tempdb_file_space.json", {
    "version_store_reserved_page_count": 0,
    "user_object_reserved_page_count": 100,
    "internal_object_reserved_page_count": 100,
    "unallocated_extent_page_count": 1000,
    "mixed_extent_page_count": 10,
    "file_count": 3,
})
cases.append(("PERF-14", b))

# PERF-15 : toutes les UDF inlinables (plus d'anti-pattern) → FAIL.
b = make_case("perf15")
for path in catalog_files(b):
    data = load(path)
    if isinstance(data, dict) and isinstance(data.get("scalar_functions"), list):
        for row in data["scalar_functions"]:
            row["is_inlineable"] = True
            row["inline_type"] = 1
        save(path, data)
cases.append(("PERF-15", b))

# PSPO-01 : aucune variante de plan (plus d'anti-pattern) → FAIL.
b = make_case("pspo01")
for path in catalog_files(b):
    data = load(path)
    if isinstance(data, dict) and isinstance(data.get("query_store_variants"), list):
        data["query_store_variants"] = []
        save(path, data)
cases.append(("PSPO-01", b))

# AG-10 : le bundle L11.4 n'a pas d'AG. Cas A : AG + réparation → PASS.
# Cas B : AG sans réparation → FAIL. On prouve le FAIL (bascule).
b = make_case("ag10")
save(b / "hadr/ag_topology.json", [
    {
        "ag_name": "ag_proof", "group_id": "00000000-0000-0000-0000-0000000000ff",
        "cluster_type_desc": "NONE",
        "replicas": [
            {"replica_server_name": "msag1", "role_desc": "PRIMARY",
             "connected_state_desc": "CONNECTED", "operational_state_desc": "ONLINE",
             "synchronization_health_desc": "HEALTHY",
             "availability_mode_desc": "SYNCHRONOUS_COMMIT", "failover_mode_desc": "MANUAL",
             "seeding_mode_desc": "AUTOMATIC"},
        ],
        "listeners": [],
    },
])
# Cas B : auto_page_repair vide => AG-10 FAIL.
save(b / "hadr/auto_page_repair.json", [])
cases.append(("AG-10", b))

ok = True
print("  Preuve de bascule L11.4 (harnais ET moteur doivent basculer en FAIL)")
for cid, bundle in cases:
    out = run_harness(bundle)
    st_h = harness_status(out, cid)
    eng = run_engine(bundle)
    st_e = eng.get(cid, "ABSENT")
    ok_case = st_h == "FAIL" and st_e == "FAIL"
    if not ok_case:
        ok = False
    verdict = "OK" if ok_case else "ÉCHEC DE LA PREUVE"
    print(f"  {cid:9s} harnais={st_h:5s} moteur={st_e:5s} [{verdict}]")
    det = engine_detail(bundle, cid)
    if det:
        print(f"            {det[:140]}")

print("RESULT:", "PASSED" if ok else "FAILED")
sys.exit(0 if ok else 1)
