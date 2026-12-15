#!/usr/bin/env python3
"""Preuve de bascule (R5) des contrôles L11.3 : chaque contrôle doit ÉCHOUER
sur un bundle volontairement corrompu, et le harnais DOIT le signaler FAIL.

Couvre CS-01, CS-02, XTP-01, SCHED-01. Vérifie harnais (check_findings.py) et
moteur (ms_report.py --json) pour prouver qu'ils donnent le même verdict.

Usage : python3 proof-l113-corruption.py [BUNDLE_SRC]
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/ms_l11_3")
HARNESS = Path("/root/work/msblitz/collect/tests/mssql/check_findings.py")
ENGINE = Path("/root/work/msblitz/engine/ms_report.py")


def load(path):
    with path.open(encoding="utf-8-sig") as f:
        return json.load(f)


def save(path, data):
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f)


def make_case(name):
    dst = Path(f"/tmp/corrupt_l113_{name}")
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(SRC, dst)
    return dst


def _first_cs_file(bundle):
    for p in sorted(Path(bundle).glob("columnstore_db_*.json")):
        data = load(p)
        if isinstance(data, list) and data:
            return p, data
    return None, None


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
        return None
    for f in data.get("findings", []):
        if f.get("id"):
            pass
    return {f["id"]: f["status"] for f in data.get("findings", [])}


cases = []

# CS-01 : contrôle de DÉTECTION — la bascule consiste à retirer l'anti-pattern
# (suppressions ramenées sous 20 %) ; le contrôle doit alors passer en FAIL.
b = make_case("cs01")
p, data = _first_cs_file(b)
if p:
    for row in data:
        row["deleted_rows"] = 0
        if (row.get("total_rows") or 0) <= 0:
            row["total_rows"] = 1000
    save(p, data)
cases.append(("CS-01", b))

# CS-02 : injecter un trim reason anormal sur un row group.
b = make_case("cs02")
p, data = _first_cs_file(b)
if p:
    data[0]["trim_reason_desc"] = "MEMORY_LIMITATION"
    save(p, data)
cases.append(("CS-02", b))

# XTP-01 : contrôle de DÉTECTION — retirer l'anti-pattern (chaînes sous le
# seuil) ; le contrôle doit alors passer en FAIL.
b = make_case("xtp01")
for q in sorted(Path(b).glob("xtp_db_*.json")):
    d = load(q)
    if isinstance(d, list) and d:
        for row in d:
            row["max_chain_length"] = 1
            row["avg_chain_length"] = 0
        save(q, d)
        break
cases.append(("XTP-01", b))

# SCHED-01 : rendre un scheduler runnable (corruption).
b = make_case("sched01")
sd = load(b / "instance/schedulers.json")
if isinstance(sd, list) and sd:
    sd[0]["runnable_tasks_count"] = 9
else:
    sd = [{"scheduler_id": 0, "parent_node_id": 0, "cpu_id": 0,
           "status": "VISIBLE ONLINE", "active_workers_count": 1,
           "runnable_tasks_count": 9, "pending_disk_io_count": 0}]
save(b / "instance/schedulers.json", sd)
cases.append(("SCHED-01", b))

ok = True
print("  Preuve de bascule L11.3 (harnais ET moteur doivent basculer en FAIL)")
for cid, bundle in cases:
    out = run_harness(bundle)
    st_h = harness_status(out, cid)
    eng = run_engine(bundle)
    st_e = (eng or {}).get(cid, "ABSENT")
    ok_case = st_h == "FAIL" and st_e == "FAIL"
    if not ok_case:
        ok = False
    verdict = "OK" if ok_case else "ÉCHEC DE LA PREUVE"
    print(f"  {cid:9s} harnais={st_h:5s} moteur={st_e:5s} [{verdict}]")
    for i, line in enumerate(out.splitlines()):
        if line.strip().startswith("FAIL  " + cid):
            det = out.splitlines()[i + 1].strip() if i + 1 < len(out.splitlines()) else ""
            print(f"            {det}")

print("RESULT:", "PASSED" if ok else "FAILED")
sys.exit(0 if ok else 1)