#!/usr/bin/env python3
"""Preuve de bascule (R5) des contrôles L11.2 : chaque contrôle doit ÉCHOUER
sur un bundle volontairement corrompu, et le harnais doit le signaler FAIL.

Usage : python3 proof-l112-corruption.py BUNDLE_SRC
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/ms_l11_2")
HARNESS = Path("/root/work/msblitz/collect/tests/mssql/check_findings.py")


def load(path):
    with path.open(encoding="utf-8-sig") as f:
        return json.load(f)


def save(path, data):
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f)


def make_case(name):
    dst = Path(f"/tmp/corrupt_l112_{name}")
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(SRC, dst)
    return dst


def run(bundle):
    out = subprocess.run(
        [sys.executable, str(HARNESS), "--bundle", str(bundle)],
        capture_output=True, text=True,
    ).stdout
    return out


def status_of(out, cid):
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("PASS  " + cid) or s.startswith("FAIL  " + cid) or s.startswith("NA    " + cid) or s.startswith("SKIP  " + cid):
            return s.split()[0]
    return "ABSENT"


cases = []

# AG-07 : file d'envoi énorme.
b = make_case("ag07")
d = load(b / "hadr/replica_states.json")
for row in d:
    if row.get("replica_server_name") == "msag2":
        row["log_send_queue_size"] = 999999999
save(b / "hadr/replica_states.json", d)
cases.append(("AG-07", b))

# AG-08 : un secondaire retient un LWM inférieur au max.
b = make_case("ag08")
d = load(b / "hadr/replica_states.json")
for row in d:
    if row.get("replica_server_name") == "msag2":
        row["low_water_mark_for_ghosts"] = 1
save(b / "hadr/replica_states.json", d)
cases.append(("AG-08", b))

# AG-09 : attente Parallel Redo dominante.
b = make_case("ag09")
d = load(b / "instance/wait_stats.json")
rows = d if isinstance(d, list) else d.get("rows", [])
rows.append({"wait_type": "PARALLEL_REDO_TRAN_TURN", "wait_time_ms": 999999999, "waiting_tasks_count": 5})
save(b / "instance/wait_stats.json", d)
cases.append(("AG-09", b))

# REPL-01 : backlog retiré (détection : plus d'anti-pattern → FAIL).
b = make_case("repl01")
d = load(b / "repl/distribution_status.json")
for row in d:
    row["UndelivCmdsInDistDB"] = 0
save(b / "repl/distribution_status.json", d)
cases.append(("REPL-01", b))

# REPL-02 : immediate_sync / allow_anonymous retirés.
b = make_case("repl02")
d = load(b / "repl/publications.json")
for row in d:
    row["immediate_sync"] = False
    row["allow_anonymous"] = False
save(b / "repl/publications.json", d)
cases.append(("REPL-02", b))

ok = True
for cid, bundle in cases:
    out = run(bundle)
    st = status_of(out, cid)
    verdict = "OK" if st == "FAIL" else "ÉCHEC DE LA PREUVE"
    if st != "FAIL":
        ok = False
    print(f"  {cid} sur {bundle.name} -> {st}  [{verdict}]")
    # Montre le détail de la ligne FAIL
    for line in out.splitlines():
        if line.strip().startswith("FAIL  " + cid):
            nxt = out.splitlines()[out.splitlines().index(line) + 1] if False else None
    for i, line in enumerate(out.splitlines()):
        if line.strip().startswith("FAIL  " + cid):
            det = out.splitlines()[i + 1].strip() if i + 1 < len(out.splitlines()) else ""
            print(f"        {det}")

print("RESULT:", "PASSED" if ok else "FAILED")
sys.exit(0 if ok else 1)
