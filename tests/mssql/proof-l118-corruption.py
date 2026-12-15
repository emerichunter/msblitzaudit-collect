#!/usr/bin/env python3
"""Preuve de bascule (R5) du contrôle L11.8 : PERF-16 (gouvernance TempDB RG).

Le bundle de référence est collecté sur SQL Server 2022 : les colonnes TempDB de
Resource Governor n'existent pas, PERF-16 y sort en NA famille. Pour prouver que
le contrôle n'est pas une décoration, on injecte dans une copie du bundle la
famille `instance/rg_workload_groups_tempdb.json` telle que la produirait
SQL Server 2025, puis on vérifie que le harnais ET le moteur basculent.

POLARITÉ — PERF-16 est un contrôle de polarité « sain », comme WAIT/MEM/ADR-01 :
`found=True` = aucun anti-pattern. Le harnais (`check_findings.py`) et le moteur
(`ms_report.py`) l'affichent tous deux `True -> PASS`, `False -> FAIL`. Un
bundle sain sort donc PASS des deux outils, un bundle qui dépasse son plafond
TempDB sort FAIL des deux. La preuve exige l'accord des deux et la bascule.

Cas :
  1. groupes sans plafond, zéro dépassement          -> PASS (sain)
  2. un dépassement compté (> 0)                      -> FAIL (bascule)
  3. pic TempDB >= 80 % d'un plafond absolu           -> FAIL (bascule)
  4. occupation 90 % d'un plafond absolu              -> FAIL (bascule)
  5. pic 50 % d'un plafond absolu, zéro dépassement   -> PASS (contre-épreuve)
  6. plafond en POURCENTAGE seul, zéro dépassement    -> PASS (non converti)
  7. famille `_present:false` (2022)                  -> NA famille (motivé)

Usage : python3 proof-l118-corruption.py [BUNDLE_SRC]
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/ms_l11_8")
HARNESS = Path(__file__).resolve().with_name("check_findings.py")
EXPECTED_SRC = HARNESS.with_name("expected.tsv")
ENGINE = Path("/root/work/msblitz/engine/ms_report.py")
CHECK_ID = "PERF-16"


def make_case(name):
    dst = Path(tempfile.mkdtemp(prefix=f"l118_{name}_"))
    for path in SRC.rglob("*"):
        if path.is_file():
            rel = path.relative_to(SRC)
            target = dst / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
    return dst


def write_family(bundle, payload):
    path = Path(bundle) / "instance" / "rg_workload_groups_tempdb.json"
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle)


def group(name, group_id, max_mb=None, max_pct=None, space_kb=None,
          peak_kb=None, violations=None):
    return {
        "name": name,
        "group_id": group_id,
        "pool_id": 2,
        "group_max_tempdb_data_mb": max_mb,
        "group_max_tempdb_data_percent": max_pct,
        "tempdb_data_space_kb": space_kb,
        "peak_tempdb_data_space_kb": peak_kb,
        "total_tempdb_data_limit_violation_count": violations,
    }


def proof_expected():
    """Copie d'expected.tsv où PERF-16 est attendu PASS (finding planté).

    Le bundle de référence écrit PERF-16 « NA » : le harnais l'ignore alors et
    l'on ne verrait jamais le verdict réel. On force « PASS » (= attendre le
    finding) ; un bundle violé sort donc PASS, un bundle sain FAIL — la polarité
    de détection du harnais.
    """
    lines = EXPECTED_SRC.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        fields = line.split("\t")
        if fields and fields[0] == CHECK_ID:
            fields[2] = "PASS"
            line = "\t".join(fields)
        out.append(line)
    path = Path(tempfile.mkdtemp(prefix="l118_expected_")) / "expected.tsv"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return path


def run_harness(bundle, expected):
    return subprocess.run(
        [sys.executable, str(HARNESS), "--bundle", str(bundle), "--expected", str(expected)],
        capture_output=True, text=True,
    ).stdout


def harness_verdict(out, cid):
    for line in out.splitlines():
        parts = line.split()
        word = parts[0] if parts else ""
        if len(parts) >= 2 and word in ("PASS", "FAIL", "SKIP", "NA") and parts[1] == cid:
            return word
    return "ABSENT"


def engine_verdict(bundle, cid):
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "--bundle", str(bundle), "--json"],
        capture_output=True, text=True,
    )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return "ABSENT", ""
    for finding in data.get("findings", []):
        if finding.get("id") == cid:
            return finding.get("status", "ABSENT"), finding.get("evidence", "")
    return "ABSENT", ""


cases = []

# 1. Groupes sans plafond, aucun dépassement -> sain : harnais FAIL, moteur PASS.
b = make_case("sain")
write_family(b, [
    group("default", 2, violations=0, space_kb=1024, peak_kb=2048),
    group("internal", 1, violations=0),
])
cases.append((CHECK_ID, b, "sain", "aucun plafond, 0 dépassement (PASS attendu)"))

# 2. Un dépassement compté -> bascule : harnais PASS, moteur FAIL.
b = make_case("violation")
write_family(b, [
    group("default", 2, max_mb=512, violations=3, space_kb=100, peak_kb=200),
])
cases.append((CHECK_ID, b, "hit", "total_tempdb_data_limit_violation_count=3"))

# 3. Pic >= 80 % d'un plafond absolu -> bascule.
b = make_case("peak")
write_family(b, [
    group("default", 2, max_mb=100, violations=0, space_kb=40000, peak_kb=85000),
])
cases.append((CHECK_ID, b, "hit", "pic 85000 Ko >= 80 % de 100 Mo"))

# 4. Occupation courante 90 % d'un plafond absolu -> bascule.
b = make_case("space")
write_family(b, [
    group("default", 2, max_mb=200, violations=0, space_kb=184320, peak_kb=190000),
])
cases.append((CHECK_ID, b, "hit", "occupation 180 Mo >= 80 % de 200 Mo"))

# 5. Pic 50 % d'un plafond absolu -> contre-épreuve (sain).
b = make_case("half")
write_family(b, [
    group("default", 2, max_mb=100, violations=0, space_kb=10000, peak_kb=51200),
])
cases.append((CHECK_ID, b, "sain", "pic 50 Mo < 80 % de 100 Mo"))

# 6. Plafond en pourcentage seul, 0 dépassement -> sain (non converti).
b = make_case("percent")
write_family(b, [
    group("default", 2, max_pct=50, violations=0, space_kb=999999, peak_kb=999999),
])
cases.append((CHECK_ID, b, "sain", "plafond % non converti, 0 dépassement"))

# 7. Famille déclarée absente (SQL 2022) -> NA famille dans les deux outils.
b = make_case("absent")
write_family(b, {
    "_family": "rg_workload_groups_tempdb",
    "_present": False,
    "_reason": "colonnes TempDB de gouvernance absentes (SQL Server < 2025)",
})
cases.append((CHECK_ID, b, "absent", "famille _present:false"))

EXPECTED = proof_expected()

ok = True
print("  Preuve de bascule L11.8 — PERF-16 (harnais = moteur : PASS sain / FAIL violation)")
for cid, bundle, kind, label in cases:
    out = run_harness(bundle, EXPECTED)
    st_h = harness_verdict(out, cid)
    st_e, evidence = engine_verdict(bundle, cid)
    # Harnais et moteur partagent la polarité « sain » de cette famille :
    # un bundle sain sort PASS des deux, un bundle violé sort FAIL des deux.
    if kind == "hit":
        good = (st_h == "FAIL" and st_e == "FAIL")
    elif kind == "sain":
        good = (st_h == "PASS" and st_e == "PASS")
    else:  # absent
        good = (st_h == "NA" and st_e == "NA")
    ok = ok and good
    print(f"  {'OK ' if good else 'KO '} {cid} [{kind:6s}] harnais={st_h:5s} "
          f"moteur={st_e:5s} — {label}")
    if evidence:
        print(f"            {evidence[:140]}")

print("RESULT:", "PASSED" if ok else "FAILED")
sys.exit(0 if ok else 1)
