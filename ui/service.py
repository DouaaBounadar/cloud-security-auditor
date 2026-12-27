"""Adaptateurs de présentation. Les calculs restent dans les agents."""
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from agents.agent4_orchestrator import run_agent4_verification
from orchestrator import run_full_audit, run_verification_for_existing_run
from ui.examples import SAMPLE_RUN1_PATH, _build_showcase_payload


def demo(extended=True, external=False):
    payload = (_build_showcase_payload() if extended else
               json.loads(SAMPLE_RUN1_PATH.read_text(encoding="utf8")))
    return {"is_demo": True, "agent3": payload,
            "agent4": run_agent4_verification(payload, use_openai=external)}


def read_rows(sql, params=()):
    path = Path(os.getenv("DATABASE_PATH") or "data/audit_history.db")
    if not path.is_file():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(sql, params)]


def runs():
    return read_rows("""SELECT r.id, r.started_at, r.status, r.account_id,
                       s.id AS snapshot_id, s.is_simulated
                       FROM collection_runs r JOIN snapshots s ON s.run_id=r.id
                       ORDER BY r.id DESC""")


def baseline_warnings(snapshot_id):
    """Raisons de ne pas prendre cet instantané pour référence sans confirmation."""
    warnings = []
    for row in read_rows("""SELECT r.status, s.is_simulated FROM collection_runs r
                         JOIN snapshots s ON s.run_id=r.id WHERE s.id=?""", (snapshot_id,)):
        if row["status"] != "COMPLETED":
            warnings.append(f"la collecte est {row['status']}, des ressources peuvent manquer.")
        if row["is_simulated"]:
            warnings.append("il provient d’une simulation.")
    return warnings


def history(row):
    rid = row["id"]
    snap = read_rows("SELECT payload_json FROM snapshots WHERE id=?", (row["snapshot_id"],))[0]
    scores = read_rows("SELECT * FROM risk_assessments WHERE run_id=? ORDER BY score DESC", (rid,))
    for item in scores:
        item["factors"] = json.loads(item.pop("factors_json"))
    a2 = {}
    run_row = read_rows("SELECT summary_json FROM collection_runs WHERE id=?", (rid,))
    saved_status = json.loads(run_row[0]["summary_json"] or "{}").get("agent2", {}) if run_row else {}
    for section, table, field in [("drift_analysis", "drifts", "diff"),
                                  ("security_analysis", "findings", "details")]:
        items = read_rows(f"SELECT * FROM {table} WHERE run_id=?", (rid,))
        for item in items:
            item[field] = json.loads(item.pop(field + "_json"))
        a2[section] = {table: items, "status": "Archives · statut non conservé",
                       **saved_status.get(section, {})}
    recs = read_rows("SELECT * FROM recommendations WHERE run_id=?", (rid,))
    for rec in recs:
        raw_steps = rec.pop("remediation_steps_json", "[]")
        try:
            rec["remediation_steps"] = json.loads(raw_steps) if raw_steps else []
        except (json.JSONDecodeError, TypeError, ValueError):
            rec["remediation_steps"] = []
    report = {"run_id": rid, "snapshot_id": row["snapshot_id"],
              "agent1": json.loads(snap["payload_json"]), "agent2": a2,
              "agent3": {"assessments": scores}, "recommendations": recs, "archive": row}
    # Table absente des bases antérieures : lecture seule, donc aucune migration ici.
    if read_rows("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent4_reports'"):
        for saved in read_rows("SELECT payload_json FROM agent4_reports WHERE run_id=?", (rid,)):
            report["agent4"] = json.loads(saved["payload_json"])
    return report


def replay(row, persist, **options):
    data = history(row)
    data.update(run_verification_for_existing_run(
        row["id"], save_to_db=persist, **options))
    return data


def scan(**options):
    return run_full_audit(**options)


def level(item):
    return item.get("level") or item.get("risk_level") or "Non fourni"


def axes(item):
    return [item.get("factors", {}).get(key, item.get("score_" + key.lower()))
            for key in "GEI"]
