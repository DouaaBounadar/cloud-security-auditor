
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from dotenv import load_dotenv

load_dotenv(dotenv_path=".env")

VALID_RUN_STATUSES = {"COMPLETED", "PARTIAL", "DENIED", "ERROR"}
VALID_SOURCE_STATUSES = {
    "COMPLETED",
    "PARTIAL",
    "DENIED",
    "ERROR",
    "NOT_CONFIGURED",
    "NOT_APPLICABLE",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_db_path(db_path: str | Path | None = None) -> Path:
    """Résout le chemin du fichier SQLite."""
    raw = db_path or os.getenv("DATABASE_PATH") or "data/audit_history.db"
    path = Path(raw)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    """Ouvre une connexion SQLite avec clés étrangères activées."""
    conn = sqlite3.connect(get_db_path(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str | Path | None = None) -> Path:
    """Crée les tables du stockage central MVP si elles n'existent pas."""
    resolved = get_db_path(db_path)
    with get_connection(resolved) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS collection_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_uid TEXT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                account_id TEXT,
                region TEXT,
                identity_arn TEXT,
                services_attempted_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'ERROR',
                summary_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS collection_errors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'boto3',
                service TEXT NOT NULL,
                operation TEXT NOT NULL,
                error_code TEXT,
                error_message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ERROR',
                created_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                is_simulated INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS resources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                snapshot_id INTEGER NOT NULL,
                resource_id TEXT NOT NULL,
                arn TEXT,
                resource_type TEXT NOT NULL,
                service TEXT NOT NULL,
                region TEXT,
                account_id TEXT,
                source_tool TEXT NOT NULL DEFAULT 'boto3',
                collected_at TEXT NOT NULL,
                properties_json TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE,
                FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS baselines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                snapshot_id INTEGER NOT NULL,
                approved_at TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                notes TEXT,
                FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                snapshot_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                framework TEXT,
                severity TEXT NOT NULL,
                status_code TEXT NOT NULL,
                resource_id TEXT,
                title TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE,
                FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS drifts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                baseline_id INTEGER,
                snapshot_id INTEGER NOT NULL,
                resource_id TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                change_type TEXT NOT NULL,
                is_approved INTEGER NOT NULL DEFAULT 0,
                diff_json TEXT NOT NULL,
                detected_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE,
                FOREIGN KEY (baseline_id) REFERENCES baselines(id) ON DELETE SET NULL,
                FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS risk_assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                target_type TEXT NOT NULL,
                target_ref TEXT NOT NULL,
                score REAL NOT NULL,
                level TEXT NOT NULL,
                factors_json TEXT NOT NULL,
                justification TEXT NOT NULL,
                assessed_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS recommendations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                target_ref TEXT,
                title TEXT NOT NULL,
                explanation TEXT NOT NULL,
                remediation_steps_json TEXT NOT NULL,
                approval_status TEXT NOT NULL DEFAULT 'PENDING',
                decided_by TEXT,
                decided_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (run_id) REFERENCES collection_runs(id) ON DELETE CASCADE
            );
            """
        )
    return resolved


def save_cartography_result(
    scan_result: dict[str, Any],
    is_simulated: bool = False,
    db_path: str | Path | None = None,
) -> dict[str, int]:
    """Enregistre le résultat complet d'Agent 1 (run, snapshot, ressources, erreurs)."""
    init_db(db_path)

    metadata = scan_result.get("scan_metadata", {})
    service_statuses = scan_result.get("service_statuses", {})
    resources = scan_result.get("resources", [])
    errors = scan_result.get("errors", [])
    summary = scan_result.get("collection_summary", {})

    status = metadata.get("status", "ERROR")
    if status not in VALID_RUN_STATUSES:
        status = "ERROR"

    started_at = metadata.get("started_at") or _utc_now()
    finished_at = metadata.get("finished_at") or _utc_now()

    identity = metadata.get("identity") or {}

    identity_arn = (
        metadata.get("identity_arn")
        or metadata.get("caller_arn")
        or identity.get("Arn")
    )

    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO collection_runs (
                scan_uid, started_at, finished_at, account_id, region,
                identity_arn, services_attempted_json, status, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                metadata.get("scan_id"),
                started_at,
                finished_at,
                metadata.get("account_id"),
                metadata.get("region"),
                identity_arn,
                json.dumps(service_statuses, ensure_ascii=False),
                status,
                json.dumps(summary, ensure_ascii=False),
            ),
        )
        run_id = int(cur.lastrowid)

        snap_cur = conn.execute(
            """
            INSERT INTO snapshots (run_id, created_at, is_simulated, payload_json)
            VALUES (?, ?, ?, ?)
            """,
            (
                run_id,
                finished_at,
                1 if is_simulated else 0,
                json.dumps(scan_result, ensure_ascii=False),
            ),
        )
        snapshot_id = int(snap_cur.lastrowid)

        for res in resources:
            conn.execute(
                """
                INSERT INTO resources (
                    run_id, snapshot_id, resource_id, arn, resource_type,
                    service, region, account_id, source_tool, collected_at, properties_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    snapshot_id,
                    res.get("resource_id", "unknown"),
                    res.get("arn"),
                    res.get("resource_type", "unknown"),
                    res.get("service", "unknown"),
                    res.get("region"),
                    res.get("account_id"),
                    res.get("source", "boto3"),
                    res.get("collected_at") or finished_at,
                    json.dumps(res.get("properties", {}), ensure_ascii=False),
                ),
            )

        for err in errors:
            err_status = err.get("status", "ERROR")
            if err_status not in VALID_SOURCE_STATUSES:
                err_status = "ERROR"
            conn.execute(
                """
                INSERT INTO collection_errors (
                    run_id, source_type, service, operation,
                    error_code, error_message, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    err.get("source", "boto3"),
                    err.get("service", "unknown"),
                    err.get("operation", "unknown"),
                    err.get("error_code") or err.get("code"),
                    err.get("error_message") or err.get("message") or "",
                    err_status,
                    err.get("timestamp") or err.get("occurred_at") or finished_at,
                ),
            )

    return {"run_id": run_id, "snapshot_id": snapshot_id}


def approve_baseline(
    snapshot_id: int,
    approved_by: str,
    name: str = "default",
    notes: str | None = None,
    db_path: str | Path | None = None,
) -> int:
    """Enregistre explicitement un snapshot validé comme baseline approuvée."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO baselines (name, snapshot_id, approved_at, approved_by, notes)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                snapshot_id = excluded.snapshot_id,
                approved_at = excluded.approved_at,
                approved_by = excluded.approved_by,
                notes = excluded.notes
            """,
            (name, snapshot_id, _utc_now(), approved_by, notes),
        )
        return int(cur.lastrowid)


def get_active_baseline(
    name: str = "default",
    db_path: str | Path | None = None,
) -> dict[str, Any] | None:
    """Retourne la baseline approuvée ou None si aucune n'a encore été validée."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM baselines WHERE name = ?",
            (name,),
        ).fetchone()
        return dict(row) if row else None


def get_snapshot_resources(
    snapshot_id: int,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Retourne les ressources normalisées associées à un snapshot."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM resources WHERE snapshot_id = ? ORDER BY service, resource_type, resource_id",
            (snapshot_id,),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["properties"] = json.loads(item.pop("properties_json"))
            results.append(item)
        return results


def list_recent_runs(
    limit: int = 10,
    db_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Retourne les dernières exécutions enregistrées."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM collection_runs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
