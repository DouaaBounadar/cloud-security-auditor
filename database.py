
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from dotenv import load_dotenv

from collection_status import is_unavailable as _is_unavailable, mark_unverified

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env", override=False)

VALID_RUN_STATUSES = {"COMPLETED", "PARTIAL", "DENIED", "ERROR"}
VALID_SOURCE_STATUSES = {
    "COMPLETED",
    "PARTIAL",
    "DENIED",
    "ERROR",
    "NOT_CONFIGURED",
    "NOT_APPLICABLE",
}
# Services AWS dont l'inventaire ne dépend pas des régions sélectionnées.
GLOBAL_SERVICES = {"iam", "s3"}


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


def _json_list(raw: str | None) -> list[Any]:
    """Décode une liste JSON optionnelle ; retourne [] si absente ou invalide."""
    try:
        value = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _add_column_if_missing(conn: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
    """Migration légère non destructive pour les bases créées avant l'ajout d'une colonne."""
    existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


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
                regions_json TEXT,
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
                service TEXT,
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

            CREATE TABLE IF NOT EXISTS agent4_reports (
                run_id INTEGER PRIMARY KEY REFERENCES collection_runs(id) ON DELETE CASCADE,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        _add_column_if_missing(conn, "collection_runs", "regions_json", "TEXT")
        _add_column_if_missing(conn, "drifts", "service", "TEXT")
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

    regions = metadata.get("regions") or (
        [metadata["region"]] if metadata.get("region") else []
    )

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
                scan_uid, started_at, finished_at, account_id, region, regions_json,
                identity_arn, services_attempted_json, status, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                metadata.get("scan_id"),
                started_at,
                finished_at,
                metadata.get("account_id"),
                metadata.get("region"),
                json.dumps(regions),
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


def _resource_identity(resource: dict[str, Any]) -> tuple[str, str, str, str]:
    """Identité d'une ressource dans un snapshot (région ignorée pour les services globaux)."""
    service = str(resource.get("service") or "unknown")
    region = "global" if service in GLOBAL_SERVICES else str(resource.get("region") or "global")
    return (
        service,
        str(resource.get("resource_type") or "unknown"),
        str(resource.get("resource_id") or "unknown"),
        region,
    )


def _merge_properties(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Met à jour les propriétés sans remplacer une valeur connue par une collecte échouée."""
    if _is_unavailable(new):
        merged = dict(old)
        merged.update({k: v for k, v in new.items() if k != "_collection_status"})
        if not old:
            merged["_collection_status"] = "UNAVAILABLE"
    else:
        merged = dict(new)
    for key, value in new.items():
        if _is_unavailable(value) and key in old:
            merged[key] = old[key]
    # Toute valeur reprise de l'ancien passage est signalée comme non revérifiée.
    stale = [
        key for key, value in old.items()
        if key != "_collection_status" and not _is_unavailable(value) and key in merged
        and (_is_unavailable(new.get(key)) or (_is_unavailable(new) and key not in new))
    ]
    if stale:
        mark_unverified(merged, stale)
    return merged


def _merge_service_record(old: dict[str, Any] | None, new: dict[str, Any]) -> dict[str, Any]:
    """Fusionne les opérations d'un service en remplaçant celles des régions recollectées."""
    if not isinstance(old, dict) or old.get("status") == "NOT_CONFIGURED":
        return dict(new)
    new_ops = list(new.get("operations") or [])
    refreshed = {op.get("region") for op in new_ops}
    kept_ops = [op for op in old.get("operations") or [] if op.get("region") not in refreshed]
    operations = kept_ops + new_ops
    statuses = [op.get("status") for op in operations]
    if not new_ops:
        statuses.append(new.get("status"))
    if not old.get("operations") and not new_ops:
        statuses.append(old.get("status"))
    status = next((s for s in ("ERROR", "DENIED") if s in statuses), None)
    if status is None:
        status = "COMPLETED" if all(s == "COMPLETED" for s in statuses) else "PARTIAL"
    return {**old, **new, "status": status, "operations": operations,
            "operations_attempted": len(operations)}


def merge_targeted_cartography_into_run(
    run_id: int,
    snapshot_id: int,
    targeted_scan: dict[str, Any],
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Fusionne une collecte ciblée d'Agent 1 dans un run et un snapshot existants.

    Aucune ressource déjà enregistrée n'est supprimée et aucun ``collection_runs``
    n'est créé. Retourne notamment ``payload``, le snapshot fusionné.
    """
    init_db(db_path)
    now = _utc_now()
    added = updated = errors_added = 0

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.payload_json, r.services_attempted_json, r.region, r.regions_json,
                   r.status, r.summary_json
            FROM snapshots s JOIN collection_runs r ON r.id = s.run_id
            WHERE s.id = ? AND r.id = ?
            """,
            (snapshot_id, run_id),
        ).fetchone()
        if row is None:
            raise ValueError(f"Snapshot {snapshot_id} introuvable pour le run {run_id}.")

        payload = json.loads(row["payload_json"])
        metadata = dict(payload.get("scan_metadata") or {})

        # 1. Ressources
        stored = {
            _resource_identity(dict(r)): dict(r)
            for r in conn.execute(
                "SELECT * FROM resources WHERE run_id = ? AND snapshot_id = ?",
                (run_id, snapshot_id),
            ).fetchall()
        }
        payload_resources = {
            _resource_identity(r): r for r in payload.get("resources") or []
        }
        for res in targeted_scan.get("resources") or []:
            key = _resource_identity(res)
            previous = stored.get(key)
            properties = res.get("properties") or {}
            region, arn = res.get("region"), res.get("arn")
            collected_at = res.get("collected_at") or now
            if previous:
                properties = _merge_properties(json.loads(previous["properties_json"]), properties)
                region = region or previous["region"]
                arn = arn or previous["arn"]
                conn.execute(
                    """
                    UPDATE resources
                    SET properties_json = ?, region = ?, arn = ?, collected_at = ?
                    WHERE id = ?
                    """,
                    (json.dumps(properties, ensure_ascii=False), region, arn, collected_at, previous["id"]),
                )
                updated += 1
            else:
                cur = conn.execute(
                    """
                    INSERT INTO resources (
                        run_id, snapshot_id, resource_id, arn, resource_type,
                        service, region, account_id, source_tool, collected_at, properties_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id, snapshot_id, res.get("resource_id", "unknown"), arn,
                        res.get("resource_type", "unknown"), res.get("service", "unknown"),
                        region, res.get("account_id"), res.get("source", "boto3"),
                        collected_at, json.dumps(properties, ensure_ascii=False),
                    ),
                )
                stored[key] = {
                    "id": cur.lastrowid, "region": region, "arn": arn,
                    "properties_json": json.dumps(properties, ensure_ascii=False),
                }
                added += 1
            payload_resources[key] = {
                **res, "region": region, "arn": arn, "properties": properties,
            }
        payload["resources"] = list(payload_resources.values())

        # 2. Erreurs de collecte (sans répéter une erreur identique déjà enregistrée)
        payload_errors = list(payload.get("errors") or [])
        known_errors = {
            (e.get("service"), e.get("operation"), e.get("region"),
             e.get("error_code") or e.get("code"), e.get("error_message") or e.get("message"))
            for e in payload_errors
        }
        for err in targeted_scan.get("errors") or []:
            code = err.get("error_code") or err.get("code")
            message = err.get("error_message") or err.get("message") or ""
            key_err = (err.get("service"), err.get("operation"), err.get("region"), code, message)
            if key_err in known_errors:
                continue
            known_errors.add(key_err)
            payload_errors.append(err)
            err_status = err.get("status", "ERROR")
            conn.execute(
                """
                INSERT INTO collection_errors (
                    run_id, source_type, service, operation,
                    error_code, error_message, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, err.get("source", "boto3"), err.get("service", "unknown"),
                    err.get("operation", "unknown"), code, message,
                    err_status if err_status in VALID_SOURCE_STATUSES else "ERROR",
                    err.get("timestamp") or err.get("occurred_at") or now,
                ),
            )
            errors_added += 1
        payload["errors"] = payload_errors

        # 3. Statuts de services (un service non sélectionné n'efface rien)
        services = json.loads(row["services_attempted_json"] or "{}")
        if not isinstance(services, dict):
            services = {}
        targeted_regions: list[str] = []
        for name, record in (targeted_scan.get("service_statuses") or {}).items():
            if not isinstance(record, dict) or record.get("status") == "NOT_CONFIGURED":
                continue
            services[name] = _merge_service_record(services.get(name), record)
            if name != "sts":
                services[name]["resources_collected"] = sum(1 for key in stored if key[0] == name)
            targeted_regions.extend(
                op["region"] for op in record.get("operations") or [] if op.get("region")
            )
        payload["service_statuses"] = services

        # 4. Métadonnées du run
        regions = _json_list(row["regions_json"]) or ([row["region"]] if row["region"] else [])
        regions = list(dict.fromkeys(regions + targeted_regions))
        region = regions[0] if len(regions) == 1 else None
        status = row["status"]
        if errors_added and status == "COMPLETED":
            status = "PARTIAL"
        summary = json.loads(row["summary_json"] or "{}")
        summary["resources_collected"] = len(stored)
        metadata.update({"region": region, "regions": regions, "status": status})
        payload["scan_metadata"] = metadata
        payload["collection_summary"] = {k: v for k, v in summary.items() if k != "agent2"}

        conn.execute(
            """
            UPDATE collection_runs
            SET services_attempted_json = ?, region = ?, regions_json = ?,
                status = ?, summary_json = ?
            WHERE id = ?
            """,
            (
                json.dumps(services, ensure_ascii=False), region, json.dumps(regions),
                status, json.dumps(summary, ensure_ascii=False), run_id,
            ),
        )
        conn.execute(
            "UPDATE snapshots SET payload_json = ? WHERE id = ?",
            (json.dumps(payload, ensure_ascii=False), snapshot_id),
        )

    return {
        "run_id": run_id,
        "snapshot_id": snapshot_id,
        "resources_added": added,
        "resources_updated": updated,
        "errors_added": errors_added,
        "payload": payload,
    }


def save_agent4_result(
    run_id: int,
    agent4_result: dict[str, Any],
    db_path: str | Path | None = None,
) -> None:
    """Enregistre (ou remplace) le rapport d'Agent 4 associé à un run."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO agent4_reports (run_id, payload_json, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                payload_json = excluded.payload_json,
                created_at = excluded.created_at
            """,
            (run_id, json.dumps(agent4_result, ensure_ascii=False), _utc_now()),
        )


def save_agent2_status(run_id: int, analysis: dict[str, Any], db_path: str | Path | None = None) -> None:
    """Conserve le statut et le message des analyses d'Agent 2 (sans migration)."""
    status = {
        section: {k: v for k, v in (analysis.get(section) or {}).items() if k in ("status", "message")}
        for section in ("drift_analysis", "security_analysis")
    }
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT summary_json FROM collection_runs WHERE id = ?", (run_id,)).fetchone()
        if row:
            summary = json.loads(row["summary_json"] or "{}")
            summary["agent2"] = status
            conn.execute(
                "UPDATE collection_runs SET summary_json = ? WHERE id = ?",
                (json.dumps(summary, ensure_ascii=False), run_id),
            )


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
