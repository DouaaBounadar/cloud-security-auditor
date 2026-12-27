import copy
from datetime import datetime, timezone
import json
import re
from pathlib import Path
from typing import Any

from agents.agent1_cartographe import contains_masked_value, protect_sensitive_values
from database import (
    GLOBAL_SERVICES,
    get_active_baseline,
    get_connection,
    get_snapshot_resources,
    init_db,
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Métadonnées de réponse, métriques et horodatages de livraison : jamais une dérive.
VOLATILE_PROPERTY_KEYS = frozenset(
    {
        "ResponseMetadata",
        "storedBytes",
        "LatestDeliveryTime",
        "LatestDeliveryAttemptTime",
        "LatestDeliveryAttemptSucceeded",
        "LatestNotificationTime",
        "LatestNotificationAttemptTime",
        "LatestNotificationAttemptSucceeded",
        "LatestCloudWatchLogsDeliveryTime",
        "LatestDigestDeliveryTime",
        "StartLoggingTime",
        "StopLoggingTime",
        "TimeLoggingStarted",
        "TimeLoggingStopped",
        # Activité IAM : une simple connexion ne change pas la configuration.
        "PasswordLastUsed",
        "AccessKeyLastUsed",
    }
)


# Propriétés IAM détaillées : une clé absente signifie « jamais observée »
# (ancien snapshot ou collecte désactivée). Une valeur [] ou null est observée.
IAM_OBSERVABLE_KEYS = frozenset(
    {
        "AttachedPolicies",
        "InlinePolicies",
        "PermissionsBoundary",
        "GroupNames",
        "MFADevices",
        "AccessKeys",
        "PolicyDocument",
    }
)

# Lectures de détail : leur échec ne remet pas en cause les listes d'entités.
IAM_DETAIL_OPERATIONS = frozenset(
    {
        "get_account_authorization_details",
        "get_policy",
        "get_policy_version",
        "list_mfa_devices",
        "list_access_keys",
        "get_access_key_last_used",
    }
)


def _is_aws_managed_policy(resource: dict[str, Any]) -> bool:
    return (
        resource.get("service") == "iam"
        and resource.get("resource_type") == "AWS::IAM::ManagedPolicy"
        and ":iam::aws:policy/" in str(resource.get("resource_id"))
    )


def _observed_attachments(resources: list[dict[str, Any]]) -> bool:
    """Vrai si le snapshot a lu les rattachements de politiques IAM."""
    return any(
        r.get("service") == "iam" and isinstance((r.get("properties") or {}).get("AttachedPolicies"), list)
        for r in resources
    )


def _resource_key(resource: dict[str, Any]) -> tuple[str, str, str, str]:
    """Clé stable pour comparer une ressource entre deux snapshots."""
    return (
        str(resource.get("service", "unknown")),
        str(resource.get("resource_type", "unknown")),
        str(resource.get("resource_id", "unknown")),
        str(resource.get("region") or "global"),
    )


def _align_unknown_regions(
    source: dict[tuple[str, str, str, str], dict[str, Any]],
    reference: dict[tuple[str, str, str, str], dict[str, Any]],
) -> dict[tuple[str, str, str, str], dict[str, Any]]:
    """Rattache un bucket de région inconnue (GetBucketLocation refusé) à son homologue.

    Un nom de bucket S3 est unique : sans cela, le refus produirait un faux ADDED.
    """
    aligned = {}
    for key, resource in source.items():
        if key[0] == "s3" and key[3] == "global" and key not in reference:
            matches = [other for other in reference if other[:3] == key[:3]]
            if len(matches) == 1:
                key = matches[0]
        aligned[key] = resource
    return aligned


def _strip_volatile(value: Any) -> Any:
    """Retire récursivement les clés volatiles avant comparaison."""
    if isinstance(value, dict):
        return {k: _strip_volatile(v) for k, v in value.items() if k not in VOLATILE_PROPERTY_KEYS}
    if isinstance(value, list):
        return [_strip_volatile(item) for item in value]
    return value


def _is_unavailable(value: Any) -> bool:
    """Indique une donnée qu'Agent 1 n'a pas pu collecter (erreur ou refus)."""
    return isinstance(value, dict) and value.get("_collection_status") == "UNAVAILABLE"


def _load_collection_scope(snapshot_id: int, db_path: str | Path | None) -> dict[str, Any]:
    """Charge les statuts, régions et erreurs de collecte du run d'un snapshot."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.payload_json, r.services_attempted_json, r.regions_json, r.region
            FROM snapshots s JOIN collection_runs r ON r.id = s.run_id
            WHERE s.id = ?
            """,
            (snapshot_id,),
        ).fetchone()
    if row is None:
        return {"services": {}, "regions": [], "errors": []}
    services = json.loads(row["services_attempted_json"] or "{}")
    return {
        "services": services if isinstance(services, dict) else {},
        "regions": json.loads(row["regions_json"] or "[]") or [row["region"]],
        "errors": json.loads(row["payload_json"]).get("errors") or [],
    }


def _was_collected(resource: dict[str, Any], scope: dict[str, Any]) -> bool:
    """Vrai si le service (et la région) de la ressource a été collecté avec succès."""
    service, region = resource.get("service"), resource.get("region")
    regional = service not in GLOBAL_SERVICES
    record = scope["services"].get(service)
    if not isinstance(record, dict):
        return False
    ignored = IAM_DETAIL_OPERATIONS if service == "iam" else frozenset()
    if any(
        err.get("service") == service
        and err.get("operation") not in ignored
        and (not regional or err.get("region") in (None, region))
        for err in scope["errors"]
    ):
        return False
    operations = [op for op in record.get("operations") or [] if op.get("operation") not in ignored]
    if operations:
        relevant = [op for op in operations if not regional or op.get("region") == region]
        return bool(relevant) and all(op.get("status") == "COMPLETED" for op in relevant)
    return record.get("status") == "COMPLETED" and (not regional or region in scope["regions"])


def _diff_properties(
    baseline_props: dict[str, Any],
    current_props: dict[str, Any],
    *,
    optional_keys: frozenset[str] = frozenset(),
    not_evaluated: list[str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Calcule les différences clé par clé entre deux dictionnaires de propriétés.

    Une clé de ``optional_keys`` absente d'un côté, ou une valeur UNAVAILABLE,
    n'est pas comparée ; son nom est ajouté à ``not_evaluated``.
    """
    changes: dict[str, dict[str, Any]] = {}
    # Ressource décrite partiellement : ne comparer que les clés connues des deux côtés.
    partial = _is_unavailable(baseline_props) or _is_unavailable(current_props)
    baseline_props = _strip_volatile(baseline_props)
    current_props = _strip_volatile(current_props)
    all_keys = sorted(set(baseline_props.keys()) | set(current_props.keys()))
    for key in all_keys:
        if key == "_collection_status":
            continue
        absent = key not in baseline_props or key not in current_props
        old_val = baseline_props.get(key)
        new_val = current_props.get(key)
        if (absent and (partial or key in optional_keys)) or _is_unavailable(old_val) or _is_unavailable(new_val):
            if not_evaluated is not None:
                not_evaluated.append(key)
            continue
        if old_val != new_val:
            changes[key] = {"before": old_val, "after": new_val}
    return changes


def detect_drift(
    run_id: int,
    snapshot_id: int,
    baseline_name: str = "default",
    save_to_db: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compare un snapshot courant à la baseline approuvée (sans créer de baseline)."""
    init_db(db_path)
    baseline = get_active_baseline(name=baseline_name, db_path=db_path)

    if not baseline:
        return {
            "status": "NO_BASELINE",
            "baseline_id": None,
            "baseline_snapshot_id": None,
            "snapshot_id": snapshot_id,
            "drifts": [],
            "summary": {"added": 0, "removed": 0, "modified": 0, "total": 0},
            "message": "Aucune baseline approuvée n'est définie. Validez un snapshot avant de détecter des dérives.",
        }

    baseline_resources = get_snapshot_resources(baseline["snapshot_id"], db_path=db_path)
    current_resources = get_snapshot_resources(snapshot_id, db_path=db_path)
    # Protection avant toute comparaison : une ancienne référence peut contenir des
    # valeurs en clair, qui ne doivent entrer dans aucune dérive. La base n'est pas modifiée.
    degraded = False
    for resource in (*baseline_resources, *current_resources):
        resource["properties"] = protect_sensitive_values(resource.get("properties") or {})
        degraded = degraded or contains_masked_value(resource["properties"])

    base_map = {_resource_key(r): r for r in baseline_resources}
    curr_map = {_resource_key(r): r for r in current_resources}
    base_map = _align_unknown_regions(base_map, curr_map)
    curr_map = _align_unknown_regions(curr_map, base_map)
    scope = _load_collection_scope(snapshot_id, db_path)
    removals_not_evaluated = 0
    skipped_properties: list[str] = []
    skipped_resources = 0
    # Une politique AWS n'est « ajoutée » ou « supprimée » que si les deux snapshots
    # ont lu les rattachements.
    attachments_compared = _observed_attachments(baseline_resources) and _observed_attachments(current_resources)

    detected_at = _utc_now()
    drifts: list[dict[str, Any]] = []
    # Une ressource n'est « ajoutée » que si la référence a pu vérifier son absence.
    base_scope = _load_collection_scope(baseline["snapshot_id"], db_path)
    additions_not_evaluated = 0

    # Ressources ajoutées
    for key in sorted(set(curr_map.keys()) - set(base_map.keys())):
        curr = curr_map[key]
        if _is_aws_managed_policy(curr) and not attachments_compared:
            skipped_resources += 1
            continue
        if not _was_collected(curr, base_scope):
            additions_not_evaluated += 1
            continue
        drifts.append(
            {
                "run_id": run_id,
                "baseline_id": baseline["id"],
                "snapshot_id": snapshot_id,
                "resource_id": curr["resource_id"],
                "resource_type": curr["resource_type"],
                "service": curr["service"],
                "change_type": "ADDED",
                "is_approved": False,
                "diff": {"before": None, "after": curr.get("properties", {})},
                "detected_at": detected_at,
            }
        )

    # Ressources supprimées
    for key in sorted(set(base_map.keys()) - set(curr_map.keys())):
        base = base_map[key]
        if _is_aws_managed_policy(base) and not attachments_compared:
            skipped_resources += 1
            continue
        if not _was_collected(base, scope):
            removals_not_evaluated += 1
            continue
        drifts.append(
            {
                "run_id": run_id,
                "baseline_id": baseline["id"],
                "snapshot_id": snapshot_id,
                "resource_id": base["resource_id"],
                "resource_type": base["resource_type"],
                "service": base["service"],
                "change_type": "REMOVED",
                "is_approved": False,
                "diff": {"before": base.get("properties", {}), "after": None},
                "detected_at": detected_at,
            }
        )

    # Ressources modifiées
    for key in sorted(set(base_map.keys()) & set(curr_map.keys())):
        base = base_map[key]
        curr = curr_map[key]
        prop_diff = _diff_properties(
            base.get("properties", {}),
            curr.get("properties", {}),
            optional_keys=IAM_OBSERVABLE_KEYS if curr.get("service") == "iam" else frozenset(),
            not_evaluated=skipped_properties,
        )
        if prop_diff:
            drifts.append(
                {
                    "run_id": run_id,
                    "baseline_id": baseline["id"],
                    "snapshot_id": snapshot_id,
                    "resource_id": curr["resource_id"],
                    "resource_type": curr["resource_type"],
                    "service": curr["service"],
                    "change_type": "MODIFIED",
                    "is_approved": False,
                    "diff": prop_diff,
                    "detected_at": detected_at,
                }
            )

    if save_to_db and drifts:
        with get_connection(db_path) as conn:
            for item in drifts:
                cursor = conn.execute(
                    """
                    INSERT INTO drifts (
                        run_id, baseline_id, snapshot_id, resource_id,
                        resource_type, service, change_type, is_approved, diff_json, detected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["run_id"],
                        item["baseline_id"],
                        item["snapshot_id"],
                        item["resource_id"],
                        item["resource_type"],
                        item["service"],
                        item["change_type"],
                        1 if item["is_approved"] else 0,
                        json.dumps(item["diff"], ensure_ascii=False),
                        item["detected_at"],
                    ),
                )
                item["id"] = cursor.lastrowid

    summary = {
        "added": sum(1 for d in drifts if d["change_type"] == "ADDED"),
        "removed": sum(1 for d in drifts if d["change_type"] == "REMOVED"),
        "modified": sum(1 for d in drifts if d["change_type"] == "MODIFIED"),
        "total": len(drifts),
    }

    result = {
        "status": "COMPLETED",
        "baseline_id": baseline["id"],
        "baseline_snapshot_id": baseline["snapshot_id"],
        "snapshot_id": snapshot_id,
        "drifts": drifts,
        "summary": summary,
    }
    messages = []
    if removals_not_evaluated:
        messages.append(
            f"{removals_not_evaluated} ressource(s) de la référence absente(s) de ce scan, non signalée(s) "
            "comme supprimée(s) : service ou région non collecté avec succès."
        )
    if additions_not_evaluated:
        messages.append(
            f"{additions_not_evaluated} ressource(s) non signalée(s) comme ajoutée(s) : "
            "la référence n'avait pas collecté ce service ou cette région avec succès."
        )
    if skipped_properties or skipped_resources:
        result["not_evaluated"] = {"properties": len(skipped_properties), "resources": skipped_resources}
        messages.append(
            f"Non évalué : {len(skipped_properties)} propriété(s) et {skipped_resources} politique(s) AWS, "
            "faute d'observation dans la référence ou dans ce scan."
        )
    if degraded:
        messages.append(
            "Détection dégradée : des valeurs sensibles sont masquées faute de clé IAM_FINGERPRINT_KEY "
            "valide ; leurs changements peuvent passer inaperçus ou signaler une fausse dérive."
        )
    if messages:
        result["message"] = " ".join(messages)
    return result


def _load_ocsf_records(prowler_file: str | Path) -> list[dict[str, Any]]:
    """Charge un fichier Prowler JSON-OCSF (tableau JSON ou NDJSON)."""
    path = Path(prowler_file)
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def normalize_prowler_finding(record: dict[str, Any]) -> dict[str, Any]:
    """Normalise un enregistrement Prowler OCSF vers le schéma findings.

    Préserve tous les anciens champs ainsi que les informations sources
    essentielles (``status_detail``, ``risk_details``, références, données de
    ressource et enregistrement brut dans ``details["ocsf_raw"]``).
    """
    if not isinstance(record, dict):
        record = {}

    raw_finding_info = record.get("finding_info")
    finding_info = raw_finding_info if isinstance(raw_finding_info, dict) else {}

    raw_metadata = record.get("metadata")
    metadata = raw_metadata if isinstance(raw_metadata, dict) else {}

    raw_resources = record.get("resources")
    resources = raw_resources if isinstance(raw_resources, list) else []
    first_res = resources[0] if resources and isinstance(resources[0], dict) else {}

    raw_unmapped = record.get("unmapped")
    unmapped = raw_unmapped if isinstance(raw_unmapped, dict) else {}

    raw_remediation = record.get("remediation")
    remediation = raw_remediation if isinstance(raw_remediation, dict) else {}

    raw_compliance = unmapped.get("compliance")
    compliance = raw_compliance if isinstance(raw_compliance, dict) else {}

    rule_id = (
        metadata.get("event_code")
        or finding_info.get("uid")
        or record.get("check_id")
        or "unknown_rule"
    )
    framework = None
    if compliance:
        framework = ", ".join(sorted(compliance.keys()))
    elif record.get("framework"):
        framework = str(record["framework"])

    severity = str(record.get("severity") or "UNKNOWN").upper()
    status_code = str(record.get("status_code") or record.get("status") or "UNKNOWN").upper()
    resource_id = first_res.get("uid") or first_res.get("name") or record.get("resource_id")
    title = str(finding_info.get("title") or record.get("message") or rule_id)

    remediation_references = remediation.get("references")
    if not isinstance(remediation_references, list):
        remediation_references = []

    additional_urls = unmapped.get("additional_urls")
    if not isinstance(additional_urls, list):
        additional_urls = []

    categories = unmapped.get("categories")
    if not isinstance(categories, list):
        categories = []

    resource_data = first_res.get("data")
    if not isinstance(resource_data, (dict, list)):
        resource_data = None

    resources_all = [
        {
            "uid": res.get("uid"),
            "name": res.get("name"),
            "type": res.get("type"),
            "region": res.get("region"),
        }
        for res in resources
        if isinstance(res, dict)
    ]

    return {
        "rule_id": str(rule_id),
        "framework": framework,
        "severity": severity,
        "status_code": status_code,
        "resource_id": str(resource_id) if resource_id else None,
        "title": title,
        "details": {
            "schema_version": "1.1",
            "description": finding_info.get("desc") or record.get("status_detail"),
            "status_detail": record.get("status_detail"),
            "message": record.get("message"),
            "risk_details": record.get("risk_details"),
            "region": first_res.get("region"),
            "resource_type": first_res.get("type"),
            "resource_name": first_res.get("name"),
            "resource_labels": copy.deepcopy(first_res.get("labels")) if isinstance(first_res.get("labels"), list) else [],
            "resource_data": copy.deepcopy(resource_data),
            "resources_count": len(resources_all),
            "resources_all": resources_all,
            "remediation": remediation.get("desc"),
            "remediation_references": copy.deepcopy(remediation_references),
            "related_url": unmapped.get("related_url"),
            "additional_urls": copy.deepcopy(additional_urls),
            "categories": copy.deepcopy(categories),
            "notes": unmapped.get("notes"),
            "depends_on": unmapped.get("depends_on"),
            "related_to": unmapped.get("related_to"),
            "attacks": copy.deepcopy(finding_info.get("attacks")),
            "finding_types": copy.deepcopy(finding_info.get("types")),
            "compliance": copy.deepcopy(compliance),
            "ocsf_raw": copy.deepcopy(record),
        },
    }


def _run_account_id(run_id: int, db_path: str | Path | None) -> str:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT account_id FROM collection_runs WHERE id = ?", (run_id,)).fetchone()
    return str(row["account_id"] or "") if row else ""


def _is_other_account(record: Any, account_id: str) -> bool:
    """Vrai seulement si le compte du constat est connu et différent de celui du scan."""
    if not account_id or not isinstance(record, dict):
        return False
    cloud = record.get("cloud") if isinstance(record.get("cloud"), dict) else {}
    account = cloud.get("account") if isinstance(cloud.get("account"), dict) else {}
    found = {str(account.get("uid") or "")}
    for resource in record.get("resources") or []:
        parts = str(resource.get("uid") if isinstance(resource, dict) else "").split(":")
        if len(parts) > 5 and parts[0] == "arn":
            found.add(parts[4])
    return any(re.fullmatch(r"\d{12}", value) and value != account_id for value in found)


def import_prowler_findings(
    run_id: int,
    snapshot_id: int,
    prowler_file: str | Path,
    save_to_db: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Importe et normalise les findings Prowler JSON-OCSF dans SQLite."""
    init_db(db_path)
    path = Path(prowler_file)
    if not path.exists():
        return {
            "status": "NOT_CONFIGURED",
            "findings": [],
            "summary": {"total": 0, "fail": 0, "pass": 0, "other": 0},
            "message": f"Fichier Prowler introuvable : {path}",
        }

    records = _load_ocsf_records(path)
    account_id = _run_account_id(run_id, db_path)
    # Un constat d'un autre compte ne doit pas être rattaché à ce scan.
    kept = [rec for rec in records if not _is_other_account(rec, account_id)]
    ignored = len(records) - len(kept)
    normalized = [normalize_prowler_finding(rec) for rec in kept]
    now = _utc_now()

    if save_to_db and normalized:
        with get_connection(db_path) as conn:
            for item in normalized:
                cursor = conn.execute(
                    """
                    INSERT INTO findings (
                        run_id, snapshot_id, rule_id, framework, severity,
                        status_code, resource_id, title, details_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        snapshot_id,
                        item["rule_id"],
                        item["framework"],
                        item["severity"],
                        item["status_code"],
                        item["resource_id"],
                        item["title"],
                        json.dumps(item["details"], ensure_ascii=False),
                        now,
                    ),
                )
                item["id"] = cursor.lastrowid

    fail_count = sum(1 for f in normalized if f["status_code"] == "FAIL")
    pass_count = sum(1 for f in normalized if f["status_code"] == "PASS")
    result = {
        "status": "COMPLETED",
        "findings": normalized,
        "summary": {
            "total": len(normalized),
            "fail": fail_count,
            "pass": pass_count,
            "other": len(normalized) - fail_count - pass_count,
        },
    }
    if ignored:
        result["status"] = "PARTIAL"
        result["summary"]["ignored_other_account"] = ignored
        result["message"] = (
            f"{ignored} contrôle(s) Prowler ignoré(s) : ils concernent un autre compte AWS que ce scan."
        )
    return result


def run_analysis(
    run_id: int,
    snapshot_id: int,
    prowler_file: str | Path | None = None,
    baseline_name: str = "default",
    save_to_db: bool = True,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Point d'entrée de l'Agent 2 : exécute séparément le drift et l'audit Prowler."""
    drift_result = detect_drift(
        run_id=run_id,
        snapshot_id=snapshot_id,
        baseline_name=baseline_name,
        save_to_db=save_to_db,
        db_path=db_path,
    )

    if prowler_file is not None:
        security_result = import_prowler_findings(
            run_id=run_id,
            snapshot_id=snapshot_id,
            prowler_file=prowler_file,
            save_to_db=save_to_db,
            db_path=db_path,
        )
    else:
        security_result = {
            "status": "NOT_CONFIGURED",
            "findings": [],
            "summary": {"total": 0, "fail": 0, "pass": 0, "other": 0},
            "message": "Aucun export Prowler fourni pour ce run.",
        }

    return {
        "run_id": run_id,
        "snapshot_id": snapshot_id,
        "drift_analysis": drift_result,
        "security_analysis": security_result,
    }