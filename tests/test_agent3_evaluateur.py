"""Tests unitaires locaux pour agents/agent3_evaluateur.py (bases SQLite temporaires uniquement)."""

from __future__ import annotations

import contextlib
import gc
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import agents.agent3_evaluateur as agent3
from agents.agent2_analyste import detect_drift, import_prowler_findings
from agents.agent3_evaluateur import (
    _build_correlation_index,
    _build_resource_index,
    _detect_exposure,
    _minimize_context_for_llm,
    _prepare_context,
    _reconstruct_collection_context,
    _resolve_resource,
    evaluate_run_risks,
    restore_pseudonyms,
)
from agents.agent4_alert_detector import (
    ALERT_INSUFFICIENT_INFORMATION,
    ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
    ALERT_STATUS_PENDING_COLLECTION,
    ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
    ROUTE_AGENT1_COLLECTION,
    ROUTE_HUMAN_REVIEW,
    ROUTE_NONE,
    detect_alerts,
)
from database import approve_baseline, get_connection, init_db, save_cartography_result


def _create_temp_run(
    db_path: Path,
    *,
    services_attempted_json: str,
    run_status: str = "COMPLETED",
    region: str | None = "eu-west-3",
    account_id: str = "123456789012",
    resources: list[dict] | None = None,
    errors: list[dict] | None = None,
    findings: list[dict] | None = None,
) -> tuple[int, int]:
    init_db(db_path)
    with contextlib.closing(get_connection(db_path)) as conn:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO collection_runs (
                    scan_uid, started_at, finished_at, account_id, region,
                    identity_arn, services_attempted_json, status, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "scan-temp-a3",
                    "2026-12-18T10:00:00Z",
                    "2026-12-18T10:01:00Z",
                    account_id,
                    region,
                    f"arn:aws:iam::{account_id}:user/audit",
                    services_attempted_json,
                    run_status,
                    "{}",
                ),
            )
            run_id = int(cur.lastrowid)
            snap_cur = conn.execute(
                "INSERT INTO snapshots (run_id, created_at, is_simulated, payload_json) VALUES (?, ?, 1, '{}')",
                (run_id, "2026-12-18T10:01:00Z"),
            )
            snapshot_id = int(snap_cur.lastrowid)

            for res in resources or []:
                conn.execute(
                    """
                    INSERT INTO resources (
                        run_id, snapshot_id, resource_id, arn, resource_type,
                        service, region, account_id, source_tool, collected_at, properties_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'boto3', ?, ?)
                    """,
                    (
                        run_id,
                        snapshot_id,
                        res["resource_id"],
                        res.get("arn"),
                        res["resource_type"],
                        res["service"],
                        res.get("region"),
                        res.get("account_id", account_id),
                        "2026-12-18T10:01:00Z",
                        json.dumps(res.get("properties", {}), ensure_ascii=False),
                    ),
                )

            for err in errors or []:
                conn.execute(
                    """
                    INSERT INTO collection_errors (
                        run_id, source_type, service, operation, error_code,
                        error_message, status, created_at
                    ) VALUES (?, 'boto3', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        err["service"],
                        err.get("operation", "unknown"),
                        err.get("error_code"),
                        err.get("message", ""),
                        err.get("status", "ERROR"),
                        "2026-12-18T10:01:00Z",
                    ),
                )

            for f in findings or []:
                conn.execute(
                    """
                    INSERT INTO findings (
                        run_id, snapshot_id, rule_id, framework, severity,
                        status_code, resource_id, title, details_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        snapshot_id,
                        f["rule_id"],
                        f.get("framework"),
                        f["severity"],
                        f.get("status_code", "FAIL"),
                        f.get("resource_id"),
                        f["title"],
                        json.dumps(f.get("details", {}), ensure_ascii=False),
                        "2026-12-18T10:01:00Z",
                    ),
                )

    return run_id, snapshot_id


class TestAgent3Evaluateur(unittest.TestCase):
    """Vérifie la reconstruction prudente des statuts, les alias IAM, la rétrocompatibilité et use_llm=False."""

    def test_collection_status_never_assumes_completed_from_list_or_missing_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "temp.db"
            # Cas 1 : simple liste de noms de services -> UNKNOWN obligatoire
            run_list, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(["iam", "s3"]),
                run_status="PARTIAL",
            )
            # Cas 2 : dictionnaire sans statut explicite -> UNKNOWN obligatoire
            run_dict_missing, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(
                    {
                        "iam": {},
                        "s3": {"resources_collected": 3},
                        "kms": {"status": "INVALID_STATUS"},
                        "ec2": {"status": "COMPLETED", "operations": [{"operation": "describe_instances"}]},
                    }
                ),
            )
            # Cas 3 : liste + erreur DENIED enregistrée -> réconciliation en DENIED, jamais COMPLETED
            run_conflict, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(
                    {
                        "iam": {"status": "COMPLETED", "operations": [{"operation": "list_users", "status": "COMPLETED"}]},
                        "s3": {"status": "UNKNOWN"},
                    }
                ),
                errors=[
                    {
                        "service": "iam",
                        "operation": "list_roles",
                        "error_code": "AccessDenied",
                        "message": "blocked",
                        "status": "DENIED",
                    },
                    {
                        "service": "s3",
                        "operation": "list_buckets",
                        "error_code": "AccessDeniedException",
                        "message": "denied",
                        "status": "DENIED",
                    },
                ],
            )

            with contextlib.closing(get_connection(db_path)) as conn:
                ctx_list = _reconstruct_collection_context(conn, run_list)
                ctx_missing = _reconstruct_collection_context(conn, run_dict_missing)
                ctx_conflict = _reconstruct_collection_context(conn, run_conflict)
            gc.collect()

            self.assertEqual(ctx_list["service_statuses"]["iam"]["status"], "UNKNOWN")
            self.assertEqual(ctx_list["service_statuses"]["s3"]["status"], "UNKNOWN")

            self.assertEqual(ctx_missing["service_statuses"]["iam"]["status"], "UNKNOWN")
            self.assertEqual(ctx_missing["service_statuses"]["s3"]["status"], "UNKNOWN")
            self.assertEqual(ctx_missing["service_statuses"]["kms"]["status"], "UNKNOWN")
            # Une opération UNKNOWN empêche de maintenir le service à COMPLETED -> PARTIAL
            self.assertEqual(ctx_missing["service_statuses"]["ec2"]["status"], "PARTIAL")
            self.assertEqual(
                ctx_missing["service_statuses"]["ec2"]["status_basis"],
                "unknown_operation_status",
            )
            self.assertEqual(ctx_missing["service_statuses"]["ec2"]["operations"][0]["status"], "UNKNOWN")

            # Un COMPLETED contredit par collection_errors ne reste jamais COMPLETED
            self.assertEqual(ctx_conflict["service_statuses"]["iam"]["status"], "PARTIAL")
            self.assertEqual(ctx_conflict["service_statuses"]["s3"]["status"], "DENIED")
            self.assertEqual(len(ctx_conflict["errors"]), 2)

    def test_password_policy_alias_resolves_prowler_arn_with_account_scoping(self) -> None:
        resources = [
            {
                "resource_id": "123456789012",
                "arn": None,
                "resource_type": "AWS::IAM::AccountPasswordPolicy",
                "service": "iam",
                "account_id": "123456789012",
                "properties": {"configured": True, "MinimumPasswordLength": 8},
            }
        ]
        index = _build_resource_index(resources)
        matched = _resolve_resource("arn:aws:iam:eu-west-3:123456789012:password-policy", index)
        self.assertIsNotNone(matched)
        self.assertEqual(matched["resource_id"], "123456789012")

        # Multi-comptes : l'alias générique devient ambigu mais la clé scopée par compte reste exacte
        two_accounts = resources + [
            {
                "resource_id": "999999999999",
                "arn": None,
                "resource_type": "AWS::IAM::AccountPasswordPolicy",
                "service": "iam",
                "account_id": "999999999999",
                "properties": {"configured": True, "MinimumPasswordLength": 14},
            }
        ]
        idx_multi = _build_resource_index(two_accounts)
        matched_a = _resolve_resource("arn:aws:iam:eu-west-3:123456789012:password-policy", idx_multi)
        matched_b = _resolve_resource("arn:aws:iam:us-east-1:999999999999:password-policy", idx_multi)
        self.assertEqual(matched_a["properties"]["MinimumPasswordLength"], 8)
        self.assertEqual(matched_b["properties"]["MinimumPasswordLength"], 14)

    def test_detect_exposure_ignores_narrative_description_text(self) -> None:
        context = {
            "event": {
                "type": "FINDING",
                "title": "Security group should not allow 0.0.0.0/0",
                "details": {
                    "description": "Avoid granting 0.0.0.0/0 or Principal '*' in production.",
                    "status_detail": "Generic text mentioning 0.0.0.0/0.",
                    "risk_details": "Exposes resources to 0.0.0.0/0.",
                    "resource_data": {"metadata": {"name": "internal-note"}},
                },
            },
            "agent1_resource": {
                "properties": {
                    "State": "available",
                    "Description": "Block 0.0.0.0/0 ingress",
                    "GroupDescription": "Never allow ::/0",
                    "Tags": [{"Key": "Note", "Value": "0.0.0.0/0 forbidden"}],
                }
            },
            "correlated_unapproved_drifts": [],
        }
        e_score, _, evidences = _detect_exposure(context)
        self.assertEqual(e_score, 3)
        self.assertEqual(evidences, [])

        # Une vraie règle entrante IPv4 0.0.0.0/0 -> E=5
        context_ingress = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {
                "properties": {"IpPermissions": [{"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
            },
            "correlated_unapproved_drifts": [],
        }
        e_in, _, ev_in = _detect_exposure(context_ingress)
        self.assertEqual(e_in, 5)
        self.assertTrue(any("ingress" in ev for ev in ev_in))

        # Une règle de sortie publique -> E=4 (distinguée d'une règle entrante)
        context_egress = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {
                "properties": {"IpPermissionsEgress": [{"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
            },
            "correlated_unapproved_drifts": [],
        }
        e_out, _, ev_out = _detect_exposure(context_egress)
        self.assertEqual(e_out, 4)
        self.assertTrue(any("egress" in ev for ev in ev_out))

    def test_detect_exposure_drift_evaluates_after_and_principal_conditions(self) -> None:
        # Règle publique présente dans before mais supprimée dans after -> pas E=5
        drift_remediated = {
            "event": {
                "type": "DRIFT",
                "diff": {
                    "IpPermissions": {
                        "before": [{"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                        "after": [{"IpRanges": [{"CidrIp": "10.0.0.0/8"}]}],
                    }
                },
            },
            "agent1_resource": {"properties": {"IpPermissions": [{"IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}},
            "correlated_unapproved_drifts": [],
        }
        e_rem, _, ev_rem = _detect_exposure(drift_remediated)
        self.assertEqual(e_rem, 3)
        self.assertEqual(ev_rem, [])

        # Règle publique présente dans after -> E=5
        drift_exposed = {
            "event": {
                "type": "DRIFT",
                "diff": {
                    "IpPermissions": {
                        "before": [{"IpRanges": [{"CidrIp": "10.0.0.0/8"}]}],
                        "after": [{"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                    }
                },
            },
            "agent1_resource": {},
            "correlated_unapproved_drifts": [],
        }
        e_exp, _, _ = _detect_exposure(drift_exposed)
        self.assertEqual(e_exp, 5)

        # Principal="*" avec Condition -> prudent (E=4), pas confirmé (E=5)
        principal_conditional = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {
                "properties": {
                    "AssumeRolePolicyDocument": {
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": "*"},
                                "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}},
                            }
                        ]
                    }
                }
            },
            "correlated_unapproved_drifts": [],
        }
        self.assertEqual(_detect_exposure(principal_conditional)[0], 4)

        # Principal="*" avec Effect=Deny -> pas une exposition (E=3)
        principal_deny = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {
                "properties": {
                    "AssumeRolePolicyDocument": {
                        "Statement": [{"Effect": "Deny", "Principal": "*"}]
                    }
                }
            },
            "correlated_unapproved_drifts": [],
        }
        self.assertEqual(_detect_exposure(principal_deny)[0], 3)

        # Principal="*" avec Allow sans Condition -> E=5
        principal_open = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {
                "properties": {
                    "AssumeRolePolicyDocument": {
                        "Statement": [{"Effect": "Allow", "Principal": "*"}]
                    }
                }
            },
            "correlated_unapproved_drifts": [],
        }
        self.assertEqual(_detect_exposure(principal_open)[0], 5)

        # Network ACL : deny ignoré, egress -> E=4, ingress allow -> E=5
        nacl_deny = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {"properties": {"Entries": [{"RuleAction": "deny", "Egress": False, "CidrBlock": "0.0.0.0/0"}]}},
            "correlated_unapproved_drifts": [],
        }
        nacl_egress = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {"properties": {"Entries": [{"RuleAction": "allow", "Egress": True, "CidrBlock": "0.0.0.0/0"}]}},
            "correlated_unapproved_drifts": [],
        }
        nacl_ingress = {
            "event": {"type": "FINDING", "details": {}},
            "agent1_resource": {"properties": {"Entries": [{"RuleAction": "allow", "Egress": False, "CidrBlock": "0.0.0.0/0"}]}},
            "correlated_unapproved_drifts": [],
        }
        self.assertEqual(_detect_exposure(nacl_deny)[0], 3)
        self.assertEqual(_detect_exposure(nacl_egress)[0], 4)
        self.assertEqual(_detect_exposure(nacl_ingress)[0], 5)

    def test_operation_level_reconciliation_for_denied_error_and_mixed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "ops_temp.db"
            # Une seule opération DENIED : la sœur COMPLETED reste COMPLETED, service -> PARTIAL
            run_denied, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(
                    {
                        "iam": {
                            "status": "COMPLETED",
                            "operations": [
                                {"operation": "list_users", "status": "COMPLETED"},
                                {"operation": "list_roles", "status": "COMPLETED"},
                                {"operation": "list_groups"},
                            ],
                        }
                    }
                ),
                errors=[
                    {
                        "service": "iam",
                        "operation": "list_roles",
                        "error_code": "AccessDenied",
                        "message": "blocked",
                        "status": "DENIED",
                    }
                ],
            )
            # Une opération ERROR avec sœur UNKNOWN : ne marque pas la sœur en ERROR
            run_error, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(
                    {
                        "kms": {
                            "status": "UNKNOWN",
                            "operations": [
                                {"operation": "list_keys"},
                                {"operation": "describe_key"},
                            ],
                        }
                    }
                ),
                errors=[
                    {
                        "service": "kms",
                        "operation": "describe_key",
                        "error_code": "ClientError",
                        "message": "timeout",
                        "status": "ERROR",
                    }
                ],
            )
            # Erreurs mixtes DENIED + ERROR -> service ERROR, chaque op garde son statut exact
            run_mixed, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(
                    {
                        "s3": {
                            "status": "COMPLETED",
                            "operations": [
                                {"operation": "list_buckets", "status": "COMPLETED"},
                                {"operation": "get_bucket_encryption", "status": "COMPLETED"},
                                {"operation": "get_bucket_logging", "status": "COMPLETED"},
                            ],
                        }
                    }
                ),
                errors=[
                    {
                        "service": "s3",
                        "operation": "get_bucket_encryption",
                        "error_code": "AccessDenied",
                        "message": "denied",
                        "status": "DENIED",
                    },
                    {
                        "service": "s3",
                        "operation": "get_bucket_logging",
                        "error_code": "InternalError",
                        "message": "boom",
                        "status": "ERROR",
                    },
                ],
            )

            with contextlib.closing(get_connection(db_path)) as conn:
                ctx_denied = _reconstruct_collection_context(conn, run_denied)
                ctx_error = _reconstruct_collection_context(conn, run_error)
                ctx_mixed = _reconstruct_collection_context(conn, run_mixed)

            iam_ops = {o["operation"]: o["status"] for o in ctx_denied["service_statuses"]["iam"]["operations"]}
            self.assertEqual(ctx_denied["service_statuses"]["iam"]["status"], "PARTIAL")
            self.assertEqual(iam_ops, {"list_users": "COMPLETED", "list_roles": "DENIED", "list_groups": "UNKNOWN"})

            kms_ops = {o["operation"]: o["status"] for o in ctx_error["service_statuses"]["kms"]["operations"]}
            self.assertEqual(ctx_error["service_statuses"]["kms"]["status"], "ERROR")
            self.assertEqual(kms_ops, {"list_keys": "UNKNOWN", "describe_key": "ERROR"})

            s3_ops = {o["operation"]: o["status"] for o in ctx_mixed["service_statuses"]["s3"]["operations"]}
            self.assertEqual(ctx_mixed["service_statuses"]["s3"]["status"], "PARTIAL")
            self.assertEqual(
                s3_ops,
                {
                    "list_buckets": "COMPLETED",
                    "get_bucket_encryption": "DENIED",
                    "get_bucket_logging": "ERROR",
                },
            )
            gc.collect()

    def test_local_integration_ocsf_to_agent2_agent3_agent4_detector(self) -> None:
        """Intégration locale complète sur copie temporaire OCSF + SQLite temporaire."""
        ocsf_records = [
            {
                "metadata": {"event_code": "iam_password_policy_minimum_length_14"},
                "finding_info": {
                    "title": "IAM password policy requires at least 14 characters",
                    "desc": "Checks MinimumPasswordLength >= 14.",
                },
                "severity": "MEDIUM",
                "status_code": "FAIL",
                "status_detail": "MinimumPasswordLength is 8.",
                "risk_details": "Weak passwords risk brute-force attacks.",
                "resources": [
                    {
                        "uid": "arn:aws:iam:eu-west-3:123456789012:password-policy",
                        "type": "AwsIamPolicy",
                        "region": "eu-west-3",
                    }
                ],
                "remediation": {
                    "desc": "Set MinimumPasswordLength to 14.",
                    "references": ["https://hub.prowler.com/check/iam_password_policy_minimum_length_14"],
                },
                "unmapped": {"compliance": {"CIS-4.0.1": ["1.8"]}},
            },
            {
                "metadata": {"event_code": "iam_aws_attached_policy_no_administrative_privileges"},
                "finding_info": {
                    "title": "Attached AWS-managed IAM policy does not allow '*:*'",
                    "desc": "Checks attached AWS-managed policies.",
                },
                "severity": "CRITICAL",
                "status_code": "FAIL",
                "status_detail": "AdministratorAccess allows '*:*'.",
                "resources": [
                    {
                        "uid": "arn:aws:iam::aws:policy/AdministratorAccess",
                        "type": "AwsIamPolicy",
                        "region": "eu-west-3",
                    }
                ],
                "remediation": {
                    "desc": "Detach AdministratorAccess.",
                    "references": ["https://hub.prowler.com/check/iam_aws_attached_policy_no_administrative_privileges"],
                },
                "unmapped": {"compliance": {"CIS-4.0.1": ["1.16"]}},
            },
        ]

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            db_path = tmp / "integration_temp.db"
            ocsf_copy = tmp / "ocsf_copy.json"
            ocsf_copy.write_text(json.dumps(ocsf_records), encoding="utf-8")

            init_db(db_path)
            ids = save_cartography_result(
                {
                    "scan_metadata": {
                        "scan_id": "scan-int-1",
                        "started_at": "2026-12-18T10:00:00Z",
                        "finished_at": "2026-12-18T10:01:00Z",
                        "account_id": "123456789012",
                        "region": "eu-west-3",
                        "status": "PARTIAL",
                    },
                    "service_statuses": {
                        "iam": {
                            "status": "PARTIAL",
                            "operations": [
                                {"operation": "get_account_password_policy", "status": "COMPLETED"},
                                {"operation": "list_policies", "status": "DENIED"},
                            ],
                        }
                    },
                    "resources": [
                        {
                            "resource_id": "123456789012",
                            "arn": None,
                            "resource_type": "AWS::IAM::AccountPasswordPolicy",
                            "service": "iam",
                            "region": None,
                            "account_id": "123456789012",
                            "properties": {"configured": True, "MinimumPasswordLength": 8},
                        }
                    ],
                    "errors": [
                        {
                            "service": "iam",
                            "operation": "list_policies",
                            "error_code": "AccessDenied",
                            "message": "not authorized",
                            "status": "DENIED",
                            "occurred_at": "2026-12-18T10:00:30Z",
                        }
                    ],
                    "collection_summary": {},
                },
                db_path=db_path,
            )

            import_res = import_prowler_findings(
                run_id=ids["run_id"],
                snapshot_id=ids["snapshot_id"],
                prowler_file=ocsf_copy,
                save_to_db=True,
                db_path=db_path,
            )
            self.assertEqual(import_res["summary"]["fail"], 2)

            agent3_res = evaluate_run_risks(
                run_id=ids["run_id"],
                use_llm=False,
                save_to_db=True,
                db_path=db_path,
            )
            self.assertEqual(agent3_res["service_statuses"]["iam"]["status"], "PARTIAL")
            self.assertEqual(len(agent3_res["errors"]), 1)

            agent4_out = detect_alerts(agent3_res)
            by_rule = {item["rule_id"]: item for item in agent4_out}

            # password-policy résolu via alias -> aucune erreur "Aucune ressource Boto3 ne correspond"
            by_rule_a3 = {a["factors"]["rule_id"]: a for a in agent3_res["assessments"]}
            self.assertEqual(by_rule_a3["iam_password_policy_minimum_length_14"]["factors"]["missing_data"], [])

            # L'incertitude générique d'exposition du fallback (use_llm=False) est routée
            # vers AGENT1_COLLECTION (permissions get_account_password_policy confirmées).
            pwd_alerts = [
                a for a in by_rule["iam_password_policy_minimum_length_14"]["alerts"]
                if a["alert_type"] == ALERT_INSUFFICIENT_INFORMATION
            ]
            self.assertEqual(len(pwd_alerts), 1)
            self.assertEqual(pwd_alerts[0]["verification_route"], ROUTE_AGENT1_COLLECTION)
            self.assertEqual(pwd_alerts[0]["alert_status"], ALERT_STATUS_PENDING_COLLECTION)
            self.assertNotIn("Aucune ressource Boto3", pwd_alerts[0]["description"])

            # AdministratorAccess non collecté + list_policies DENIED -> INCONCLUSIVE (UNVERIFIABLE_TECHNICAL)
            admin_alerts = by_rule["iam_aws_attached_policy_no_administrative_privileges"]["alerts"]
            self.assertEqual(len(admin_alerts), 1)
            self.assertEqual(admin_alerts[0]["alert_type"], ALERT_INSUFFICIENT_INFORMATION)
            self.assertEqual(admin_alerts[0]["verification_route"], ROUTE_NONE)
            self.assertEqual(admin_alerts[0]["alert_status"], ALERT_STATUS_UNVERIFIABLE_TECHNICAL)
            self.assertNotEqual(admin_alerts[0]["verification_route"], ROUTE_HUMAN_REVIEW)
            self.assertNotEqual(admin_alerts[0]["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
            gc.collect()

    def test_evaluate_run_risks_propagates_context_and_supports_legacy_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "temp_eval.db"
            run_id, _ = _create_temp_run(
                db_path,
                services_attempted_json=json.dumps(
                    {
                        "iam": {
                            "status": "COMPLETED",
                            "operations": [
                                {"operation": "get_account_password_policy", "status": "COMPLETED"}
                            ],
                        }
                    }
                ),
                resources=[
                    {
                        "resource_id": "123456789012",
                        "arn": None,
                        "resource_type": "AWS::IAM::AccountPasswordPolicy",
                        "service": "iam",
                        "account_id": "123456789012",
                        "properties": {"configured": True, "MinimumPasswordLength": 8},
                    }
                ],
                findings=[
                    # Nouvel enregistrement enrichi (avec status_detail + ocsf_raw)
                    {
                        "rule_id": "iam_password_policy_minimum_length_14",
                        "framework": "CIS-4.0.1",
                        "severity": "MEDIUM",
                        "resource_id": "arn:aws:iam:eu-west-3:123456789012:password-policy",
                        "title": "IAM password policy requires at least 14 characters",
                        "details": {
                            "schema_version": "1.1",
                            "description": "Minimum password length check.",
                            "status_detail": "MinimumPasswordLength is 8 (< 14).",
                            "remediation_references": [
                                "https://hub.prowler.com/check/iam_password_policy_minimum_length_14"
                            ],
                            "compliance": {"CIS-4.0.1": ["1.8"]},
                            "ocsf_raw": {"raw_marker": "preserved_in_sqlite"},
                        },
                    },
                    # Ancien enregistrement minimal (sans status_detail ni ocsf_raw ni compliance)
                    {
                        "rule_id": "legacy_iam_check",
                        "severity": "LOW",
                        "resource_id": "arn:aws:iam::aws:policy/AdministratorAccess",
                        "title": "Legacy finding title",
                        "details": {
                            "description": "Legacy finding description only.",
                            "region": "eu-west-3",
                        },
                    },
                ],
            )

            result = evaluate_run_risks(
                run_id=run_id,
                use_llm=False,
                save_to_db=True,
                db_path=db_path,
            )

            # Propagation des statuts de collecte et métadonnées
            self.assertEqual(result["service_statuses"]["iam"]["status"], "COMPLETED")
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["scan_metadata"]["account_id"], "123456789012")
            self.assertEqual(result["scan_metadata"]["regions"], ["eu-west-3"])

            by_rule = {a["factors"]["rule_id"]: a for a in result["assessments"]}
            pwd_assessment = by_rule["iam_password_policy_minimum_length_14"]
            legacy_assessment = by_rule["legacy_iam_check"]

            # Alias password-policy résolu -> aucune absence Boto3 signalée
            self.assertEqual(pwd_assessment["factors"]["missing_data"], [])
            # Libellé fallback corrigé (use_llm=False)
            self.assertIn(
                "Raison du fallback : use_llm=False",
                pwd_assessment["factors"]["uncertainties"],
            )
            # control_context présent et fidèle
            self.assertEqual(
                pwd_assessment["factors"]["control_context"]["status_detail"],
                "MinimumPasswordLength is 8 (< 14).",
            )
            self.assertEqual(
                pwd_assessment["factors"]["control_context"]["compliance_frameworks"],
                ["CIS-4.0.1"],
            )

            # Rétrocompatibilité de l'ancien enregistrement
            self.assertIn(
                "Aucune ressource Boto3 ne correspond à 'arn:aws:iam::aws:policy/AdministratorAccess'.",
                legacy_assessment["factors"]["missing_data"],
            )
            self.assertIsNone(legacy_assessment["factors"]["control_context"]["status_detail"])
            self.assertEqual(legacy_assessment["factors"]["control_context"]["remediation_references"], [])

            # ocsf_raw reste intact en base SQLite mais n'encombre pas _prepare_context()
            with contextlib.closing(get_connection(db_path)) as conn:
                row = conn.execute(
                    "SELECT * FROM findings WHERE rule_id = 'iam_password_policy_minimum_length_14'"
                ).fetchone()
            self.assertEqual(json.loads(row["details_json"])["ocsf_raw"], {"raw_marker": "preserved_in_sqlite"})
            ctx = _prepare_context("FINDING", dict(row), {}, {}, {})
            self.assertNotIn("ocsf_raw", ctx["event"]["details"])
            self.assertTrue(ctx["event"]["details"]["has_ocsf_raw"])
            gc.collect()

    def test_evaluate_run_risks_with_no_collection_run_row_returns_unknown_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "temp_empty.db"
            init_db(db_path)
            with contextlib.closing(get_connection(db_path)) as conn:
                ctx = _reconstruct_collection_context(conn, run_id=999)
            self.assertEqual(ctx["service_statuses"], {})
            self.assertEqual(ctx["errors"], [])
            self.assertEqual(ctx["scan_metadata"]["status"], "UNKNOWN")
            gc.collect()


ACCOUNT = "123456789012"
USER_ARN = f"arn:aws:iam::{ACCOUNT}:user/alice.martin"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _admin_document(action: str = "*") -> dict:
    return {"Statement": [{"Sid": "SecretSid", "Effect": "Allow", "Action": action, "Resource": "*"}]}


def _iam_resources(admin_document) -> list:
    user = {
        "resource_id": "AIDASECRETID", "arn": USER_ARN, "resource_type": "AWS::IAM::User", "service": "iam",
        "region": None, "account_id": ACCOUNT, "collected_at": "2026-12-27T00:00:00Z",
        "properties": {
            "UserName": "alice.martin",
            "AttachedPolicies": [ADMIN_ARN],
            "InlinePolicies": [{"PolicyName": "p", "PolicyDocument": _admin_document("iam:PassRole")}],
            "PermissionsBoundary": None,
            "MFADevices": [],
            "AccessKeys": [{"KeyIdSuffix": "7QXA", "Status": "Active", "CreateDate": "2026-06-01T00:00:00Z",
                            "AccessKeyLastUsed": {"LastUsedDate": "2026-12-24T00:00:00Z"}}],
        },
    }
    policy = {"resource_id": ADMIN_ARN, "arn": ADMIN_ARN, "resource_type": "AWS::IAM::ManagedPolicy",
              "service": "iam", "region": None, "account_id": ACCOUNT,
              "properties": {"PolicyDocument": admin_document}}
    return [user, policy]


def _iam_finding() -> dict:
    return {
        "id": 1, "rule_id": "iam_user_mfa_enabled_console_access", "severity": "HIGH", "status_code": "FAIL",
        "resource_id": USER_ARN, "title": "User has MFA",
        "details_json": json.dumps({
            "status_detail": "User alice.martin has no MFA; key AKIAABCDEFGHIJKLMNOP.",
            "resource_data": {"metadata": {"secret": "PROWLER-METADATA"}},
        }),
    }


class TestAgent3MinimizedLlmContext(unittest.TestCase):
    """Rien de sensible ne part vers Gemini ; les services non IAM sont inchangés."""

    def _minimize(self, item_type: str, item: dict, admin_document=None, drifts=None):
        index = _build_resource_index(_iam_resources(admin_document or _admin_document()))
        context = _prepare_context(item_type, item, index, drifts or {}, {})
        minimized, aliases = _minimize_context_for_llm(context, index)
        return minimized, aliases, json.dumps(minimized, ensure_ascii=False)

    def _assert_nothing_sensitive(self, sent: str) -> None:
        for forbidden in (ACCOUNT, "alice.martin", "AIDASECRETID", "7QXA", "AKIAABCDEFGHIJKLMNOP",
                          "PROWLER-METADATA", "SecretSid", "Statement", "PolicyDocument", "resource_data"):
            self.assertNotIn(forbidden, sent)

    def test_iam_finding_context_is_reduced_to_signals(self) -> None:
        minimized, aliases, sent = self._minimize("FINDING", _iam_finding())
        self._assert_nothing_sensitive(sent)
        resource = minimized["agent1_resource"]
        self.assertEqual(resource["resource_id"], "resource-1")
        self.assertEqual(aliases["resource-1"], USER_ARN)
        self.assertIs(resource["policy_signals"]["allow_all_actions_all_resources"], True)
        self.assertEqual(resource["policy_signals"]["sensitive_actions"], ["iam:passrole"])
        self.assertEqual(resource["attached_policy_names"], ["AdministratorAccess"])
        self.assertEqual(resource["mfa_device_count"], 0)
        self.assertIs(resource["has_permissions_boundary"], False)
        self.assertEqual(resource["access_keys"], [{"status": "Active", "age_days": 209, "days_since_last_use": 3}])
        self.assertIn("effectives", minimized["analysis_limits"][0])

    def test_unread_document_is_unknown_and_never_false(self) -> None:
        minimized, _, _ = self._minimize("FINDING", _iam_finding(), {"_collection_status": "UNAVAILABLE"})
        signals = minimized["agent1_resource"]["policy_signals"]
        self.assertIsNone(signals["allow_all_actions_all_resources"])
        self.assertEqual(signals["documents_not_read"], 1)

    def test_iam_drift_diffs_are_filtered_too(self) -> None:
        diff = {"InlinePolicies": {"before": [], "after": [{"PolicyName": "p", "PolicyDocument": _admin_document()}]}}
        drift = {"id": 2, "resource_id": "AIDASECRETID", "resource_type": "AWS::IAM::User",
                 "change_type": "MODIFIED", "diff_json": json.dumps(diff)}
        minimized, _, sent = self._minimize("DRIFT", drift, drifts=_build_correlation_index(
            [dict(drift, id=3)]))
        self._assert_nothing_sensitive(sent)
        self.assertEqual(minimized["event"]["diff"]["changed_properties"], ["InlinePolicies"])
        self.assertEqual(minimized["event"]["diff"]["after"]["inline_policy_count"], 1)
        self.assertEqual(len(minimized["correlated_unapproved_drifts"]), 1)

    def test_trust_policy_is_summarized(self) -> None:
        role = {"resource_id": "AROAX", "arn": f"arn:aws:iam::{ACCOUNT}:role/app", "resource_type": "AWS::IAM::Role",
                "service": "iam", "account_id": ACCOUNT, "properties": {"AssumeRolePolicyDocument": {"Statement": [
                    {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                     "Action": "sts:AssumeRole"}]}}}
        index = _build_resource_index([role])
        context = _prepare_context("FINDING", dict(_iam_finding(), resource_id=role["arn"]), index, {}, {})
        minimized, _ = _minimize_context_for_llm(context, index)
        trust = minimized["agent1_resource"]["trust"]
        self.assertIs(trust["external_account"], True)
        self.assertIs(trust["public_principal"], False)
        self.assertNotIn("999999999999", json.dumps(minimized))

    def test_non_iam_context_keeps_only_allowed_fields(self) -> None:
        context = {"event": {"type": "FINDING", "rule_id": "s3_bucket_public", "resource_id": "paie-docs"},
                   "agent1_resource": {"service": "s3", "account_id": ACCOUNT, "resource_id": "paie-docs",
                                       "resource_type": "AWS::S3::Bucket",
                                       "properties": {"versioning": "Suspended", "note": "owner bob@corp.com",
                                                      "Tags": [{"Key": "carol", "Value": "dave"}],
                                                      "public_access_block": {"BlockPublicAcls": False}}},
                   "missing_data": []}
        original = json.dumps(context)
        minimized, _ = _minimize_context_for_llm(context, {})
        sent = json.dumps(minimized)
        for forbidden in (ACCOUNT, "bob@corp.com", "paie-docs", "carol", "dave"):
            self.assertNotIn(forbidden, sent)
        self.assertEqual(minimized["agent1_resource"]["versioning"], "Suspended")
        self.assertIs(minimized["agent1_resource"]["public_access_block"]["BlockPublicAcls"], False)
        self.assertEqual(minimized["event"]["rule_id"], "s3_bucket_public")
        self.assertEqual(json.dumps(context), original)  # données locales intactes

    def test_run_restores_aliases_and_identifies_the_drift_service(self) -> None:
        sent: list = []

        def fake_llm(context, **kwargs):
            sent.append(json.dumps(context))
            axis = {"score": 4, "evidences": ["resource-1"], "justification": "RESOURCE-1 sans MFA"}
            return {"G": axis, "E": axis, "I": axis, "global_summary": "Compte resource-1 à vérifier.",
                    "recommendations": [{"title": "MFA", "solution": "Activer le MFA sur resource-1.",
                                         "steps": ["Ouvrir resource-1."]}],
                    "contradictions": [], "uncertainties": []}

        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "iam.db"

            def save(mfa):
                user = _iam_resources(_admin_document())[0]
                user["properties"] = {"UserName": "alice.martin", "MFADevices": mfa}
                return save_cartography_result(
                    {"scan_metadata": {"status": "COMPLETED"},
                     "service_statuses": {"iam": {"status": "COMPLETED", "operations": []}},
                     "resources": [user]}, db_path=db_path)

            base = save([{"Type": "virtual"}])
            approve_baseline(base["snapshot_id"], approved_by="tester", db_path=db_path)
            current = save([])
            detect_drift(current["run_id"], current["snapshot_id"], db_path=db_path)
            with patch.object(agent3, "_call_llm_for_gei", fake_llm):
                result = evaluate_run_risks(current["run_id"], db_path=db_path)
            gc.collect()

        self.assertNotIn("alice.martin", sent[0])
        assessment = result["assessments"][0]
        factors = assessment["factors"]
        self.assertEqual((factors["G"], factors["E"], factors["I"]), (4, 4, 4))
        self.assertEqual(factors["service"], "iam")
        self.assertEqual(factors["resource_type"], "AWS::IAM::User")
        self.assertIn("alice.martin", assessment["justification"])
        self.assertNotIn("resource-1", json.dumps(result["assessments"]).lower())
        self.assertIn("alice.martin", json.dumps(factors["llm_proposal"]["recommendations"]))


FREE_TEXTS = (
    "L'utilisateur carol n'a pas de MFA.",
    "L’UTILISATRICE CAROL, l’amie d'Amélie O'Brien, possède une clé.",
    "Le rôle « Equipe-Paie » et le groupe 'equipe_paie' sont trop permissifs ; voir equipe.paie!",
    "Comptes : carol;dave|frank/grace (heidi) [ivan] {judy}.",
    "User carol has no MFA. CAROL's key, Carol’s password, c.a.r.o.l, carol_dupont, carol-dupont.",
    "Owner:\tcarol\ncontact=carol@corp.com; account 1234-5678-9012 / 1234 5678 9012.",
)
FORBIDDEN = ("carol", "c.a.r.o.l", "amélie", "brien", "paie", "dave", "frank", "grace", "heidi", "ivan",
             "judy", "corp.com", "1234", "9012")


class TestAgent3Confidentiality(unittest.TestCase):
    """Aucun texte libre ne part, quelle que soit la langue ou l'écriture du nom."""

    def _sent(self, text: str, resources: list):
        index = _build_resource_index(resources)
        finding = {"id": 1, "rule_id": "iam_x", "severity": "HIGH", "status_code": "FAIL",
                   "resource_id": resources[0]["arn"], "title": text, "framework": text,
                   "details_json": json.dumps({"description": text, "status_detail": text, "risk_details": text,
                                               "remediation": {"text": text}, "region": text})}
        drift = {"id": 2, "resource_id": resources[0]["arn"], "change_type": "MODIFIED",
                 "diff_json": json.dumps({"Tags": {"before": [], "after": [{text: text}]},
                                          text: {"before": None, "after": text}})}
        context = _prepare_context("FINDING", finding, index, _build_correlation_index([drift]),
                                   _build_correlation_index([dict(finding, id=3)]))
        minimized, reverse = _minimize_context_for_llm(context, index)
        return minimized, reverse, json.dumps(minimized, ensure_ascii=False)

    def _user(self, **properties) -> dict:
        return {"resource_id": "AIDAEXEMPLE000001", "arn": f"arn:aws:iam::{ACCOUNT}:user/equipe-paie/zoe",
                "resource_type": "AWS::IAM::User", "service": "iam", "account_id": ACCOUNT,
                "collected_at": "2026-12-27T00:00:00Z",
                "properties": {"UserName": "zoe", "Path": "/equipe-paie/", "CreateDate": "2026-12-17T00:00:00Z",
                               "Description": "owner carol", "Tags": [{"Key": "carol", "Value": "paie"}],
                               **properties}}

    def test_free_text_names_never_leave_in_french_or_english(self) -> None:
        for text in FREE_TEXTS:
            with self.subTest(text=text):
                sent = self._sent(text, [self._user()])[2].lower()
                for forbidden in (*FORBIDDEN, "zoe", ACCOUNT, "aidaexemple", "2026-12-17"):
                    self.assertNotIn(forbidden, sent)

    def test_structured_names_are_pseudonymised_and_restorable(self) -> None:
        user = self._user(GroupNames=["Projet-Atlas", "projet-atlas", "l'équipe.d_été"],
                          AttachedPolicies=[f"arn:aws:iam::{ACCOUNT}:policy/Atlas-Deploy", ADMIN_ARN])
        minimized, reverse, sent = self._sent("x", [user])
        resource = minimized["agent1_resource"]
        self.assertEqual(resource["group_names"], ["iam-group-1", "iam-group-1", "iam-group-2"])
        self.assertEqual(resource["attached_policy_names"], ["iam-policy-1", "AdministratorAccess"])
        self.assertEqual(resource["age_days"], 10)
        self.assertNotIn("atlas", sent.lower())
        restored = restore_pseudonyms({"a": ["Iam-Group-2, iam-policy-1's ; iam-group-19 (RESOURCE-1)"]}, reverse)
        self.assertEqual(restored["a"][0], f"l'équipe.d_été, Atlas-Deploy's ; iam-group-19 ({user['arn']})")

    def test_aws_service_role_names_are_kept(self) -> None:
        path = "/aws-service-role/support.amazonaws.com/"
        role = {"resource_id": "AROAEXEMPLE000002", "resource_type": "AWS::IAM::Role", "service": "iam",
                "arn": f"arn:aws:iam::{ACCOUNT}:role{path}AWSServiceRoleForSupport", "account_id": ACCOUNT,
                "properties": {"RoleName": "AWSServiceRoleForSupport", "Path": path}}
        resource = self._sent("x", [role])[0]["agent1_resource"]
        self.assertEqual((resource["RoleName"], resource["Path"]), ("AWSServiceRoleForSupport", path))


class TestAgent3UnreadIamDetection(unittest.TestCase):
    """Détection des ressources non relues à partir des statuts bruts du dernier passage."""

    USER = {"service": "iam", "resource_type": "AWS::IAM::User", "arn": USER_ARN, "properties": {"UserName": "a"}}

    def test_unexplained_service_failure_hides_every_iam_resource(self) -> None:
        record = {"status": "DENIED", "operations": [{"operation": "list_users", "status": "COMPLETED"}]}
        for candidate in (record, {"status": "ERROR", "operations": []}):
            self.assertTrue(agent3._is_unread_iam_resource(self.USER, candidate))

    def test_old_snapshot_formats_are_left_unchanged(self) -> None:
        for record in (None, "DENIED", {}, {"status": "COMPLETED"}, {"status": "COMPLETED", "operations": []}):
            with self.subTest(record=record):
                self.assertIs(agent3._mask_unverified(self.USER, record), self.USER)

    def test_other_services_are_never_masked(self) -> None:
        bucket = {"service": "s3", "resource_type": "AWS::S3::Bucket", "resource_id": "b",
                  "properties": {"versioning": "Enabled"}}
        record = {"status": "DENIED", "operations": [{"operation": "list_users", "status": "DENIED"}]}
        services = {"iam": record}
        self.assertIs(agent3._mask_unverified(bucket, services), bucket)
        self.assertEqual(agent3._unverified_parts(bucket, {}, services), [])

    def test_masking_does_not_alter_the_original(self) -> None:
        record = {"status": "DENIED", "operations": [{"operation": "list_users", "status": "DENIED"}]}
        masked = agent3._mask_unverified(self.USER, {"iam": record})
        self.assertEqual(masked["properties"], {"_collection_status": "UNAVAILABLE"})
        self.assertEqual(self.USER["properties"], {"UserName": "a"})


if __name__ == "__main__":
    unittest.main()
