"""Tests unitaires locaux pour agents/agent3_evaluateur.py (bases SQLite temporaires uniquement)."""

from __future__ import annotations

import contextlib
import gc
import json
import tempfile
import unittest
from pathlib import Path

from agents.agent2_analyste import import_prowler_findings
from agents.agent3_evaluateur import (
    _build_resource_index,
    _detect_exposure,
    _prepare_context,
    _reconstruct_collection_context,
    _resolve_resource,
    evaluate_run_risks,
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
from database import get_connection, init_db, save_cartography_result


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


if __name__ == "__main__":
    unittest.main()
