"""Tests unitaires locaux pour agents/agent2_analyste.py (bases SQLite temporaires uniquement)."""

from __future__ import annotations

import contextlib
import copy
import gc
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents.agent1_cartographe import normalize_resource, protect_sensitive_values
from agents.agent2_analyste import _diff_properties, detect_drift, import_prowler_findings, normalize_prowler_finding
from database import approve_baseline, get_connection, init_db, save_cartography_result


def _sample_ocsf_fail_record() -> dict:
    """Enregistrement OCSF fidèle à iam_aws_attached_policy_no_administrative_privileges."""
    return {
        "metadata": {"event_code": "iam_aws_attached_policy_no_administrative_privileges"},
        "finding_info": {
            "uid": "prowler-aws-iam-admin-001",
            "title": "Attached AWS-managed IAM policy does not allow '*:*' administrative privileges",
            "desc": "IAM AWS-managed policies attached to identities are inspected for '*:*'.",
            "types": ["Software and Configuration Checks/AWS Security Best Practices"],
            "attacks": [{"technique": {"uid": "T1078"}}],
        },
        "severity": "CRITICAL",
        "status_code": "FAIL",
        "status_detail": "AWS policy AdministratorAccess is attached and allows '*:*' administrative privileges.",
        "message": "AdministratorAccess grants full admin privileges.",
        "risk_details": "Unrestricted '*:*' access enables any action on any resource.",
        "resources": [
            {
                "uid": "arn:aws:iam::aws:policy/AdministratorAccess",
                "name": "AdministratorAccess",
                "type": "AwsIamPolicy",
                "region": "eu-west-3",
                "labels": ["iam", "managed-policy"],
                "data": {"metadata": {"is_aws_managed": True}},
            }
        ],
        "remediation": {
            "desc": "Detach AdministratorAccess and apply least privilege.",
            "references": [
                "https://hub.prowler.com/check/iam_aws_attached_policy_no_administrative_privileges"
            ],
        },
        "unmapped": {
            "compliance": {"CIS-4.0.1": ["1.16"], "NIST-CSF-2.0": ["PR.AA-05"]},
            "related_url": "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html",
            "additional_urls": ["https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html"],
            "categories": ["identity"],
            "notes": "Review attached entities.",
            "depends_on": [],
            "related_to": [],
        },
    }


class TestAgent2Analyste(unittest.TestCase):
    """Vérifie la normalisation enrichie, la préservation ocsf_raw et la rétrocompatibilité."""

    def test_preserves_ocsf_fields_and_raw_record_without_mutation(self) -> None:
        raw = _sample_ocsf_fail_record()
        raw_snapshot = copy.deepcopy(raw)

        normalized = normalize_prowler_finding(raw)

        # Anciens champs conservés à l'identique
        self.assertEqual(normalized["rule_id"], "iam_aws_attached_policy_no_administrative_privileges")
        self.assertEqual(normalized["framework"], "CIS-4.0.1, NIST-CSF-2.0")
        self.assertEqual(normalized["severity"], "CRITICAL")
        self.assertEqual(normalized["status_code"], "FAIL")
        self.assertEqual(normalized["resource_id"], "arn:aws:iam::aws:policy/AdministratorAccess")
        self.assertEqual(
            normalized["title"],
            "Attached AWS-managed IAM policy does not allow '*:*' administrative privileges",
        )

        details = normalized["details"]
        # Anciennes clés details préservées
        self.assertEqual(
            details["description"],
            "IAM AWS-managed policies attached to identities are inspected for '*:*'.",
        )
        self.assertEqual(details["region"], "eu-west-3")
        self.assertEqual(details["resource_type"], "AwsIamPolicy")
        self.assertEqual(details["remediation"], "Detach AdministratorAccess and apply least privilege.")
        self.assertEqual(details["compliance"], {"CIS-4.0.1": ["1.16"], "NIST-CSF-2.0": ["PR.AA-05"]})

        # Nouvelles clés critiques préservées
        self.assertEqual(details["schema_version"], "1.1")
        self.assertEqual(
            details["status_detail"],
            "AWS policy AdministratorAccess is attached and allows '*:*' administrative privileges.",
        )
        self.assertEqual(details["risk_details"], "Unrestricted '*:*' access enables any action on any resource.")
        self.assertEqual(
            details["remediation_references"],
            ["https://hub.prowler.com/check/iam_aws_attached_policy_no_administrative_privileges"],
        )
        self.assertEqual(
            details["related_url"],
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html",
        )
        self.assertEqual(details["resource_data"], {"metadata": {"is_aws_managed": True}})
        self.assertEqual(details["resource_name"], "AdministratorAccess")
        self.assertEqual(details["resources_count"], 1)
        self.assertEqual(details["ocsf_raw"], raw_snapshot)

        # La mutation des données normalisées (y compris resource_labels et ocsf_raw)
        # ne modifie jamais le record OCSF d'origine.
        details["resource_labels"].append("mutated-label")
        details["resource_data"]["metadata"]["is_aws_managed"] = False
        details["remediation_references"].append("https://mutated.example")
        details["compliance"]["CIS-4.0.1"].append("9.99")
        details["ocsf_raw"]["status_detail"] = "mutated"
        self.assertEqual(raw, raw_snapshot)

    def test_import_prowler_findings_supports_ndjson_temp_file(self) -> None:
        rec_fail = _sample_ocsf_fail_record()
        rec_pass = copy.deepcopy(rec_fail)
        rec_pass["status_code"] = "PASS"
        rec_pass["status_detail"] = "No admin policy attached."
        rec_pass["resources"][0]["uid"] = "arn:aws:iam::aws:policy/ReadOnlyAccess"

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            db_path = tmp / "ndjson_temp.db"
            ndjson_path = tmp / "prowler_sample.ndjson"
            ndjson_path.write_text(
                json.dumps(rec_fail) + "\n" + json.dumps(rec_pass) + "\n",
                encoding="utf-8",
            )
            init_db(db_path)
            ids = save_cartography_result(
                {
                    "scan_metadata": {
                        "scan_id": "scan-ndjson",
                        "started_at": "2026-12-18T10:00:00Z",
                        "finished_at": "2026-12-18T10:01:00Z",
                        "account_id": "123456789012",
                        "region": "eu-west-3",
                        "status": "COMPLETED",
                    },
                    "service_statuses": {"iam": {"status": "COMPLETED", "operations": []}},
                    "resources": [],
                    "errors": [],
                    "collection_summary": {},
                },
                db_path=db_path,
            )

            res = import_prowler_findings(
                run_id=ids["run_id"],
                snapshot_id=ids["snapshot_id"],
                prowler_file=ndjson_path,
                save_to_db=True,
                db_path=db_path,
            )
            self.assertEqual(res["status"], "COMPLETED")
            self.assertEqual(res["summary"], {"total": 2, "fail": 1, "pass": 1, "other": 0})
            with contextlib.closing(get_connection(db_path)) as conn:
                rows = conn.execute("SELECT status_code, details_json FROM findings ORDER BY id").fetchall()
            self.assertEqual([r["status_code"] for r in rows], ["FAIL", "PASS"])
            self.assertEqual(json.loads(rows[0]["details_json"])["ocsf_raw"], rec_fail)
            self.assertEqual(json.loads(rows[1]["details_json"])["ocsf_raw"], rec_pass)
            gc.collect()

    def test_detect_drift_no_baseline_and_added_removed_modified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "drift_temp.db"
            init_db(db_path)

            base_ids = save_cartography_result(
                {
                    "scan_metadata": {
                        "scan_id": "scan-base",
                        "started_at": "2026-12-18T09:00:00Z",
                        "finished_at": "2026-12-18T09:01:00Z",
                        "account_id": "123456789012",
                        "region": "eu-west-3",
                        "status": "COMPLETED",
                    },
                    "service_statuses": {"s3": {"status": "COMPLETED", "operations": []}},
                    "resources": [
                        {
                            "resource_id": "bucket-mod",
                            "arn": "arn:aws:s3:::bucket-mod",
                            "resource_type": "AWS::S3::Bucket",
                            "service": "s3",
                            "region": "eu-west-3",
                            "account_id": "123456789012",
                            "properties": {"versioning": "Enabled"},
                        },
                        {
                            "resource_id": "bucket-old",
                            "arn": "arn:aws:s3:::bucket-old",
                            "resource_type": "AWS::S3::Bucket",
                            "service": "s3",
                            "region": "eu-west-3",
                            "account_id": "123456789012",
                            "properties": {"versioning": "Suspended"},
                        },
                    ],
                    "errors": [],
                    "collection_summary": {},
                },
                db_path=db_path,
            )

            # Sans baseline approuvée
            no_base = detect_drift(
                run_id=base_ids["run_id"],
                snapshot_id=base_ids["snapshot_id"],
                db_path=db_path,
            )
            self.assertEqual(no_base["status"], "NO_BASELINE")

            # Approbation puis détection ADDED / REMOVED / MODIFIED
            approve_baseline(base_ids["snapshot_id"], approved_by="tester", db_path=db_path)
            curr_ids = save_cartography_result(
                {
                    "scan_metadata": {
                        "scan_id": "scan-curr",
                        "started_at": "2026-12-18T10:00:00Z",
                        "finished_at": "2026-12-18T10:01:00Z",
                        "account_id": "123456789012",
                        "region": "eu-west-3",
                        "status": "COMPLETED",
                    },
                    "service_statuses": {"s3": {"status": "COMPLETED", "operations": []}},
                    "resources": [
                        {
                            "resource_id": "bucket-mod",
                            "arn": "arn:aws:s3:::bucket-mod",
                            "resource_type": "AWS::S3::Bucket",
                            "service": "s3",
                            "region": "eu-west-3",
                            "account_id": "123456789012",
                            "properties": {"versioning": "Suspended"},
                        },
                        {
                            "resource_id": "bucket-new",
                            "arn": "arn:aws:s3:::bucket-new",
                            "resource_type": "AWS::S3::Bucket",
                            "service": "s3",
                            "region": "eu-west-3",
                            "account_id": "123456789012",
                            "properties": {"versioning": "Enabled"},
                        },
                    ],
                    "errors": [],
                    "collection_summary": {},
                },
                db_path=db_path,
            )

            drift_res = detect_drift(
                run_id=curr_ids["run_id"],
                snapshot_id=curr_ids["snapshot_id"],
                db_path=db_path,
            )
            self.assertEqual(drift_res["status"], "COMPLETED")
            self.assertEqual(
                drift_res["summary"],
                {"added": 1, "removed": 1, "modified": 1, "total": 3},
            )
            by_id = {d["resource_id"]: d["change_type"] for d in drift_res["drifts"]}
            self.assertEqual(
                by_id,
                {"bucket-new": "ADDED", "bucket-old": "REMOVED", "bucket-mod": "MODIFIED"},
            )
            gc.collect()

    def test_null_fields_and_minimal_legacy_record_do_not_crash(self) -> None:
        null_record = {
            "metadata": None,
            "finding_info": None,
            "resources": None,
            "unmapped": None,
            "remediation": None,
            "severity": None,
            "status_code": "FAIL",
            "status_detail": "Fallback detail when desc is missing.",
        }
        normalized = normalize_prowler_finding(null_record)
        self.assertEqual(normalized["rule_id"], "unknown_rule")
        self.assertEqual(normalized["severity"], "UNKNOWN")
        self.assertEqual(normalized["details"]["description"], "Fallback detail when desc is missing.")
        self.assertEqual(normalized["details"]["status_detail"], "Fallback detail when desc is missing.")
        self.assertEqual(normalized["details"]["remediation_references"], [])
        self.assertEqual(normalized["details"]["compliance"], {})
        self.assertEqual(normalized["details"]["ocsf_raw"], null_record)

    def test_multiple_resources_keep_primary_id_and_record_all(self) -> None:
        record = _sample_ocsf_fail_record()
        record["resources"].append(
            {
                "uid": "arn:aws:iam::123456789012:role/AppRole",
                "name": "AppRole",
                "type": "AwsIamRole",
                "region": "eu-west-3",
            }
        )
        normalized = normalize_prowler_finding(record)
        self.assertEqual(normalized["resource_id"], "arn:aws:iam::aws:policy/AdministratorAccess")
        self.assertEqual(normalized["details"]["resources_count"], 2)
        self.assertEqual(len(normalized["details"]["resources_all"]), 2)

    def test_import_prowler_findings_persists_ocsf_raw_in_temp_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            db_path = tmp / "test_temp.db"
            prowler_path = tmp / "prowler_sample.json"
            record = _sample_ocsf_fail_record()
            prowler_path.write_text(json.dumps([record]), encoding="utf-8")

            init_db(db_path)
            ids = save_cartography_result(
                {
                    "scan_metadata": {
                        "scan_id": "scan-temp-1",
                        "started_at": "2026-12-18T10:00:00Z",
                        "finished_at": "2026-12-18T10:01:00Z",
                        "account_id": "123456789012",
                        "region": "eu-west-3",
                        "status": "COMPLETED",
                    },
                    "service_statuses": {"iam": {"status": "COMPLETED", "operations": []}},
                    "resources": [],
                    "errors": [],
                    "collection_summary": {},
                },
                db_path=db_path,
            )

            res = import_prowler_findings(
                run_id=ids["run_id"],
                snapshot_id=ids["snapshot_id"],
                prowler_file=prowler_path,
                save_to_db=True,
                db_path=db_path,
            )
            self.assertEqual(res["status"], "COMPLETED")
            self.assertEqual(res["summary"]["fail"], 1)

            with contextlib.closing(get_connection(db_path)) as conn:
                row = conn.execute("SELECT details_json FROM findings WHERE run_id = ?", (ids["run_id"],)).fetchone()
            details = json.loads(row["details_json"])
            self.assertEqual(details["status_detail"], record["status_detail"])
            self.assertEqual(details["ocsf_raw"], record)
            gc.collect()

    def test_login_activity_alone_is_not_a_drift(self) -> None:
        def user(last_used: str, status: str = "Active") -> dict:
            return {
                "UserName": "alice",
                "PasswordLastUsed": last_used,
                "AccessKeys": [{"Status": status, "AccessKeyLastUsed": {"LastUsedDate": last_used}}],
            }

        before, after = "2026-12-01T08:00:00Z", "2026-12-27T09:30:00Z"
        self.assertEqual(_diff_properties(user(before), user(after)), {})
        # Première connexion : la date apparaît, sans autre changement.
        self.assertEqual(
            _diff_properties({"UserName": "alice"}, {"UserName": "alice", "PasswordLastUsed": after}), {}
        )

    def test_real_changes_remain_detected_next_to_login_activity(self) -> None:
        def user(path: str, last_used: str, status: str) -> dict:
            return {
                "Path": path,
                "PasswordLastUsed": last_used,
                "AccessKeys": [{"Status": status, "AccessKeyLastUsed": {"LastUsedDate": last_used}}],
            }

        changes = _diff_properties(
            user("/", "2026-12-01T08:00:00Z", "Inactive"),
            user("/admins/", "2026-12-27T09:30:00Z", "Active"),
        )
        self.assertEqual(sorted(changes), ["AccessKeys", "Path"])
        self.assertEqual(changes["AccessKeys"]["after"], [{"Status": "Active"}])


ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
UNAVAILABLE = {"_collection_status": "UNAVAILABLE"}


def _iam_user(**properties) -> dict:
    return {"resource_id": "AIDAUSER", "resource_type": "AWS::IAM::User", "service": "iam",
            "region": None, "properties": {"UserName": "alice", **properties}}


def _aws_policy() -> dict:
    return {"resource_id": ADMIN_ARN, "arn": ADMIN_ARN, "resource_type": "AWS::IAM::ManagedPolicy",
            "service": "iam", "region": None, "properties": {"PolicyName": "AdministratorAccess"}}


class TestAgent2IamObservation(unittest.TestCase):
    """Distingue une valeur observée, indisponible ou jamais observée."""

    def _drift(self, before: list, after: list, *, errors: list | None = None, operations: list | None = None) -> dict:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "iam.db"

            def save(resources, scan_errors, scan_operations):
                return save_cartography_result(
                    {
                        "scan_metadata": {"scan_id": "scan", "status": "COMPLETED"},
                        "service_statuses": {"iam": {"status": "COMPLETED", "operations": scan_operations}},
                        "resources": resources,
                        "errors": scan_errors,
                        "collection_summary": {},
                    },
                    db_path=db_path,
                )

            base = save(before, [], [])
            approve_baseline(base["snapshot_id"], approved_by="tester", db_path=db_path)
            current = save(after, errors or [], operations or [])
            result = detect_drift(current["run_id"], current["snapshot_id"], db_path=db_path)
            with contextlib.closing(get_connection(db_path)) as conn:
                result["stored_ids"] = [r["id"] for r in conn.execute("SELECT id FROM drifts ORDER BY id")]
            gc.collect()
        return result

    def _changed_keys(self, before: dict, after: dict) -> list:
        result = self._drift([_iam_user(**before)], [_iam_user(**after)])
        return sorted(key for drift in result["drifts"] for key in drift["diff"])

    def test_key_absent_from_old_baseline_is_not_a_drift(self) -> None:
        result = self._drift([_iam_user()], [_iam_user(MFADevices=[], PermissionsBoundary=None)])
        self.assertEqual(result["drifts"], [])
        self.assertEqual(result["not_evaluated"], {"properties": 2, "resources": 0})
        self.assertIn("2 propriété(s)", result["message"])
        # Sens inverse : collecte détaillée désactivée après la référence.
        self.assertEqual(self._changed_keys({"MFADevices": []}, {}), [])

    def test_observed_iam_changes_remain_detected(self) -> None:
        self.assertEqual(self._changed_keys({"MFADevices": [{"Type": "virtual"}]}, {"MFADevices": []}), ["MFADevices"])
        self.assertEqual(self._changed_keys({"AttachedPolicies": []}, {"AttachedPolicies": [ADMIN_ARN]}), ["AttachedPolicies"])
        self.assertEqual(self._changed_keys({"PermissionsBoundary": ADMIN_ARN}, {"PermissionsBoundary": None}), ["PermissionsBoundary"])
        self.assertEqual(
            self._changed_keys({"AccessKeys": [{"Status": "Inactive"}]}, {"AccessKeys": [{"Status": "Active"}]}),
            ["AccessKeys"],
        )

    def test_unavailable_value_is_ignored_and_reported(self) -> None:
        for before, after in ((UNAVAILABLE, []), ([], UNAVAILABLE)):
            result = self._drift([_iam_user(MFADevices=before)], [_iam_user(MFADevices=after)])
            self.assertEqual(result["drifts"], [])
            self.assertEqual(result["not_evaluated"], {"properties": 1, "resources": 0})

    def test_absent_key_outside_iam_keeps_existing_behaviour(self) -> None:
        bucket = {"resource_id": "b", "resource_type": "AWS::S3::Bucket", "service": "s3", "region": None}
        result = self._drift([{**bucket, "properties": {}}], [{**bucket, "properties": {"AttachedPolicies": []}}])
        self.assertEqual(result["summary"]["modified"], 1)

    def test_aws_policy_is_not_added_or_removed_when_not_observed_on_both_sides(self) -> None:
        old, new = [_iam_user()], [_iam_user(AttachedPolicies=[ADMIN_ARN]), _aws_policy()]
        added = self._drift(old, new)
        self.assertEqual(added["drifts"], [])
        self.assertEqual(added["not_evaluated"]["resources"], 1)
        removed = self._drift(new, old)
        self.assertEqual(removed["drifts"], [])

    def test_aws_policy_newly_attached_is_detected(self) -> None:
        result = self._drift([_iam_user(AttachedPolicies=[])], [_iam_user(AttachedPolicies=[ADMIN_ARN]), _aws_policy()])
        self.assertEqual(result["summary"], {"added": 1, "removed": 0, "modified": 1, "total": 2})
        self.assertNotIn("not_evaluated", result)

    def test_detail_errors_do_not_hide_a_removed_role(self) -> None:
        role = {"resource_id": "AROAROLE", "resource_type": "AWS::IAM::Role", "service": "iam",
                "region": None, "properties": {}}

        def scan(failed: str):
            return self._drift(
                [role], [],
                errors=[{"service": "iam", "operation": failed, "status": "DENIED"}],
                operations=[{"operation": "list_roles", "status": "COMPLETED"},
                            {"operation": failed, "status": "DENIED"}],
            )

        self.assertEqual(scan("list_mfa_devices")["summary"]["removed"], 1)
        # Un échec sur une liste bloque toujours la suppression.
        self.assertEqual(scan("list_users")["summary"]["removed"], 0)

    def test_saved_drifts_and_findings_carry_their_database_id(self) -> None:
        result = self._drift([_iam_user()], [_iam_user(Path="/x/")])
        self.assertEqual([d["id"] for d in result["drifts"]], result["stored_ids"])

        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "f.db"
            prowler = Path(tmp_dir) / "p.json"
            prowler.write_text(json.dumps([_sample_ocsf_fail_record()]), encoding="utf-8")
            ids = save_cartography_result({"scan_metadata": {"status": "COMPLETED"}}, db_path=db_path)
            imported = import_prowler_findings(ids["run_id"], ids["snapshot_id"], prowler, db_path=db_path)
            with contextlib.closing(get_connection(db_path)) as conn:
                stored = [r["id"] for r in conn.execute("SELECT id FROM findings")]
            self.assertEqual([f["id"] for f in imported["findings"]], stored)
            gc.collect()


KEY = "cle-de-test-locale-0123456789abcdef"
SECRET_OLD = "EXTERNAL-ID-ANCIEN-EN-CLAIR"
SECRET_NEW = "EXTERNAL-ID-NOUVEAU-EN-CLAIR"


@contextlib.contextmanager
def _key(value: str | None):
    with patch.dict(os.environ):
        os.environ.pop("IAM_FINGERPRINT_KEY", None)
        if value is not None:
            os.environ["IAM_FINGERPRINT_KEY"] = value
        yield


def _role(secret: str, action: str = "sts:AssumeRole", *, encoded: bool = False) -> dict:
    trust = {"Statement": [{"Effect": "Allow", "Action": action,
                            "Condition": {"StringEquals": {"sts:ExternalId": secret}}}]}
    return normalize_resource(
        service="iam", resource_type="AWS::IAM::Role", resource={}, resource_id="AROAEXEMPLE", region=None,
        account_id="123456789012", arn="arn:aws:iam::123456789012:role/app",
        properties={"RoleName": "app", "AssumeRolePolicyDocument": json.dumps(trust) if encoded else trust})


def _protected(resource: dict, key: str | None = KEY) -> dict:
    """Ressource telle qu'un scan actuel la produit."""
    with _key(key):
        return dict(resource, properties=protect_sensitive_values(resource["properties"]))


class TestAgent2SensitiveValues(unittest.TestCase):
    """Une ancienne référence en clair ne doit rien faire fuiter par les dérives."""

    def _drift(self, baseline: list, current: list, key: str | None = KEY):
        from ui.service import history

        with tempfile.TemporaryDirectory() as tmp_dir, _key(key):
            db_path = Path(tmp_dir) / "s.db"

            def save(resources):
                return save_cartography_result(
                    {"scan_metadata": {"status": "COMPLETED"},
                     "service_statuses": {"iam": {"status": "COMPLETED", "operations": []}},
                     "resources": resources}, db_path=db_path)

            old = save(baseline)
            approve_baseline(old["snapshot_id"], approved_by="tester", db_path=db_path)
            new = save(current)
            result = detect_drift(new["run_id"], new["snapshot_id"], db_path=db_path)
            with contextlib.closing(get_connection(db_path)) as conn:
                rows = [dict(r) for r in conn.execute("SELECT * FROM drifts")]
                stored = [r[0] for r in conn.execute(
                    "SELECT properties_json FROM resources WHERE snapshot_id = ?", (old["snapshot_id"],))]
            with patch.dict(os.environ, {"DATABASE_PATH": str(db_path)}):
                shown = history({"id": new["run_id"], "snapshot_id": new["snapshot_id"]})
            gc.collect()

        # Tout ce qui vient des dérives : résultat, table et section affichée par l'interface.
        exposed = json.dumps([result, rows, shown["agent2"]], ensure_ascii=False, default=str)
        self.assertNotIn(SECRET_OLD, exposed)
        self.assertNotIn(SECRET_NEW, exposed)
        self.stored_baseline = "".join(stored)
        self.shown_inventory = json.dumps(shown["agent1"], ensure_ascii=False)
        return result

    def test_unchanged_role_is_not_a_drift(self) -> None:
        for encoded in (False, True):
            with self.subTest(encoded=encoded):
                result = self._drift([_role(SECRET_OLD, encoded=encoded)], [_protected(_role(SECRET_OLD))])
                self.assertEqual(result["drifts"], [])
                self.assertNotIn("message", result)
                self.assertIn(SECRET_OLD, self.stored_baseline)  # ancienne donnée non modifiée
                self.assertNotIn(SECRET_OLD, self.shown_inventory)  # inventaire du scan protégé

    def test_removed_role_is_reported_without_the_value(self) -> None:
        result = self._drift([_role(SECRET_OLD)], [])
        self.assertEqual([d["change_type"] for d in result["drifts"]], ["REMOVED"])
        self.assertIn("hmac-sha256:", json.dumps(result["drifts"]))

    def test_added_role_from_a_clear_snapshot_is_protected(self) -> None:
        result = self._drift([], [_role(SECRET_NEW)])
        self.assertEqual([d["change_type"] for d in result["drifts"]], ["ADDED"])

    def test_changed_value_is_detected_with_a_key(self) -> None:
        result = self._drift([_role(SECRET_OLD)], [_protected(_role(SECRET_NEW))])
        self.assertEqual([list(d["diff"]) for d in result["drifts"]], [["AssumeRolePolicyDocument"]])

    def test_protected_values_are_not_hashed_twice(self) -> None:
        once = _protected(_role(SECRET_OLD))
        self.assertEqual(_protected(once)["properties"], once["properties"])
        self.assertEqual(_protected(once, None)["properties"], once["properties"])
        self.assertEqual(self._drift([once], [once])["drifts"], [])
        # Empreintes déjà stockées : la comparaison reste exacte même sans clé chargée.
        self.assertEqual(len(self._drift([once], [_protected(_role(SECRET_NEW))], None)["drifts"]), 1)

    def test_without_valid_key_confidentiality_wins_and_is_reported(self) -> None:
        for key in (None, "trop-courte"):
            with self.subTest(key=key):
                # Valeur modifiée : indétectable, et signalé comme tel.
                changed = self._drift([_role(SECRET_OLD)], [_protected(_role(SECRET_NEW), None)], key)
                self.assertEqual(changed["drifts"], [])
                self.assertIn("Détection dégradée", changed["message"])
                # Le reste du document reste comparé.
                other = self._drift([_role(SECRET_OLD)], [_protected(_role(SECRET_OLD, "sts:TagSession"), None)], key)
                self.assertEqual(len(other["drifts"]), 1)
                # Scan avec clé comparé sans clé : fausse dérive possible, jamais de fuite.
                mixed = self._drift([_role(SECRET_OLD)], [_protected(_role(SECRET_OLD))], key)
                self.assertEqual(len(mixed["drifts"]), 1)
                self.assertIn("Détection dégradée", mixed["message"])


if __name__ == "__main__":
    unittest.main()
