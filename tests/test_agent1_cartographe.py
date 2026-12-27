import contextlib
import gc
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from botocore.exceptions import ClientError

from agents.agent1_cartographe import (
    _fetch_all,
    aggregate_scan_status,
    normalize_resource,
    run_cartography,
)
from agents.agent2_analyste import detect_drift
from database import (
    approve_baseline,
    get_connection,
    get_snapshot_resources,
    merge_targeted_cartography_into_run,
    save_cartography_result,
)


class FakePaginator:
    def __init__(self, pages: list[dict[str, Any]]) -> None:
        self.pages = pages

    def paginate(self, **kwargs: Any) -> list[dict[str, Any]]:
        return self.pages


class FakeClient:
    def __init__(self, responses: dict[str, Any] | None = None, paginators: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self.responses = responses or {}
        self.paginators = paginators or {}

    def can_paginate(self, operation: str) -> bool:
        return operation in self.paginators

    def get_paginator(self, operation: str) -> FakePaginator:
        return FakePaginator(self.paginators[operation])

    def __getattr__(self, name: str) -> Any:
        if name in self.responses:
            response = self.responses[name]
            if isinstance(response, Exception):
                def raise_response(**kwargs: Any) -> Any:
                    raise response
                return raise_response
            if callable(response):
                return response
            return lambda **kwargs: response
        raise AttributeError(name)


class FakeSession:
    region_name = "eu-west-3"

    def __init__(self, clients: dict[str, FakeClient]) -> None:
        self.clients = clients

    def client(self, service: str, region_name: str | None = None) -> FakeClient:
        return self.clients[service]


def successful_iam_client(**overrides: Any) -> FakeClient:
    responses = {
        "get_account_password_policy": RuntimeError("unexpected default response"),
    }
    responses.update(overrides)
    # A missing account password policy is a normal, explicitly detectable state.
    from botocore.exceptions import ClientError
    responses["get_account_password_policy"] = ClientError(
        {"Error": {"Code": "NoSuchEntity", "Message": "Password policy is not configured"}},
        "GetAccountPasswordPolicy",
    )
    return FakeClient(
        responses=responses,
        paginators={
            "list_users": [{"Users": []}],
            "list_roles": [{"Roles": []}],
            "list_groups": [{"Groups": []}],
            "list_policies": [{"Policies": []}],
        },
    )


def fake_session(service_clients: dict[str, FakeClient]) -> FakeSession:
    return FakeSession(
        {
            "sts": FakeClient(responses={"get_caller_identity": {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/audit", "UserId": "AIDAEXAMPLE"}}),
            **service_clients,
        }
    )


class Agent1CartographeTests(unittest.TestCase):
    def test_normalize_resource_is_stable_and_json_serializable(self) -> None:
        resource = normalize_resource(
            service="ec2",
            resource_type="AWS::EC2::Instance",
            resource={"InstanceId": "i-0123456789abcdef0"},
            resource_id="i-0123456789abcdef0",
            arn=None,
            region="eu-west-3",
            account_id="123456789012",
            properties={"launched_at": datetime(2026, 12, 12, tzinfo=timezone.utc)},
            collected_at="2026-12-12T12:00:00Z",
        )
        self.assertEqual(resource["resource_id"], "i-0123456789abcdef0")
        self.assertIsNone(resource["arn"])
        self.assertEqual(resource["properties"]["launched_at"], "2026-12-12T00:00:00Z")
        json.dumps(resource)

    def test_successful_empty_collection_is_completed(self) -> None:
        s3 = FakeClient(responses={"list_buckets": {"Buckets": []}})
        result = run_cartography(session=fake_session({"s3": s3}), services=["s3"])
        self.assertEqual(result["service_statuses"]["s3"]["status"], "COMPLETED")
        self.assertEqual(result["service_statuses"]["s3"]["resources_collected"], 0)
        self.assertEqual(result["scan_metadata"]["status"], "COMPLETED")

    def test_successful_collection_normalizes_resources(self) -> None:
        iam = successful_iam_client()
        iam.paginators["list_users"] = [{"Users": [{"UserId": "AIDA1", "UserName": "auditor", "Arn": "arn:aws:iam::123456789012:user/auditor"}]}]
        result = run_cartography(session=fake_session({"iam": iam}), services=["iam"])
        user = result["resources"][0]
        self.assertEqual(user["resource_type"], "AWS::IAM::User")
        self.assertEqual(user["resource_id"], "AIDA1")
        self.assertEqual(user["arn"], "arn:aws:iam::123456789012:user/auditor")

    def test_absent_s3_security_settings_are_successful_observations(self) -> None:
        from botocore.exceptions import ClientError
        s3 = FakeClient(
            responses={
                "list_buckets": {"Buckets": [{"Name": "test-bucket"}]},
                "get_bucket_location": {"LocationConstraint": "eu-west-3"},
                "get_public_access_block": ClientError({"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "not configured"}}, "GetPublicAccessBlock"),
                "get_bucket_encryption": ClientError({"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError", "Message": "not configured"}}, "GetBucketEncryption"),
                "get_bucket_versioning": {},
                "get_bucket_logging": ClientError({"Error": {"Code": "NoSuchBucketLogging", "Message": "not configured"}}, "GetBucketLogging"),
                "get_bucket_policy_status": ClientError({"Error": {"Code": "NoSuchBucketPolicy", "Message": "no policy"}}, "GetBucketPolicyStatus"),
            }
        )
        result = run_cartography(session=fake_session({"s3": s3}), services=["s3"])
        self.assertEqual(result["service_statuses"]["s3"]["status"], "COMPLETED")
        self.assertEqual(result["errors"], [])
        self.assertIsNone(result["resources"][0]["properties"]["encryption"])
        self.assertIsNone(result["resources"][0]["properties"]["public_access_block"])

    def test_lambda_environment_values_are_not_collected(self) -> None:
        client = FakeClient(
            responses={
                "list_functions": {
                    "Functions": [
                        {
                            "FunctionName": "audit-handler",
                            "FunctionArn": "arn:aws:lambda:eu-west-3:123456789012:function:audit-handler",
                            "Environment": {"Variables": {"API_TOKEN": "do-not-store"}},
                        }
                    ]
                }
            }
        )
        result = run_cartography(session=fake_session({"lambda": client}), services=["lambda"])
        self.assertNotIn("Environment", result["resources"][0]["properties"])
        self.assertNotIn("do-not-store", json.dumps(result))

    def test_access_denied_is_not_converted_to_empty_success(self) -> None:
        from botocore.exceptions import ClientError
        denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "not allowed"}}, "ListBuckets")
        s3 = FakeClient(responses={"list_buckets": denied})
        result = run_cartography(session=fake_session({"s3": s3}), services=["s3"])
        self.assertEqual(result["service_statuses"]["s3"]["status"], "DENIED")
        self.assertEqual(result["scan_metadata"]["status"], "DENIED")
        self.assertEqual(result["resources"], [])
        self.assertEqual(result["errors"][0]["error_code"], "AccessDenied")

    def test_technical_error_is_recorded(self) -> None:
        function_client = FakeClient(responses={"list_functions": RuntimeError("network unavailable")})
        result = run_cartography(session=fake_session({"lambda": function_client}), services=["lambda"])
        self.assertEqual(result["service_statuses"]["lambda"]["status"], "ERROR")
        self.assertEqual(result["scan_metadata"]["status"], "ERROR")
        self.assertEqual(result["errors"][0]["error_code"], "RuntimeError")

    def test_mixed_services_produce_partial_scan_and_keep_success(self) -> None:
        from botocore.exceptions import ClientError
        iam = successful_iam_client()
        iam.paginators["list_users"] = [{"Users": [{"UserId": "AIDA1", "UserName": "auditor", "Arn": "arn:aws:iam::123456789012:user/auditor"}]}]
        s3 = FakeClient(responses={"list_buckets": ClientError({"Error": {"Code": "AccessDeniedException", "Message": "blocked"}}, "ListBuckets")})
        result = run_cartography(session=fake_session({"iam": iam, "s3": s3}), services=["iam", "s3"])
        self.assertEqual(result["scan_metadata"]["status"], "PARTIAL")
        self.assertEqual(result["service_statuses"]["s3"]["status"], "DENIED")
        self.assertIn("AIDA1", [resource["resource_id"] for resource in result["resources"]])

    def test_pagination_collects_all_pages(self) -> None:
        client = FakeClient(paginators={"list_users": [{"Users": [{"UserId": "one"}]}, {"Users": [{"UserId": "two"}]}]})
        rows = _fetch_all(client, "list_users", "Users")
        self.assertEqual([row["UserId"] for row in rows], ["one", "two"])

    def test_aggregate_status_rules(self) -> None:
        self.assertEqual(aggregate_scan_status({"iam": {"status": "COMPLETED", "operations": []}}), "COMPLETED")
        self.assertEqual(aggregate_scan_status({"s3": {"status": "DENIED", "operations": [{"status": "DENIED"}]}}), "DENIED")
        self.assertEqual(
            aggregate_scan_status({"iam": {"status": "COMPLETED", "operations": [{"status": "COMPLETED"}]}, "s3": {"status": "DENIED", "operations": [{"status": "DENIED"}]}}),
            "PARTIAL",
        )
        self.assertEqual(aggregate_scan_status({"ec2": {"status": "ERROR", "operations": [{"status": "ERROR"}]}}), "ERROR")
        self.assertEqual(aggregate_scan_status({"s3": {"status": "NOT_APPLICABLE", "operations": [{"status": "NOT_APPLICABLE"}]}}), "ERROR")

    def test_service_with_mixed_operations_remains_denied(self) -> None:
        from botocore.exceptions import ClientError
        iam = successful_iam_client()
        iam.paginators["list_users"] = [{"Users": [{"UserId": "AIDA1", "UserName": "auditor", "Arn": "arn:aws:iam::123456789012:user/auditor"}]}]
        iam.paginators.pop("list_roles")
        iam.responses["list_roles"] = ClientError({"Error": {"Code": "AccessDenied", "Message": "blocked"}}, "ListRoles")
        result = run_cartography(session=fake_session({"iam": iam}), services=["iam"])
        self.assertEqual(result["service_statuses"]["iam"]["status"], "DENIED")
        self.assertEqual(result["scan_metadata"]["status"], "PARTIAL")
        self.assertIn("AIDA1", [resource["resource_id"] for resource in result["resources"]])

    def test_duplicate_resources_are_ignored(self) -> None:
        from agents.agent1_cartographe import _ScanContext
        context = _ScanContext(FakeSession({}), "123456789012", "scan-1", "2026-12-12T00:00:00Z")
        resource = normalize_resource(
            service="ec2", resource_type="AWS::EC2::VPC", resource={}, resource_id="vpc-1",
            properties={}, region="eu-west-3", account_id="123456789012",
        )
        context.add_resource(resource)
        context.add_resource(resource)
        self.assertEqual(len(context.resources), 1)
        self.assertEqual(context.service_statuses["ec2"]["resources_collected"], 1)

    def test_unselected_services_are_not_configured(self) -> None:
        result = run_cartography(session=fake_session({"iam": successful_iam_client()}), services=["iam"])
        self.assertEqual(result["service_statuses"]["s3"]["status"], "NOT_CONFIGURED")


ACCOUNT_ARN = "arn:aws:iam::123456789012"
USER_ARN = f"{ACCOUNT_ARN}:user/alice"
ROLE_ARN = f"{ACCOUNT_ARN}:role/app"
GROUP_ARN = f"{ACCOUNT_ARN}:group/dev"
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
BOUNDARY_ARN = f"{ACCOUNT_ARN}:policy/boundary"
SECRET = "CONTENU-SECRET-DU-DOCUMENT"
DETAIL_KEYS = ("AttachedPolicies", "InlinePolicies", "PermissionsBoundary", "GroupNames")
UNAVAILABLE = {"_collection_status": "UNAVAILABLE"}


def _inline(*names: str) -> list:
    return [{"PolicyName": name, "PolicyDocument": {"Statement": [{"Sid": SECRET}]}} for name in names]


def _attached(*arns: str) -> list:
    return [{"PolicyArn": arn, "PolicyName": arn.rsplit("/", 1)[-1]} for arn in arns]


def _denied(*_args: Any, **_kwargs: Any) -> Any:
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "blocked"}}, "GetAccountAuthorizationDetails")


def _detail_pages() -> list:
    """Deux pages : l'utilisateur est sur la première, le rôle et le groupe sur la seconde."""
    boundary = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}
    user = {"Arn": USER_ARN, "AttachedManagedPolicies": _attached(BOUNDARY_ARN, ADMIN_ARN),
            "UserPolicyList": _inline("z-inline", "a-inline"), "PermissionsBoundary": boundary,
            "GroupList": ["ops", "dev"]}
    role = {"Arn": ROLE_ARN, "AttachedManagedPolicies": [], "RolePolicyList": []}
    group = {"Arn": GROUP_ARN, "AttachedManagedPolicies": _attached(ADMIN_ARN), "GroupPolicyList": _inline("g")}
    return [
        {"UserDetailList": [user], "IsTruncated": True, "Marker": "page-2"},
        {"RoleDetailList": [role], "GroupDetailList": [group], "IsTruncated": False},
    ]


class RecordingClient(FakeClient):
    """Note chaque opération AWS demandée."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.called: list = []

    def get_paginator(self, operation: str) -> FakePaginator:
        self.called.append(operation)
        return super().get_paginator(operation)

    def __getattr__(self, name: str) -> Any:
        method = super().__getattr__(name)

        def record(**kwargs: Any) -> Any:
            self.called.append(name)
            return method(**kwargs)

        return record


class Agent1DetailedIamTests(unittest.TestCase):
    def _client(self, pages: list | None = None, details: Any = None) -> RecordingClient:
        pages = pages if pages is not None else _detail_pages()
        base = successful_iam_client()
        base.paginators.update({
            "list_users": [{"Users": [{"UserId": "AIDA1", "UserName": "alice", "Arn": USER_ARN}]}],
            "list_roles": [{"Roles": [{"RoleId": "AROA1", "RoleName": "app", "Arn": ROLE_ARN}]}],
            "list_groups": [{"Groups": [{"GroupId": "AGPA1", "GroupName": "dev", "Arn": GROUP_ARN}]}],
        })
        by_marker = dict(zip((None, "page-2"), pages))
        base.responses["get_account_authorization_details"] = details or (
            lambda **kwargs: by_marker[kwargs.get("Marker")]
        )
        return RecordingClient(base.responses, base.paginators)

    def _scan(self, client: RecordingClient, flag: str | None = "true") -> dict:
        with patch.dict(os.environ):
            os.environ.pop("IAM_DETAILED_COLLECTION", None)
            if flag is not None:
                os.environ["IAM_DETAILED_COLLECTION"] = flag
            return run_cartography(session=fake_session({"iam": client}), services=["iam"])

    @staticmethod
    def _properties(result: dict, resource_type: str) -> dict:
        return next(r["properties"] for r in result["resources"] if r["resource_type"] == resource_type)

    def test_disabled_by_default_keeps_current_output(self) -> None:
        for flag in (None, "false", "", "0"):
            with self.subTest(flag=flag):
                client = self._client()
                result = self._scan(client, flag)
                self.assertNotIn("get_account_authorization_details", client.called)
                self.assertEqual(self._properties(result, "AWS::IAM::User"), {"UserName": "alice"})
                self.assertEqual(result["scan_metadata"]["status"], "COMPLETED")

    def test_attachments_inline_names_boundaries_and_groups(self) -> None:
        result = self._scan(self._client())
        user = self._properties(result, "AWS::IAM::User")
        self.assertEqual(user["AttachedPolicies"], sorted([ADMIN_ARN, BOUNDARY_ARN]))
        self.assertEqual(user["InlinePolicies"], [{"PolicyName": "a-inline"}, {"PolicyName": "z-inline"}])
        self.assertEqual(user["PermissionsBoundary"], BOUNDARY_ARN)
        self.assertEqual(user["GroupNames"], ["dev", "ops"])
        group = self._properties(result, "AWS::IAM::Group")
        self.assertEqual(group["AttachedPolicies"], [ADMIN_ARN])
        self.assertEqual(group["InlinePolicies"], [{"PolicyName": "g"}])
        self.assertNotIn("PermissionsBoundary", group)
        self.assertNotIn("GroupNames", group)

    def test_absence_is_recorded_as_empty_values(self) -> None:
        role = self._properties(self._scan(self._client()), "AWS::IAM::Role")
        self.assertEqual((role["AttachedPolicies"], role["InlinePolicies"]), ([], []))
        self.assertIsNone(role["PermissionsBoundary"])
        self.assertNotIn("GroupNames", role)

    def test_inline_documents_are_never_kept_logged_or_stored(self) -> None:
        with self.assertNoLogs("agents.agent1_cartographe", level="DEBUG"):
            result = self._scan(self._client())
        self.assertNotIn(SECRET, json.dumps(result))
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "a.db"
            save_cartography_result(result, db_path=db_path)
            with contextlib.closing(get_connection(db_path)) as conn:
                dump = "\n".join(conn.iterdump())
            gc.collect()
        self.assertNotIn(SECRET, dump)

    def _assert_all_unavailable(self, result: dict) -> None:
        self.assertEqual(self._properties(result, "AWS::IAM::User"),
                         {"UserName": "alice", **{key: UNAVAILABLE for key in DETAIL_KEYS}})
        self.assertEqual(self._properties(result, "AWS::IAM::Group")["AttachedPolicies"], UNAVAILABLE)
        self.assertEqual(self._properties(result, "AWS::IAM::Role")["InlinePolicies"], UNAVAILABLE)

    def test_access_denied_keeps_the_scan_and_marks_unavailable(self) -> None:
        result = self._scan(self._client(details=_denied))
        self._assert_all_unavailable(result)
        self.assertEqual(result["scan_metadata"]["status"], "PARTIAL")
        self.assertEqual(result["errors"][0]["operation"], "get_account_authorization_details")
        self.assertEqual(result["errors"][0]["status"], "DENIED")

    def test_failure_on_second_page_discards_the_first_one(self) -> None:
        first = _detail_pages()[0]

        def details(**kwargs: Any) -> Any:
            return _denied() if kwargs.get("Marker") else first

        self._assert_all_unavailable(self._scan(self._client(details=details)))

    def test_incomplete_or_unreadable_response_leaks_nothing(self) -> None:
        def broken(**_kwargs: Any) -> Any:
            raise ValueError(SECRET)

        for details in (broken, lambda **_k: dict(_detail_pages()[0], Marker=None)):
            with self.subTest(details=details):
                result = self._scan(self._client(details=details))
                self._assert_all_unavailable(result)
                self.assertNotIn(SECRET, json.dumps(result))

    def test_entity_missing_from_details_is_unavailable(self) -> None:
        pages = _detail_pages()
        pages[0]["UserDetailList"] = []
        result = self._scan(self._client(pages))
        self.assertEqual(self._properties(result, "AWS::IAM::User")["AttachedPolicies"], UNAVAILABLE)
        self.assertEqual(self._properties(result, "AWS::IAM::Group")["AttachedPolicies"], [ADMIN_ARN])

    def test_old_baseline_and_denied_scan_create_no_false_drift(self) -> None:
        old = self._scan(self._client(), "false")
        detailed = self._scan(self._client())
        denied = self._scan(self._client(details=_denied))
        for baseline, current in ((old, detailed), (detailed, denied), (detailed, old)):
            with tempfile.TemporaryDirectory() as tmp_dir:
                db_path = Path(tmp_dir) / "d.db"
                saved = save_cartography_result(baseline, db_path=db_path)
                approve_baseline(saved["snapshot_id"], approved_by="tester", db_path=db_path)
                after = save_cartography_result(current, db_path=db_path)
                drift = detect_drift(after["run_id"], after["snapshot_id"], db_path=db_path)
                gc.collect()
            self.assertEqual(drift["drifts"], [])
            self.assertGreater(drift["not_evaluated"]["properties"], 0)

    def test_denied_details_keep_known_values_and_real_changes(self) -> None:
        good = self._scan(self._client())
        denied = self._scan(self._client(details=_denied))
        self.assertEqual(denied["service_statuses"]["iam"]["status"], "DENIED")
        self.assertEqual([r["resource_id"] for r in denied["resources"]],
                         [r["resource_id"] for r in good["resources"]])
        expected = self._properties(good, "AWS::IAM::User")

        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "m.db"
            saved = save_cartography_result(good, db_path=db_path)
            approve_baseline(saved["snapshot_id"], approved_by="tester", db_path=db_path)

            # Relance ciblée refusée : les valeurs connues ne sont pas écrasées.
            merge_targeted_cartography_into_run(saved["run_id"], saved["snapshot_id"], denied, db_path=db_path)
            stored = get_snapshot_resources(saved["snapshot_id"], db_path=db_path)
            self.assertEqual(next(r["properties"] for r in stored if r["resource_type"] == "AWS::IAM::User"),
                             expected)

            # Pendant un refus, une vraie suppression et un vrai changement restent signalés.
            denied["resources"] = [r for r in denied["resources"] if r["resource_type"] != "AWS::IAM::Role"]
            self._properties(denied, "AWS::IAM::User")["Path"] = "/nouveau/"
            after = save_cartography_result(denied, db_path=db_path)
            drift = detect_drift(after["run_id"], after["snapshot_id"], db_path=db_path)
            gc.collect()

        changes = {(d["change_type"], d["resource_type"]): d["diff"] for d in drift["drifts"]}
        self.assertEqual(set(changes), {("REMOVED", "AWS::IAM::Role"), ("MODIFIED", "AWS::IAM::User")})
        self.assertEqual(list(changes[("MODIFIED", "AWS::IAM::User")]), ["Path"])

    def test_only_read_operations_are_called(self) -> None:
        client = self._client()
        self._scan(client)
        self.assertIn("get_account_authorization_details", client.called)
        self.assertTrue(all(name.startswith(("get_", "list_")) for name in client.called), client.called)


if __name__ == "__main__":
    unittest.main()