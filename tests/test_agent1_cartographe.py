import json
import unittest
from datetime import datetime, timezone
from typing import Any

from agents.agent1_cartographe import (
    _fetch_all,
    aggregate_scan_status,
    normalize_resource,
    run_cartography,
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


if __name__ == "__main__":
    unittest.main()