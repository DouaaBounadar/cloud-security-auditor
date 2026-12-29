"""Non-régression des lots 1 à 5 (bases temporaires, aucun appel AWS/HTTP)."""

import json
import sqlite3
from contextlib import closing

import pytest
from botocore.exceptions import ClientError

import agents.agent3_evaluateur as agent3
from agents.agent1_cartographe import run_cartography
from agents.agent2_analyste import _diff_properties, _resource_key, detect_drift
from database import (
    approve_baseline,
    get_connection,
    get_snapshot_resources,
    init_db,
    merge_targeted_cartography_into_run,
    save_cartography_result,
)
from orchestrator import run_full_audit
from test_agent1_cartographe import FakeClient, fake_session
from ui import service
from ui.presentation import build_audit_overview

UNAVAILABLE = {"_collection_status": "UNAVAILABLE"}


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "lots.db"
    monkeypatch.setenv("DATABASE_PATH", str(path))
    return path


def res(rid, svc="ec2", region="eu-west-3", **props):
    return {"resource_id": rid, "resource_type": f"AWS::{svc}", "service": svc,
            "region": region, "properties": props}


def op(name, region=None, status="COMPLETED"):
    return {"operation": name, "region": region, "status": status}


def scan(resources, services, regions=("eu-west-3",), errors=()):
    return {"scan_metadata": {"status": "COMPLETED", "regions": list(regions),
                              "region": regions[0] if len(regions) == 1 else None},
            "service_statuses": services, "resources": resources, "errors": list(errors),
            "collection_summary": {}}


def ec2(*ops):
    return {"ec2": {"status": "COMPLETED", "operations": list(ops)}}


def drift(db, base, current):
    approve_baseline(save_cartography_result(base, db_path=db)["snapshot_id"], "t", db_path=db)
    ids = save_cartography_result(current, db_path=db)
    result = detect_drift(**ids, db_path=db)
    return {(d["resource_id"], d["change_type"]) for d in result["drifts"]}, result


# --- Lot 1 ---------------------------------------------------------------

def test_agent3_calls_gemini_only(monkeypatch):
    sent = {}

    class Response:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": '{"G": {}}'}}]}

    def post(url, **kwargs):
        sent.update(url=url, **kwargs)
        return Response()

    monkeypatch.setattr(agent3.requests, "post", post)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.delenv("MODEL", raising=False)
    assert agent3._call_llm_for_gei({}) == {"G": {}}
    assert sent["url"].startswith("https://generativelanguage.googleapis.com/")
    assert sent["json"]["model"] == "gemini-3.5-flash-lite"
    monkeypatch.setenv("MODEL", "gemini-b")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-a")
    agent3._call_llm_for_gei({})
    assert sent["json"]["model"] == "gemini-a"
    monkeypatch.setenv("GEMINI_API_KEY", "")
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        agent3._call_llm_for_gei({})


# --- Lot 2 ---------------------------------------------------------------

def test_s3_denied_is_unavailable_and_not_a_drift(db):
    def session(denied):
        def answer(value):
            def call(**kwargs):
                if denied:
                    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "x")
                return value
            return call

        return fake_session({"s3": FakeClient(responses={
            "list_buckets": {"Buckets": [{"Name": "b"}]},
            "get_bucket_location": answer({"LocationConstraint": "eu-west-3"}),
            "get_public_access_block": {},
            "get_bucket_encryption": answer({"ServerSideEncryptionConfiguration": {"Rules": ["kms"]}}),
            "get_bucket_versioning": {"Status": "Enabled"},
            "get_bucket_logging": {}, "get_bucket_policy_status": {}})})

    good = run_cartography(session=session(False), services=["s3"])
    bad = run_cartography(session=session(True), services=["s3"])
    assert bad["resources"][0]["properties"]["encryption"] == UNAVAILABLE
    assert drift(db, good, bad)[0] == set()
    assert drift(db, bad, good)[0] == set()


def test_cloudtrail_volatile_fields_removed():
    client = FakeClient(responses={
        "describe_trails": {"trailList": [{"Name": "t", "TrailARN": "arn:t", "HomeRegion": "eu-west-3"}]},
        "get_trail_status": {"IsLogging": True, "LatestDeliveryTime": "x", "StartLoggingTime": "y",
                             "ResponseMetadata": {"RequestId": "1"}},
        "get_event_selectors": {"EventSelectors": [], "ResponseMetadata": {"RequestId": "2"}}})
    result = run_cartography(session=fake_session({"cloudtrail": client}), services=["cloudtrail"])
    props = result["resources"][0]["properties"]
    assert props["trail_status"] == {"IsLogging": True}
    assert props["event_selectors"] == {"EventSelectors": []}


def test_diff_ignores_volatile_and_keeps_real_changes():
    old = {"storedBytes": 1, "trail_status": {"IsLogging": True, "LatestDeliveryTime": "a",
                                              "ResponseMetadata": {"RequestId": "1"}}}
    assert _diff_properties(old, {"storedBytes": 2, "trail_status": {"IsLogging": True}}) == {}
    assert "trail_status" in _diff_properties(old, {"trail_status": {"IsLogging": False}})
    assert _diff_properties({"encryption": {"a": 1}}, {"encryption": None})
    assert _diff_properties({"KeyId": "k", "Enabled": True}, {"KeyId": "k", **UNAVAILABLE}) == {}


def test_same_id_in_two_regions_is_not_overwritten(db):
    ops = ec2(op("x", "eu-west-3"), op("x", "us-east-1"))
    regions = ("eu-west-3", "us-east-1")
    base = scan([res("i", v=1), res("i", region="us-east-1", v=1)], ops, regions)
    current = scan([res("i", v=2), res("i", region="us-east-1", v=1)], ops, regions)
    assert _resource_key(res("i"))[-1] == "eu-west-3"
    assert drift(db, base, current)[0] == {("i", "MODIFIED")}


def test_removed_only_for_collected_service_and_region(db):
    regions = ("eu-west-3", "us-east-1", "eu-west-1")
    all_ok = {**ec2(*[op("x", r) for r in regions]),
              "iam": {"status": "COMPLETED", "operations": [op("l")]}}
    base = scan([res("gone"), res("denied", region="us-east-1"), res("unscanned", region="eu-west-1"),
                 res("user", "iam", None)], all_ok, regions)
    current = scan([], {**ec2(op("x", "eu-west-3"), op("x", "us-east-1", "DENIED")),
                        "iam": {"status": "NOT_CONFIGURED", "operations": []}}, regions[:2])
    found, result = drift(db, base, current)
    assert found == {("gone", "REMOVED")}
    assert result["message"].startswith("3 ressource(s)")


# --- Lots 2 et 4 : migration ---------------------------------------------

def test_old_database_is_migrated_without_loss(db):
    init_db(db)
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript("""
            ALTER TABLE drifts DROP COLUMN service;
            ALTER TABLE collection_runs DROP COLUMN regions_json;
            DROP TABLE agent4_reports;
            INSERT INTO collection_runs (id, started_at, region) VALUES (1, 'x', 'eu-west-3');
            INSERT INTO snapshots (id, run_id, created_at, payload_json) VALUES (1, 1, 'x', '{}');
            INSERT INTO drifts (run_id, snapshot_id, resource_id, resource_type, change_type,
                                diff_json, detected_at)
            VALUES (1, 1, 'r', 't', 'ADDED', '{}', 'x');""")
    assert "agent4" not in service.history(service.runs()[0])
    init_db(db)
    init_db(db)
    with closing(get_connection(db)) as conn:
        assert conn.execute("SELECT service FROM drifts").fetchone()["service"] is None
        context = agent3._reconstruct_collection_context(conn, 1)
    assert context["scan_metadata"]["regions"] == ["eu-west-3"]


# --- Lot 3 ---------------------------------------------------------------

def test_targeted_scan_is_merged_into_existing_run(db):
    ids = save_cartography_result(
        scan([res("a", enc="kms", old=1)], ec2(op("x", "eu-west-3"))), db_path=db)
    error = {"service": "ec2", "operation": "x", "region": "us-east-1", "error_code": "E",
             "message": "m", "status": "ERROR"}
    targeted = scan([res("a", enc=UNAVAILABLE, new=2), res("b", region="us-east-1")],
                    {**ec2(op("x", "us-east-1", "ERROR")), "s3": {"status": "NOT_CONFIGURED"}},
                    ("us-east-1",), [error])
    for _ in range(2):  # idempotent
        merged = merge_targeted_cartography_into_run(**ids, targeted_scan=targeted, db_path=db)
    stored = {r["resource_id"]: r["properties"] for r in get_snapshot_resources(ids["snapshot_id"], db)}
    # "enc" est repris de l'ancien passage : il est conservé mais signalé comme non revérifié.
    stale = "PARTIAL: non vérifié pendant ce scan : enc"
    assert stored == {"a": {"enc": "kms", "new": 2, "_collection_status": stale}, "b": {}}
    rows = service.runs()
    assert len(rows) == 1 and rows[0]["status"] == "PARTIAL"
    payload = service.history(rows[0])["agent1"]
    assert payload == merged["payload"]
    assert len(payload["errors"]) == 1 and "s3" not in payload["service_statuses"]
    assert [o["status"] for o in payload["service_statuses"]["ec2"]["operations"]] == ["COMPLETED", "ERROR"]
    assert payload["scan_metadata"]["regions"] == ["eu-west-3", "us-east-1"]
    with pytest.raises(ValueError):
        merge_targeted_cartography_into_run(ids["run_id"], 999, targeted, db_path=db)


def test_reevaluation_sees_targeted_resources(db):
    calls, seen = [], []

    def collect(**kwargs):
        calls.append(kwargs)
        found = [res("demo", "s3")] if len(calls) > 1 else []
        return scan(found, {"s3": {"status": "COMPLETED", "operations": [op("list_buckets")]}})

    def evaluate(**kwargs):
        with closing(get_connection(db)) as conn:
            seen.append(conn.execute("SELECT COUNT(*) FROM resources WHERE run_id=?",
                                     (kwargs["run_id"],)).fetchone()[0])
        doubts = [] if seen[-1] else [
            "Données Boto3 absentes pour le bucket S3 demo : public_access_block manquant."]
        return {"run_id": kwargs["run_id"], "pass": len(seen), "assessments": [{
            "target_type": "FINDING", "target_ref": "finding:1", "factors": {
                "resource_id": "demo", "rule_id": "prowler-aws-s3_bucket_public_access",
                "llm_proposal": {"uncertainties": doubts}}}],
            "service_statuses": {"s3": {"status": "COMPLETED"}}}

    result = run_full_audit(cartography_fn=collect, evaluation_fn=evaluate,
                            enable_targeted_collection=True, use_llm_agent3=False, db_path=db)
    assert seen == [0, 1]
    assert len(service.runs()) == 1
    assert result["agent3"]["pass"] == 2
    assert result["summary"]["resources_collected"] == 1
    json.dumps(result)


# --- Lot 4 ---------------------------------------------------------------

def test_regions_and_recommendations_are_persisted(db, monkeypatch):
    ids = save_cartography_result(scan([], ec2(), ("eu-west-3", "us-east-1")), db_path=db)
    with closing(get_connection(db)) as conn, conn:
        conn.execute("""INSERT INTO findings (run_id, snapshot_id, rule_id, severity, status_code,
                        resource_id, title, details_json, created_at)
                        VALUES (?, ?, 'r', 'HIGH', 'FAIL', 'x', 't', '{}', 'n')""",
                     (ids["run_id"], ids["snapshot_id"]))
    monkeypatch.setattr(agent3, "_call_llm_for_gei", lambda context: {
        "recommendations": [{"title": "T", "solution": "S", "why": "W", "steps": ["1"]}]})
    for _ in range(2):  # la réévaluation remplace, sans doublon
        result = agent3.evaluate_run_risks(ids["run_id"], db_path=db)
    assert result["scan_metadata"]["regions"] == ["eu-west-3", "us-east-1"]
    archive = service.history(service.runs()[0])
    (rec,) = archive["recommendations"]
    assert (rec["title"], rec["explanation"], rec["remediation_steps"], rec["approval_status"]) == (
        "T", "S\n\nW", ["1"], "PENDING")
    view = build_audit_overview(archive, archive["agent3"]["assessments"], [],
                                recommendations=archive["recommendations"])["views"][0]
    assert len(view["llm_recommendations"]["items"]) == 1


# --- Lot 5 ---------------------------------------------------------------

@pytest.mark.parametrize("evidence, expected", [
    ("Le contrôle est en fail donc grave", False),
    ("c'est true partout", False),
    ("event.details.public=True", True),
    ("event.status_code=FAIL", True),
    # Une phrase qui cite une valeur n'est pas une preuve : seule la valeur exacte l'est.
    ("la ressource my-bucket est ouverte", False),
    ("my-bucket", True),
])
def test_generic_literals_are_not_evidence(evidence, expected):
    catalog = ["event.status_code=FAIL", "FAIL", "event.details.public=True", "true", "my-bucket"]
    assert agent3._evidence_is_supported(evidence, catalog) is expected
