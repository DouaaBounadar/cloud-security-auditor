"""Signaux IAM dans le calcul G/E/I (données fictives, aucun appel AWS ni LLM)."""

import json
from contextlib import closing

import pytest

import agents.agent3_evaluateur as agent3
from agents.iam_risk import assess_iam_identity
from database import get_connection, save_cartography_result

ACCOUNT = "111111111111"
NOW = "2026-06-30T00:00:00+00:00"
UNAVAILABLE = {"_collection_status": "UNAVAILABLE"}
MFA = [{"EnableDate": "2026-01-01T00:00:00+00:00"}]
OLD_KEY = {"Status": "Active", "CreateDate": "2025-01-01T00:00:00+00:00"}
RECENT_KEY = {"Status": "Active", "CreateDate": "2026-06-01T00:00:00+00:00"}
INACTIVE_KEY = {"Status": "Inactive", "CreateDate": "2020-01-01T00:00:00+00:00"}
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# Sans ajustement : finding MEDIUM en mode déterministe.
BASE = (3, 3, 3, 60.0)


def allow(action="*", resource="*", **extra):
    return {"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource, **extra}]}


def inline(document):
    return [{"PolicyName": "p", "PolicyDocument": document}]


def resource(kind, name, **properties):
    part = {"AWS::IAM::User": "user", "AWS::IAM::Group": "group", "AWS::IAM::Role": "role",
            "AWS::IAM::ManagedPolicy": "policy"}[kind]
    arn = f"arn:aws:iam::{ACCOUNT}:{part}/{name}"
    return {"resource_id": arn, "arn": arn, "resource_type": kind, "service": "iam",
            "region": None, "account_id": ACCOUNT, "collected_at": NOW, "properties": properties}


def user(**overrides):
    """Utilisateur entièrement observé, sans aucun signal de risque."""
    properties = {
        "UserName": "alice", "PasswordLastUsed": "2026-06-01T00:00:00+00:00",
        "AttachedPolicies": [], "InlinePolicies": inline(allow("s3:GetObject", "arn:aws:s3:::b/*")),
        "PermissionsBoundary": None, "GroupNames": [], "MFADevices": MFA, "AccessKeys": [],
    }
    properties.update(overrides)
    return resource("AWS::IAM::User", "alice",
                    **{key: value for key, value in properties.items() if value != "ABSENT"})


ADMIN = {"InlinePolicies": inline(allow())}


@pytest.fixture
def db(tmp_path):
    return tmp_path / "audit.db"


def evaluate(db, resources, target=None, **kwargs):
    """Évalue un finding MEDIUM visant ``target`` (par défaut la première ressource)."""
    ids = save_cartography_result(
        {"scan_metadata": {"status": "COMPLETED", "region": "eu-west-3", "account_id": ACCOUNT},
         "service_statuses": {}, "resources": resources, "errors": [], "collection_summary": {}},
        db_path=db)
    with closing(get_connection(db)) as conn, conn:
        conn.execute(
            "INSERT INTO findings (run_id, snapshot_id, rule_id, severity, status_code, resource_id,"
            " title, details_json, created_at) VALUES (?, ?, 'iam_x', 'medium', 'FAIL', ?, 't', ?, 'n')",
            (ids["run_id"], ids["snapshot_id"], target or resources[0]["arn"],
             json.dumps({"status_detail": "constat"})))
    kwargs.setdefault("use_llm", False)
    (assessment,) = agent3.evaluate_run_risks(ids["run_id"], db_path=db, **kwargs)["assessments"]
    return assessment


def notes(assessment):
    factors = assessment["factors"]
    return (factors["G"], factors["E"], factors["I"], assessment["score"])


SCENARIOS = {
    "1 administrateur sans MFA": (user(**ADMIN, MFADevices=[]), (5, 4, 5, 94.0)),
    "2 standard sans MFA": (user(MFADevices=[]), (3, 4, 3, 66.0)),
    "3 MFA activée": (user(), BASE),
    "3 administrateur avec MFA": (user(**ADMIN), (3, 3, 5, 72.0)),
    "4 MFA refusée": (user(MFADevices=UNAVAILABLE), BASE),
    "4 administrateur, MFA refusée": (user(**ADMIN, MFADevices=UNAVAILABLE), (3, 3, 5, 72.0)),
    "5 actions sensibles sur *": (user(InlinePolicies=inline(allow("iam:PassRole"))), (3, 3, 4, 66.0)),
    "5 service entier sur *, sans MFA": (
        user(InlinePolicies=inline(allow("s3:*")), MFADevices=[]), (4, 4, 4, 80.0)),
    "7 clé active ancienne": (user(AccessKeys=[OLD_KEY]), (3, 4, 3, 66.0)),
    "7 clé active récente": (user(AccessKeys=[RECENT_KEY]), BASE),
    "8 clé inactive": (user(AccessKeys=[INACTIVE_KEY]), BASE),
    "11 signaux cumulés, sans addition": (
        user(**ADMIN, MFADevices=[], AccessKeys=[OLD_KEY, OLD_KEY]), (5, 4, 5, 94.0)),
    "MFA absente sans console ni droits": (user(MFADevices=[], PasswordLastUsed="ABSENT"), BASE),
    "accès conditionné": (user(InlinePolicies=inline(allow(Condition={"Bool": {"x": "true"}}))), BASE),
    "ressource précise": (user(InlinePolicies=inline(allow("*", "arn:aws:s3:::b"))), BASE),
    "limite de permissions": (user(**ADMIN, PermissionsBoundary="arn:aws:iam::1:policy/b"), BASE),
    "refus global": (
        user(InlinePolicies=inline({"Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Effect": "Deny", "Action": "*", "Resource": "*"}]})), BASE),
    "AdministratorAccess sans document lu": (user(AttachedPolicies=[ADMIN_ARN]), (3, 3, 5, 72.0)),
}


@pytest.mark.parametrize("identity, expected", SCENARIOS.values(), ids=SCENARIOS.keys())
def test_factors_and_score(db, identity, expected):
    assessment = evaluate(db, [identity])
    assert notes(assessment) == expected
    factors = assessment["factors"]
    score = (0.4 * factors["G"] + 0.3 * factors["E"] + 0.3 * factors["I"]) / 5 * 100
    assert assessment["score"] == pytest.approx(score)
    assert f"G={factors['G']:.0f}, E={factors['E']:.0f}, I={factors['I']:.0f}" in assessment["justification"]


@pytest.mark.parametrize("group_known, expected", [(True, (5, 4, 5, 94.0)), (False, (3, 4, 3, 66.0))])
def test_6_admin_rights_inherited_from_a_group(db, group_known, expected):
    group = resource("AWS::IAM::Group", "ops", GroupName="ops", AttachedPolicies=[],
                     InlinePolicies=inline(allow()))
    identity = user(GroupNames=["ops"], MFADevices=[])
    assessment = evaluate(db, [identity, group] if group_known else [identity])
    assert notes(assessment) == expected
    assert assessment["factors"]["iam_risk"]["privilege"] == ("ADMIN" if group_known else "UNKNOWN")


def test_9_old_snapshot_without_iam_details_is_unchanged(db):
    old = resource("AWS::IAM::User", "alice", UserName="alice",
                   PasswordLastUsed="2026-06-01T00:00:00+00:00")
    assessment = evaluate(db, [old])
    assert notes(assessment) == BASE
    assert "Ajustement IAM" not in assessment["justification"]
    risk = assessment["factors"]["iam_risk"]
    assert risk["floors"] == {} and "MFA : non collecté" in risk["unknown"]


def test_10_partial_collection_uses_only_what_was_read(db):
    identity = user(InlinePolicies=UNAVAILABLE, MFADevices=UNAVAILABLE, AccessKeys=[OLD_KEY])
    assessment = evaluate(db, [identity])
    assert notes(assessment) == (3, 4, 3, 66.0)
    risk = assessment["factors"]["iam_risk"]
    assert risk["privilege"] == "UNKNOWN" and risk["mfa"] == "UNKNOWN"
    assert any("indisponible" in text for text in risk["unknown"])


@pytest.mark.parametrize("target", [
    "arn:aws:s3:::bucket",
    f"arn:aws:iam::{ACCOUNT}:user/inconnu",
])
def test_12_no_iam_adjustment_without_a_known_identity(db, target):
    bucket = {"resource_id": "bucket", "arn": "arn:aws:s3:::bucket", "resource_type": "AWS::S3::Bucket",
              "service": "s3", "region": "eu-west-3", "account_id": ACCOUNT, "properties": {}}
    assessment = evaluate(db, [user(**ADMIN, MFADevices=[]), bucket], target=target)
    assert notes(assessment) == BASE
    assert "iam_risk" not in assessment["factors"]


def test_role_group_and_policy_scope():
    admin = {"AttachedPolicies": [], "InlinePolicies": inline(allow()), "PermissionsBoundary": None}
    role = resource("AWS::IAM::Role", "r", **admin)
    service_role = resource("AWS::IAM::Role", "s", Path="/aws-service-role/x/", **admin)
    attached = resource("AWS::IAM::ManagedPolicy", "a", PolicyDocument=allow(), AttachmentCount=2)
    unused = resource("AWS::IAM::ManagedPolicy", "u", PolicyDocument=allow(), AttachmentCount=0)
    floors = [assess_iam_identity(r, [r])["floors"] for r in (role, service_role, attached, unused)]
    assert floors == [{"I": 5}, {}, {"I": 5}, {}]


def test_gemini_cannot_lower_the_iam_floors_nor_receive_them(db, monkeypatch):
    sent = []

    def fake(context):
        sent.append(json.dumps(context, ensure_ascii=False))
        block = {"score": 2, "justification": "j", "evidences": ["event.severity=medium"]}
        return {"G": dict(block), "E": dict(block), "I": dict(block), "global_summary": "s"}

    monkeypatch.setattr(agent3, "_call_llm_for_gei", fake)
    assessment = evaluate(db, [user(**ADMIN, MFADevices=[])], use_llm=True)
    assert assessment["factors"]["mode"] == "hybrid_llm"
    assert notes(assessment) == (5, 4, 5, 94.0)
    assert assessment["factors"]["iam_risk"]["base"] == {"G": 2, "E": 2, "I": 2}
    assert "iam_risk" not in sent[0] and "alice" not in sent[0]


def test_explanations_carry_no_identity_or_key_data(db):
    assessment = evaluate(db, [user(**ADMIN, MFADevices=[], AccessKeys=[OLD_KEY])])
    explanation = json.dumps(assessment["factors"]["iam_risk"], ensure_ascii=False)
    assert "alice" not in explanation and ACCOUNT not in explanation and "2025-01-01" not in explanation
    assert "Ajustement IAM (G 3→5, E 3→4, I 3→5)" in assessment["justification"]
