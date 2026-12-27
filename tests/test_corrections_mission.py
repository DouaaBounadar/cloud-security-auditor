"""Non-régression des corrections d'audit (hors ligne : aucun appel AWS ni LLM)."""

import json
from contextlib import closing

import pytest

import agents.agent3_evaluateur as agent3
from agents.agent2_analyste import detect_drift, import_prowler_findings
from agents.agent4_alert_detector import _infer_target_operations_and_fields, detect_alerts
from agents.agent4_orchestrator import run_agent4_verification
from agents.agent4_rag_verifier import (
    DocumentChunk,
    _deterministic_compare_claim_with_chunks,
)
from database import (
    approve_baseline,
    get_connection,
    get_snapshot_resources,
    merge_targeted_cartography_into_run,
    save_agent2_status,
    save_cartography_result,
)
from orchestrator import _refresh_drifts
from test_agent4_orchestrator import _make_recoverable_agent3_payload
from ui import service as ui_service

UNAVAILABLE = {"_collection_status": "UNAVAILABLE"}
ACCOUNT, OTHER = "111111111111", "222222222222"


@pytest.fixture
def db(tmp_path):
    return tmp_path / "audit.db"


def res(rid, svc="s3", kind="AWS::S3::Bucket", arn=None, **props):
    return {"resource_id": rid, "resource_type": kind, "service": svc, "arn": arn,
            "region": "eu-west-3", "account_id": ACCOUNT, "properties": props}


def scan(resources, services=None):
    return {"scan_metadata": {"status": "COMPLETED", "regions": ["eu-west-3"],
                              "region": "eu-west-3", "account_id": ACCOUNT},
            "service_statuses": services or {}, "resources": resources, "errors": [],
            "collection_summary": {}}


def service(status, operation, op_status, region="eu-west-3"):
    return {"status": status,
            "operations": [{"operation": operation, "region": region, "status": op_status}]}


def outcome(**factors):
    assessment = {"target_ref": "finding:1", "target_type": "FINDING",
                  "factors": {"resource_id": "r", "rule_id": "iam_x", **factors}}
    (result,) = detect_alerts({"assessments": [assessment]})
    return result["assessment_status"]


# --- C1 / C2 : une absence de preuve n'est jamais « validée » -----------------

@pytest.mark.parametrize("note", [
    "Note G remplacée par le fallback : aucune preuve littérale vérifiable.",
    "Une exposition publique est confirmée localement, mais le E proposé est 1. Note conservée, à vérifier.",
])
def test_unprovable_or_contradicted_score_is_never_validated(note):
    assert outcome(validation_notes=[note], unverified_data=[]) == "INCONCLUSIVE"


@pytest.mark.parametrize("factors", [
    {"unverified_data": ["MFADevices"]},
    {"rejected_evidence_axes": ["E"], "unverified_data": []},
    {"missing_data": ["Données non revérifiées lors de la dernière collecte : la ressource entière."]},
    {"collection_context": {"service_statuses": {"iam": {"status": "DENIED"}}}},  # ancien format
])
def test_unverified_collection_blocks_validation_whatever_the_wording(factors):
    assert outcome(**factors) == "INCONCLUSIVE"


def test_clean_assessment_stays_validated():
    assert outcome(unverified_data=[], rejected_evidence_axes=[]) == "VALIDATED"


# --- C4 : la similarité lexicale ne confirme rien ----------------------------

@pytest.mark.parametrize("claim, expected", [
    ("La politique de mot de passe IAM doit exiger au moins 14 caractères", "CONFIRMED"),
    ("La politique de mot de passe IAM doit exiger au moins 8 caractères", "INCONCLUSIVE"),
    ("La politique de mot de passe IAM doit exiger au moins 1 caractères", "INCONCLUSIVE"),
    ("La politique de mot de passe IAM peut exiger au moins 14 caractères", "INCONCLUSIVE"),
])
def test_claim_must_be_stated_by_the_document(claim, expected):
    chunk = DocumentChunk(
        doc_id="d", source_type="AWS_OFFICIAL", title="t", reference="r",
        content="La politique de mot de passe IAM doit exiger au moins 14 caractères.",
    )
    assert _deterministic_compare_claim_with_chunks(claim, [(chunk, 1.0)])["verdict"] == expected


# --- C3 / E8 : preuves du LLM -------------------------------------------------

@pytest.mark.parametrize("evidence, expected", [
    ("a", False),
    ("public", False),
    ("agent1_resource.properties.IsPublic=True", True),
    ("IsPublic=True", True),
    ("IsPublic=False", False),
    ("Public=True", False),
])
def test_evidence_must_match_a_property_and_its_value(evidence, expected):
    catalog = agent3._context_evidence_catalog(
        {"agent1_resource": {"properties": {"IsPublic": True, "name": "public-data"}},
         "missing_data": ["Donnée absente"]})
    assert agent3._evidence_is_supported(evidence, catalog) is expected


def test_rejected_llm_explanation_is_discarded_and_low_exposure_is_flagged():
    context = {"event": {"type": "FINDING", "severity": "high"}, "missing_data": [],
               "agent1_resource": {"properties": {"IsPublic": True}}}
    proposal = {
        "G": {"score": 1, "justification": "TEXTE INVENTÉ", "evidences": ["a"]},
        "E": {"score": 1, "justification": "privé", "evidences": ["IsPublic=True"]},
        "I": {"score": 1, "justification": "nul", "evidences": ["IsPublic=True"]},
        "global_summary": "TEXTE INVENTÉ",
    }
    rejected = []
    scores, notes, _, _ = agent3._validate_and_clamp_gei(proposal, context, rejected_axes=rejected)
    assert rejected == ["G"] and scores["G"] == 4.0
    assert "TEXTE INVENTÉ" not in json.dumps(proposal, ensure_ascii=False)
    assert any(n.startswith("Une exposition publique est confirmée localement") for n in notes)


# --- E2 : politiques héritées d'un groupe -------------------------------------

ADMIN = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def _signals(resources):
    index = agent3._build_resource_index(resources)
    return agent3._summarize_iam_properties(
        {"GroupNames": ["ops"], "AttachedPolicies": []}, index, ACCOUNT, None,
        agent3._Pseudonyms())["policy_signals"]


def test_admin_rights_through_a_group_are_seen_or_reported_unknown():
    group = res("g", "iam", "AWS::IAM::Group", GroupName="ops", AttachedPolicies=[],
                InlinePolicies=[{"PolicyName": "p", "PolicyDocument": ADMIN}])
    assert _signals([group])["allow_all_actions_all_resources"] is True
    assert _signals([])["allow_all_actions_all_resources"] is None


# --- E1 / E3 : ce qui n'a pas été vérifié -------------------------------------

def test_no_false_addition_when_baseline_could_not_list(db):
    partial = scan([], {"iam": service("PARTIAL", "list_users", "DENIED", "global")})
    approve_baseline(save_cartography_result(partial, db_path=db)["snapshot_id"], "t", db_path=db)
    full = scan([res("u", "iam", "AWS::IAM::User")],
                {"iam": service("COMPLETED", "list_users", "COMPLETED", "global")})
    result = detect_drift(**save_cartography_result(full, db_path=db), db_path=db)
    assert result["drifts"] == [] and "non signalée" in result["message"]


def test_refused_s3_rescan_keeps_history_but_hides_it_from_the_llm(db):
    listed = {"s3": service("COMPLETED", "list_buckets", "COMPLETED", "global")}
    ids = save_cartography_result(scan([res("b", IsPublic=True)], listed), db_path=db)
    merge_targeted_cartography_into_run(
        **ids, targeted_scan=scan([res("b", IsPublic=UNAVAILABLE)], listed), db_path=db)
    (stored,) = get_snapshot_resources(ids["snapshot_id"], db)
    assert stored["properties"]["IsPublic"] is True
    masked = agent3._mask_unverified(stored, listed)
    assert masked["properties"]["IsPublic"] == UNAVAILABLE
    assert agent3._unverified_parts(stored, {}, listed) == ["IsPublic"]


def test_resource_not_relisted_is_unverified_for_any_service():
    refused = {"s3": service("DENIED", "list_buckets", "DENIED", "global")}
    assert agent3._mask_unverified(res("b", IsPublic=True), refused)["properties"] == UNAVAILABLE


# --- M1 / M2 / M7 : corrélation -----------------------------------------------

def test_prowler_findings_of_another_account_are_ignored(db, tmp_path):
    ids = save_cartography_result(scan([]), db_path=db)
    records = [{"cloud": {"account": {"uid": uid}}, "status_code": "FAIL"} for uid in (ACCOUNT, OTHER)]
    path = tmp_path / "p.ocsf.json"
    path.write_text(json.dumps(records), encoding="utf-8")
    result = import_prowler_findings(**ids, prowler_file=path, db_path=db)
    assert result["status"] == "PARTIAL"
    assert result["summary"]["total"] == 1 and result["summary"]["ignored_other_account"] == 1


def test_arn_correlation_respects_account_and_security_groups():
    index = agent3._build_resource_index([res("sg-1", "ec2", "AWS::EC2::SecurityGroup"), res("b")])
    arn = "arn:aws:ec2:eu-west-3:{}:security-group/sg-1"
    assert agent3._resolve_resource(arn.format(ACCOUNT), index)["resource_id"] == "sg-1"
    assert agent3._resolve_resource(arn.format(OTHER), index) is None
    assert agent3._resolve_resource(f"arn:aws:iam::{OTHER}:user/b", index) is None


# --- M3 / M4 / M5 / M9 : orchestration et historique ------------------------

def test_history_keeps_agent2_status_and_warns_on_partial_baseline(db, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(db))
    partial = scan([])
    partial["scan_metadata"]["status"] = "PARTIAL"
    ids = save_cartography_result(partial, db_path=db)
    save_agent2_status(ids["run_id"], {
        "drift_analysis": {"status": "NO_BASELINE", "message": "Aucune référence."}}, db_path=db)
    (row,) = ui_service.runs()
    assert ui_service.history(row)["agent2"]["drift_analysis"]["status"] == "NO_BASELINE"
    assert "PARTIAL" in ui_service.baseline_warnings(ids["snapshot_id"])[0]


def test_drifts_are_recomputed_after_targeted_merge(db):
    base = save_cartography_result(scan([res("b", v=1)], {}), db_path=db)
    approve_baseline(base["snapshot_id"], "t", db_path=db)
    ids = save_cartography_result(scan([res("b", v=2)], {}), db_path=db)
    assert len(detect_drift(**ids, db_path=db)["drifts"]) == 1
    merge_targeted_cartography_into_run(**ids, targeted_scan=scan([res("b", v=1)], {}), db_path=db)
    assert _refresh_drifts(ids["run_id"], ids["snapshot_id"], "default", db)["drifts"] == []
    with closing(get_connection(db)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM drifts WHERE run_id=?", (ids["run_id"],)).fetchone()[0] == 0


def test_failed_reevaluation_keeps_the_initial_result():
    def fail(*_args):
        raise RuntimeError("panne")

    report = run_agent4_verification(
        _make_recoverable_agent3_payload(),
        collection_runner=lambda args: {}, reevaluation_runner=fail)
    assert report["summary"]["collection_stopped_reason"] == "reevaluation_failed: RuntimeError"
    assert report["assessments"][0]["assessment_status"] == "PENDING_VERIFICATION"


# --- E7 : capacités déclarées de la collecte IAM --------------------------------

@pytest.mark.parametrize("flag, supported", [("", False), ("1", True)])
def test_mfa_collection_capability_follows_the_activation_flag(monkeypatch, flag, supported):
    monkeypatch.setenv("IAM_DETAILED_COLLECTION", flag)
    needs = _infer_target_operations_and_fields(
        service="iam", message="Données boto3 mfa absentes",
        resource_id="arn:aws:iam::111111111111:user/a", rule_id="iam_user_mfa_enabled")
    assert ("list_mfa_devices" in needs["operations"]) is supported
    assert (needs["unsupported_by_agent1_reason"] is None) is supported
