"""Calibration des niveaux de risque (E6) : la formule donne des scores de 20 à 100."""

import pytest

import agents.agent3_evaluateur as agent3
from test_iam_risk import MFA, db, evaluate, resource, user  # noqa: F401


@pytest.mark.parametrize("score, level", [
    (20, "LOW"), (30, "LOW"), (39, "LOW"), (39.99, "LOW"),
    (40, "MEDIUM"), (50, "MEDIUM"), (59, "MEDIUM"), (59.99, "MEDIUM"),
    (60, "HIGH"), (70, "HIGH"), (79, "HIGH"), (79.99, "HIGH"),
    (80, "CRITICAL"), (90, "CRITICAL"), (100, "CRITICAL"),
])
def test_level_of_each_score(score, level):
    assert agent3._score_to_level(score) == level


def test_low_is_reachable_with_minimal_factors():
    assert agent3._compute_deterministic_score(1, 1, 1) == (1.0, 20.0, "LOW")
    assert agent3._compute_deterministic_score(5, 5, 5) == (5.0, 100.0, "CRITICAL")


@pytest.mark.parametrize("identity, score, level", [
    (user(MFADevices=MFA), 60.0, "HIGH"),  # sans ajustement IAM
    (user(MFADevices=[]), 66.0, "HIGH"),
    (user(MFADevices=[], InlinePolicies=[{"PolicyName": "p", "PolicyDocument": {"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]), 94.0, "CRITICAL"),
])
def test_assessment_level_with_and_without_iam_adjustment(db, identity, score, level):
    assessment = evaluate(db, [identity])
    assert (assessment["score"], assessment["level"]) == (score, level)
    assert f"({level})" in assessment["justification"]


@pytest.mark.parametrize("note, score, level", [
    (1, 20.0, "LOW"), (2, 40.0, "MEDIUM"), (3, 60.0, "HIGH"), (4, 80.0, "CRITICAL"),
])
def test_evaluated_level_at_each_boundary(db, monkeypatch, note, score, level):
    # Plancher Prowler neutralisé pour pouvoir atteindre G=1 et couvrir les quatre bornes.
    block = {"score": note, "justification": "j", "evidences": ["event.status_code=FAIL"]}
    monkeypatch.setattr(agent3, "_call_llm_for_gei",
                        lambda context: {axis: dict(block) for axis in "GEI"})
    monkeypatch.setattr(agent3, "SEVERITY_MIN_G", {})
    assessment = evaluate(db, [user(MFADevices=MFA)], use_llm=True)
    assert (assessment["score"], assessment["level"]) == (score, level)
