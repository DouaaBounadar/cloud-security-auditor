"""Audit lancé depuis l'accueil : AWS et Gemini sont simulés, les agents et SQLite sont réels."""

import json
import socket
from pathlib import Path

import pytest
import requests
from streamlit.testing.v1 import AppTest

import agents.agent3_evaluateur as agent3
from ui import home, service

APP = str(Path(__file__).resolve().parents[1] / "app.py")
RULE = "iam_password_policy_symbol"


class Response:
    def __init__(self, status, content):
        self.status_code, self.content = status, content

    def raise_for_status(self):
        if self.status_code != 200:
            raise requests.HTTPError(f"{self.status_code} Client Error: Too Many Requests")

    def json(self):
        return {"choices": [{"message": {"content": self.content}}]}


@pytest.fixture
def world(tmp_path, monkeypatch):
    """AWS, Gemini et le fichier de contrôles sont fictifs ; aucune connexion externe."""
    calls = {"cartography": [], "gemini": [], "status": 200, "aws": (True, "ok")}
    connect = socket.socket.connect

    def local_only(sock, address):
        assert address[0] in ("127.0.0.1", "::1"), "connexion externe interdite"
        return connect(sock, address)

    def cartography(**kwargs):
        calls["cartography"].append(kwargs)
        return {"scan_metadata": {"status": "COMPLETED", "regions": kwargs["regions"]},
                "service_statuses": {"iam": {"status": "COMPLETED", "operations": []}},
                "resources": [], "errors": []}

    def post(url, **kwargs):
        calls["gemini"].append(kwargs["json"])
        axis = {"score": 3, "justification": "Essai.", "evidences": [f"event.rule_id={RULE}"]}
        content = json.dumps({"G": axis, "E": axis, "I": axis, "global_summary": "Essai.",
                              "recommendations": [{"title": "Exiger un symbole", "solution": "Modifier la règle.",
                                                   "why": "Mot de passe plus solide.", "steps": ["Ouvrir."]}],
                              "claim_evaluations": []})
        return Response(calls["status"], content)

    export = tmp_path / "controles.ocsf.json"
    export.write_text(json.dumps([{"status_code": "FAIL", "severity": "MEDIUM", "resource_id": "password-policy",
                                   "rule_id": RULE, "title": "Symbol"}]), encoding="utf-8")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("GEMINI_API_KEY", "cle-de-test")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-3")
    monkeypatch.setattr(socket.socket, "connect", local_only)
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr(agent3, "_sleep", lambda seconds: None)
    monkeypatch.setattr(home, "run_cartography", cartography)
    monkeypatch.setattr(home, "check_aws", lambda: calls["aws"])
    monkeypatch.setattr(home, "aws_configured", lambda: True)
    monkeypatch.setattr(home, "prowler_files", lambda: [export])
    return calls


def open_home():
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert not app.exception
    return app


def start_button(app):
    return next(b for b in app.button if b.label == "Lancer un audit de sécurité")


def audit(app):
    app.checkbox(key="home_confirm").check().run()
    start_button(app).click().run()
    assert not app.exception
    return app


def text(app):
    return " ".join(str(e.value) for e in (*app.markdown, *app.error, *app.success, *app.warning,
                                           *app.info, *app.caption)) \
        + " ".join(e.proto.body for e in app.get("html"))


def test_opening_the_application_starts_nothing(world, tmp_path):
    app = open_home()
    assert start_button(app).disabled
    assert not world["cartography"] and not world["gemini"]
    assert not (tmp_path / "audit.db").exists()


def test_full_audit_runs_saves_and_shows_results(world):
    app = audit(open_home())
    assert world["cartography"][0]["regions"] == ["eu-west-3"]
    assert "iam" in world["cartography"][0]["services"]
    assert world["gemini"], "Gemini doit être sollicité"
    for number in range(1, 9):
        assert f"✅ **{number}." in text(app)
    row = service.runs()[0]
    saved = service.history(row)
    assert not row["is_simulated"]
    assert saved["agent3"]["assessments"][0]["factors"]["mode"] == "hybrid_llm"
    assert saved["agent4"]["summary"]["rag_mode"] == "llm"
    assert saved["recommendations"][0]["title"] == "Exiger un symbole"
    next(b for b in app.button if b.label.startswith("Voir les résultats")).click().run()
    assert app.sidebar.radio(key="menu").value == "Résultats"
    shown = text(app)
    assert "DÉMONSTRATION" not in shown and "Exiger un symbole" in shown
    assert "Éléments du compte concernés" in shown and "Gemini a proposé les notes" in shown


def test_without_gemini_no_request_is_sent(world):
    app = open_home()
    app.toggle(key="home_gemini").set_value(False).run()
    audit(app)
    assert not world["gemini"]
    saved = service.history(service.runs()[0])
    assert saved["agent4"]["summary"]["rag_mode"] == "deterministic"


def test_gemini_quota_failure_is_reported(world):
    world["status"] = 429
    app = audit(open_home())
    assert "⚠️ **5." in text(app)
    app.sidebar.radio(key="menu").set_value("Résultats").run()
    shown = text(app)
    assert "Gemini a échoué" in shown and "quota" in shown
    assert "Exiger un symbole" not in shown


def test_one_overloaded_problem_does_not_lose_the_others(world, tmp_path, monkeypatch):
    other = "iam_password_policy_number"
    (tmp_path / "controles.ocsf.json").write_text(json.dumps(
        [{"status_code": "FAIL", "severity": "MEDIUM", "resource_id": "password-policy",
          "rule_id": rule, "title": rule} for rule in (RULE, other)]), encoding="utf-8")
    working = requests.post

    overloaded = []  # la première demande de l'Agent 3 et ses répétitions échouent

    def post(url, **kwargs):
        response = working(url, **kwargs)
        messages = kwargs["json"]["messages"]
        system, user = messages[0]["content"], messages[-1]["content"]
        if system == agent3.SYSTEM_PROMPT:
            overloaded[:] = overloaded or [user]
            if user == overloaded[0]:
                response.status_code = 503
        return response

    monkeypatch.setattr(requests, "post", post)
    audit(open_home())
    saved = service.history(service.runs()[0])
    modes = sorted(a["factors"]["mode"] for a in saved["agent3"]["assessments"])
    assert modes == ["deterministic_fallback", "hybrid_llm"]


@pytest.mark.parametrize("status, icon", [(200, "✅"), (503, "⚠️")])
def test_audit_checks_gemini_first_without_audit_data_and_continues(world, status, icon):
    world["status"] = status
    app = open_home()
    assert not any(b.label.startswith("Tester") for b in app.button)
    audit(app)
    assert [m["content"] for m in world["gemini"][0]["messages"]] == ["Réponds OK"]
    assert f"{icon} **1. Vérification de la clé Gemini" in text(app)
    assert "✅ **8." in text(app) and "cle-de-test" not in text(app)
    assert service.runs()


def test_aws_refusal_stops_before_any_write(world, tmp_path):
    world["aws"] = (False, "Les identifiants AWS sont refusés ou expirés.")
    app = audit(open_home())
    assert "rien n'a été enregistré" in text(app)
    assert not world["cartography"] and len(world["gemini"]) == 1  # seul le test de la clé
    assert not (tmp_path / "audit.db").exists()


def test_history_distinguishes_and_opens_reports(world):
    audit(open_home())
    app = open_home()
    app.sidebar.radio(key="menu").set_value("Historique").run()
    assert "Audit réel" in text(app)
    app.button(key=f"open_{service.runs()[0]['id']}").click().run()
    assert app.sidebar.radio(key="menu").value == "Résultats" and "DÉMONSTRATION" not in text(app)
    app.sidebar.radio(key="menu").set_value("Historique").run()
    next(b for b in app.button if b.label.startswith("Voir une démonstration")).click().run()
    assert "DÉMONSTRATION" in text(app)


def test_agent4_requests_and_failures_are_seen():
    from agents.agent4_orchestrator import run_agent4_verification
    from agents.agent4_rag_verifier import build_openai_rag_verifier
    from ui.simplified import gemini_status

    sent = []

    def refused(url, **kwargs):
        sent.append(kwargs["json"])
        return Response(429, "")

    payload = service.demo()["agent3"]
    report = run_agent4_verification(
        payload, llm_verifier=build_openai_rag_verifier(api_key="cle-de-test", http_post=refused))
    assert sent, "l'Agent 4 doit solliciter Gemini"
    assert report["summary"]["rag_mode"] == "llm"
    _, _, checked_by_ai, errors = gemini_status({"agent3": {"assessments": []}, "agent4": report})
    assert checked_by_ai and errors
