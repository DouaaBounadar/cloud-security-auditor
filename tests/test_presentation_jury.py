"""Page de présentation grand public : base temporaire et données fictives."""

import hashlib
import json
import socket
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from database import init_db

PAGE = str(Path(__file__).resolve().parents[1] / "presentation_jury.py")
NOW = "2026-01-01T10:00:00Z"


def build_db(path, *, simulated=False, verdict="INCONCLUSIVE"):
    init_db(path)
    factors = {"mode": "hybrid_llm", "G": 4, "E": 3, "I": 4,
               "rule_id": "iam_root_credentials_management_enabled",
               "resource_id": "arn:aws:iam::000000000000:root",
               "llm_proposal": {"recommendations": [{
                   "title": "Activer le MFA", "explanation": "Protéger le compte IAM.",
                   "remediation_steps": ["Ouvrir la console IAM."]}]}}
    report = {"assessments": [{"target_ref": "finding:1", "assessment_status": verdict,
                               "requires_human_review": verdict != "VALIDATED", "alerts": []}]}
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO collection_runs(id,started_at,status) VALUES (1,?,'PARTIAL')", (NOW,))
        db.execute("INSERT INTO snapshots(id,run_id,created_at,is_simulated,payload_json) "
                   "VALUES (1,1,?,?,'{}')", (NOW, int(simulated)))
        db.execute("INSERT INTO risk_assessments(run_id,target_type,target_ref,score,level,"
                   "factors_json,justification,assessed_at) VALUES "
                   "(1,'FINDING','finding:1',74,'HIGH',?,'',?)", (json.dumps(factors), NOW))
        db.execute("INSERT INTO agent4_reports VALUES (1,?,?)", (json.dumps(report), NOW))


def render(monkeypatch, path):
    connect = socket.socket.connect

    def local_only(sock, address):
        # asyncio a besoin de la boucle locale sous Windows.
        assert address[0] in ("127.0.0.1", "::1"), "la page ne doit ouvrir aucune connexion externe"
        return connect(sock, address)

    monkeypatch.setenv("DATABASE_PATH", str(path))
    monkeypatch.setattr(socket.socket, "connect", local_only)
    app = AppTest.from_file(PAGE, default_timeout=60).run()
    assert not app.exception
    return app


def page_text(app):
    return " ".join(str(e.value) for e in (*app.success, *app.error, *app.warning, *app.info,
                                           *app.subheader, *app.markdown, *app.caption)) \
        + " ".join(e.proto.body for e in app.get("html"))


@pytest.mark.parametrize("simulated", [False, True])
def test_read_only_and_origin_is_labelled(tmp_path, monkeypatch, simulated):
    path = tmp_path / "audit.db"
    build_db(path, simulated=simulated)
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    text = page_text(render(monkeypatch, path))
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert ("DÉMONSTRATION" in text) is simulated
    assert ("analyse réelle" in text) is not simulated


def test_unverified_problem_is_never_presented_as_confirmed(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    build_db(path)
    text = page_text(render(monkeypatch, path))
    assert "À vérifier par une personne" in text
    assert "ce problème n'est pas confirmé" in text
    assert "Analyse jugée cohérente</span>" not in text  # étiquette d'un problème
    assert "000000000000" not in text


def test_recommendation_is_shown_in_plain_words(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    build_db(path, verdict="VALIDATED")
    text = page_text(render(monkeypatch, path))
    assert "Activer la double vérification" in text
    assert "Protéger le compte." in text
    assert "ce problème n'est pas confirmé" not in text


def test_empty_database(tmp_path, monkeypatch):
    path = tmp_path / "empty.db"
    init_db(path)
    assert "n'en lance pas" in page_text(render(monkeypatch, path))


def test_internal_module_launched_by_mistake_is_not_blank():
    app = AppTest.from_file(str(Path(PAGE).parent / "ui" / "presentation.py")).run()
    assert not app.exception
    assert "streamlit run app.py" in app.warning[0].value


APP = str(Path(PAGE).parent / "app.py")


def open_app(monkeypatch, path, simplified=True):
    monkeypatch.setenv("DATABASE_PATH", str(path))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    app = AppTest.from_file(APP, default_timeout=60).run()
    app.sidebar.radio(key="menu").set_value("Résultats" if simplified else "Mode expert").run()
    assert not app.exception
    return app


def test_app_simplified_view_is_read_only_and_starts_nothing(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    build_db(path)
    before = path.read_bytes()

    def forbidden(**kwargs):
        raise AssertionError("aucun scan ne doit être lancé")

    monkeypatch.setattr("ui.service.scan", forbidden)
    app = open_app(monkeypatch, path)
    assert path.read_bytes() == before
    assert not app.sidebar.button and not app.sidebar.toggle
    text = page_text(app)
    assert "analyse réelle" in text
    assert "À vérifier par une personne" in text


def test_app_keeps_settings_but_not_scan_authorisation(tmp_path, monkeypatch):
    app = open_app(monkeypatch, tmp_path / "audit.db", simplified=False)
    app.sidebar.text_input(key="opt_regions").set_value("us-east-1").run()
    next(c for c in app.sidebar.checkbox if c.label.startswith("Autoriser les lectures")).check().run()
    app.sidebar.radio(key="menu").set_value("Résultats").run()
    app.sidebar.radio(key="menu").set_value("Mode expert").run()
    assert not app.exception
    assert app.sidebar.text_input(key="opt_regions").value == "us-east-1"
    assert not next(c for c in app.sidebar.checkbox if c.label.startswith("Autoriser les lectures")).value


def test_app_scan_button_still_passes_the_settings(tmp_path, monkeypatch):
    received = {}

    def fake_scan(**kwargs):
        received.update(kwargs)
        raise RuntimeError("scan simulé")

    monkeypatch.setattr("ui.service.scan", fake_scan)
    app = open_app(monkeypatch, tmp_path / "audit.db", simplified=False)
    next(c for c in app.sidebar.checkbox if c.label.startswith("Autoriser les lectures")).check().run()
    next(b for b in app.sidebar.button if b.label.startswith("Lancer l’audit")).click().run()
    assert received["regions"] == ["eu-west-3"]
    assert received["baseline_name"] == "default"
    assert received["services"] and received["use_llm_agent3"] is False
    assert received["use_openai_agent4"] is False
    assert received["enable_targeted_collection"] is False


def test_app_demonstration_is_labelled_in_simplified_view(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    app = open_app(monkeypatch, path, simplified=False)
    next(b for b in app.sidebar.button if b.label.startswith("Lancer la démonstration")).click().run()
    app.sidebar.radio(key="menu").set_value("Résultats").run()
    assert not app.exception
    text = page_text(app)
    assert "DÉMONSTRATION" in text and "analyse réelle" not in text
    assert not path.exists()


def test_advice_about_another_subject_is_flagged():
    from ui.simplified import doubtful

    mfa = {"title": "Activer le MFA", "solution": "Associer un dispositif.", "steps": []}
    assert doubtful("iam_policy_attached_only_to_group_or_roles", mfa)
    assert doubtful("iam_password_policy_symbol", mfa)
    assert not doubtful("iam_user_hardware_mfa_enabled", mfa)
    group = {"title": "Déplacer les droits", "solution": "Passer par un groupe.", "steps": []}
    assert not doubtful("iam_policy_attached_only_to_group_or_roles", group)
    assert not doubtful("regle_inconnue", mfa)
