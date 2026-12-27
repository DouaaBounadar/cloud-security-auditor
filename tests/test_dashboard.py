"""Tests locaux, sans profil AWS ni appel Gemini."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from database import approve_baseline, get_active_baseline
from ui import service

APP = Path(__file__).resolve().parents[1] / "app.py"


@pytest.fixture
def local(tmp_path, monkeypatch):
    path = tmp_path / "isolated.db"
    monkeypatch.setenv("DATABASE_PATH", str(path))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    return path


def launch():
    app = AppTest.from_file(str(APP), default_timeout=20).run()
    app.sidebar.radio(key="menu").set_value("Mode expert").run()
    assert not app.exception and not app.error
    return app


def button(app, label):
    return next(b for b in app.button if b.label.startswith(label))


def test_offline_demo(local):
    app = launch()
    assert "report" not in app.session_state
    button(app, "Lancer la démonstration").click().run()
    assert not app.exception and not app.error
    assert app.session_state.report[1]["agent4"]["summary"]["total_alerts"] == 7
    assert not any(b.label.startswith("Approuver") for b in app.button)
    assert not local.exists()


def test_no_scan_on_navigation(local):
    app = launch()
    assert button(app, "Lancer l’audit AWS").disabled
    targeted = next(c for c in app.checkbox if "ciblée" in c.label)
    assert targeted.value is False
    assert not local.exists()


def test_examples_no_imputed_values(local):
    entries = service.demo()["agent3"]["assessments"]
    assert service.axes(entries[0]) == [4, 3, 2]
    assert service.axes(entries[-1]) == [3, 2, 4]
    assert service.axes({}) == [None]*3
    assert entries[-1].get("score") is None


def test_pipeline_archive_and_baseline(local):
    def collect(**kwargs):
        return {"scan_metadata":{"status":"COMPLETED","regions":[]},
                "service_statuses":{"s3":{"status":"COMPLETED","operations":[]}},
                "resources":[{"resource_id":"demo","resource_type":"AWS::S3::Bucket",
                              "service":"s3","properties":{"versioning":version}}],
                "errors":[]}

    version = "Enabled"
    opts = dict(cartography_fn=collect, use_llm_agent3=False, is_simulated=True)
    first = service.scan(**opts)
    assert first["agent2"]["drift_analysis"]["status"] == "NO_BASELINE"
    approve_baseline(first["snapshot_id"], "test")
    version = "Suspended"
    sample = local.with_suffix(".json")
    sample.write_text(json.dumps([{"status_code":"FAIL","severity":"HIGH","resource_id":"demo"},
                                  {"status_code":"PASS","severity":"LOW","resource_id":"demo"}]))
    result = service.scan(prowler_file=sample, **opts)
    assert result["agent2"]["drift_analysis"]["summary"]["modified"] == 1
    assert result["agent2"]["security_analysis"]["summary"]["total"] == 2
    assert len(result["agent3"]["assessments"]) == 2
    assert result["agent4"]["summary"]["total_assessments"] == 2
    before = local.read_bytes()
    row = service.runs()[0]
    archive = service.history(row)
    assert archive["agent4"] == result["agent4"]
    assert result["agent2"]["drift_analysis"]["drifts"][0]["service"] == "s3"
    assert archive["agent2"]["drift_analysis"]["drifts"][0]["service"] == "s3"
    assert archive["agent1"] == result["agent1"]
    app = launch()
    button(app, "Charger ce scan").click().run()
    assert not app.exception and not app.error
    assert app.session_state.report[1]["run_id"] == row["id"]
    assert before == local.read_bytes()
    # Instantané simulé : l'approbation demande une confirmation explicite.
    assert button(app, "Approuver").disabled
    next(c for c in app.checkbox if c.label.startswith("Approuver malgré")).check().run()
    button(app, "Approuver").click().run()
    assert not app.error and not app.exception and app.success
    baseline = get_active_baseline()
    assert baseline["snapshot_id"] == row["snapshot_id"]
    assert baseline["approved_by"] == "streamlit_user"
