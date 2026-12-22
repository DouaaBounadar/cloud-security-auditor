"""Tests locaux, sans profil AWS ni appel OpenAI."""
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from database import approve_baseline
from ui import service

APP = Path(__file__).resolve().parents[1] / "app.py"


@pytest.fixture
def local(tmp_path, monkeypatch):
    path = tmp_path / "isolated.db"
    monkeypatch.setenv("DATABASE_PATH", str(path))
    monkeypatch.setenv("OPENAI_API_KEY", "")
    monkeypatch.setenv("OPEN_IA_KEY", "")
    return path


def launch():
    app = AppTest.from_file(str(APP), default_timeout=20).run()
    assert not app.exception and not app.error
    return app


def test_demos_and_filters(local):
    app = launch()
    assert len(app.expander) == 5
    assert app.session_state.report[1]["agent4"]["summary"]["total_alerts"] == 7
    app.text_input[0].set_value("kms").run()
    assert len(app.expander) == 1
    app.text_input[0].set_value("").run()
    app.selectbox[0].select("3 cas · IAM").run()
    app.button[0].click().run()
    assert not app.exception and not app.error
    assert len(app.expander) == 3
    assert app.session_state.report[1]["agent4"]["summary"]["total_alerts"] == 6
    assert not local.exists()


def test_no_scan_on_navigation(local):
    app = launch()
    app.radio[0].set_value("Historique").run()
    assert app.info and not app.exception
    app.radio[0].set_value("Audit AWS").run()
    assert app.button[0].disabled
    assert not local.exists()


def test_examples_no_imputed_values(local):
    entries = service.demo()["agent3"]["assessments"]
    assert service.axes(entries[0]) == [4, 3, 2]
    assert service.axes(entries[-1]) == [3, 2, 4]
    assert service.axes({}) == [None]*3
    assert entries[-1].get("score") is None


def test_pipeline_archive_and_replay(local):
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
    assert "agent4" not in archive
    assert archive["agent1"] == result["agent1"]
    app = launch()
    app.radio[0].set_value("Historique").run()
    app.button[0].click().run()
    assert not app.exception and not app.error
    assert app.session_state.report[1]["run_id"] == row["id"]
    assert before == local.read_bytes()
    app.button[1].click().run()
    assert not app.error and not app.exception
    assert app.session_state.report[1]["agent4"]["summary"]["total_assessments"] == 2
    assert before == local.read_bytes()
