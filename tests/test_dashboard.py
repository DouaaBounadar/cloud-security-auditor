"""Tests locaux, sans profil AWS ni appel Gemini."""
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
    monkeypatch.setenv("GEMINI_API_KEY", "")
    return path


def test_menu_has_no_expert_mode(local):
    app = AppTest.from_file(str(APP), default_timeout=20).run()
    assert list(app.sidebar.radio(key="menu").options) == ["Accueil", "Résultats", "Historique"]
    assert not app.exception and not app.error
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
    assert before == local.read_bytes()
