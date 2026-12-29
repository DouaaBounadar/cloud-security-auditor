"""Nouvelles tentatives de l'Agent 3 quand Gemini est surchargé (aucun appel HTTP)."""

import pytest
import requests

import agents.agent3_evaluateur as agent3


class Response:
    def __init__(self, status):
        self.status_code = status

    def raise_for_status(self):
        if self.status_code != 200:
            raise requests.HTTPError(f"{self.status_code} Error")

    def json(self):
        return {"choices": [{"message": {"content": '{"G": {}}'}}]}


def fake_gemini(monkeypatch, *statuses):
    """Simule les réponses successives et note les attentes sans les subir."""
    queue, calls, waits = list(statuses), [], []

    def post(url, **kwargs):
        calls.append(kwargs["json"])
        return Response(queue.pop(0))

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(agent3.requests, "post", post)
    monkeypatch.setattr(agent3, "_sleep", waits.append)
    return calls, waits


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
def test_temporary_error_then_success(monkeypatch, status):
    calls, waits = fake_gemini(monkeypatch, status, status, 200)
    assert agent3._call_llm_for_gei({}) == {"G": {}}
    assert len(calls) == 3 and waits == [2, 4]


def test_persistent_overload_gives_up_after_four_attempts(monkeypatch):
    calls, waits = fake_gemini(monkeypatch, 503, 503, 503, 503)
    with pytest.raises(requests.HTTPError, match="503"):
        agent3._call_llm_for_gei({})
    assert len(calls) == 4 and waits == [2, 4, 8]


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_permanent_error_is_not_retried(monkeypatch, status):
    calls, waits = fake_gemini(monkeypatch, status)
    with pytest.raises(requests.HTTPError):
        agent3._call_llm_for_gei({})
    assert len(calls) == 1 and not waits
