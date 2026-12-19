"""Tests unitaires locaux pour agents/agent4_orchestrator.py (0 appel AWS/HTTP/LLM)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping

from agents.agent4_alert_detector import (
    ASSESSMENT_STATUS_INCONCLUSIVE,
    ASSESSMENT_STATUS_PENDING_VERIFICATION,
    ASSESSMENT_STATUS_VALIDATED,
)
from agents.agent4_orchestrator import run_agent4_verification
from agents.agent4_rag_verifier import DocumentChunk, KnowledgeBase, SOURCE_AWS_OFFICIAL


def _make_recoverable_agent3_payload() -> Dict[str, Any]:
    """Payload Agent 3 avec une donnée S3 récupérable via Agent 1."""
    return {
        "run_id": "run-orch-001",
        "status": "COMPLETED",
        "assessments": [
            {
                "target_type": "FINDING",
                "target_ref": "finding:10",
                "factors": {
                    "resource_id": "corp-logs-bucket",
                    "rule_id": "prowler-aws-s3_bucket_public_access",
                    "llm_proposal": {
                        "uncertainties": [
                            "Données Boto3 absentes pour le bucket S3 corp-logs-bucket : public_access_block manquant."
                        ]
                    },
                },
            }
        ],
        "service_statuses": {"s3": {"status": "COMPLETED"}},
    }


def _make_clean_agent3_payload() -> Dict[str, Any]:
    """Payload Agent 3 propre après réévaluation."""
    return {
        "run_id": "run-orch-001",
        "status": "COMPLETED",
        "assessments": [
            {
                "target_type": "FINDING",
                "target_ref": "finding:10",
                "factors": {
                    "resource_id": "corp-logs-bucket",
                    "rule_id": "prowler-aws-s3_bucket_public_access",
                    "llm_proposal": {"uncertainties": []},
                },
            }
        ],
        "service_statuses": {"s3": {"status": "COMPLETED"}},
    }


class TestAgent4Orchestrator(unittest.TestCase):
    def test_1_targeted_collection_and_reevaluation_resolves_to_validated(self) -> None:
        """Une collecte ciblée Agent 1 + réévaluation Agent 3 résout PENDING_COLLECTION -> VALIDATED."""
        calls: List[Dict[str, Any]] = []

        def fake_collection_runner(args: Dict[str, Any]) -> Dict[str, Any]:
            calls.append(args)
            return {"status": "COMPLETED", "services": args.get("services")}

        def fake_reevaluation_runner(
            _prev: Mapping[str, Any], _col_results: List[Dict[str, Any]]
        ) -> Mapping[str, Any]:
            return _make_clean_agent3_payload()

        out = run_agent4_verification(
            _make_recoverable_agent3_payload(),
            knowledge_base=KnowledgeBase([]),
            collection_runner=fake_collection_runner,
            reevaluation_runner=fake_reevaluation_runner,
            max_collection_passes=1,
        )

        self.assertEqual(len(calls), 1)
        self.assertEqual(out["summary"]["collection_passes_executed"], 1)
        self.assertIsNone(out["summary"]["collection_stopped_reason"])
        self.assertEqual(out["assessments"][0]["assessment_status"], ASSESSMENT_STATUS_VALIDATED)
        self.assertEqual(out["summary"]["status_counts"][ASSESSMENT_STATUS_VALIDATED], 1)

    def test_2_anti_loop_guard_stops_after_max_collection_passes(self) -> None:
        """Garde-fou anti-boucle : même si PENDING_COLLECTION persiste, ne dépasse jamais max_collection_passes=1."""
        calls = 0

        def fake_collection_runner(args: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"status": "COMPLETED"}

        def stubborn_reevaluation_runner(
            prev: Mapping[str, Any], _col_results: List[Dict[str, Any]]
        ) -> Mapping[str, Any]:
            return prev  # Simule une incertitude toujours présente après collecte

        out = run_agent4_verification(
            _make_recoverable_agent3_payload(),
            knowledge_base=KnowledgeBase([]),
            collection_runner=fake_collection_runner,
            reevaluation_runner=stubborn_reevaluation_runner,
            max_collection_passes=1,
        )

        self.assertEqual(calls, 1)
        self.assertEqual(out["summary"]["collection_passes_executed"], 1)
        self.assertEqual(out["summary"]["collection_stopped_reason"], "max_collection_passes_reached")
        self.assertEqual(
            out["assessments"][0]["assessment_status"],
            ASSESSMENT_STATUS_PENDING_VERIFICATION,
        )

    def test_3_missing_runners_stops_cleanly_without_executing_collection(self) -> None:
        """Sans collection_runner / reevaluation_runner, conserve PENDING_VERIFICATION proprement."""
        out = run_agent4_verification(
            _make_recoverable_agent3_payload(),
            knowledge_base=KnowledgeBase([]),
        )

        self.assertEqual(out["summary"]["collection_passes_executed"], 0)
        self.assertEqual(out["summary"]["collection_stopped_reason"], "runners_not_configured")
        self.assertEqual(out["collection_history"], [])
        self.assertEqual(
            out["assessments"][0]["assessment_status"],
            ASSESSMENT_STATUS_PENDING_VERIFICATION,
        )

    def test_4_collection_runner_exception_is_captured_in_history_without_crash(self) -> None:
        """Une exception dans collection_runner est tracée dans collection_history sans planter."""
        def failing_runner(_args: Dict[str, Any]) -> Dict[str, Any]:
            raise RuntimeError("Boto3 connection error simulated")

        def passthrough_reeval(
            prev: Mapping[str, Any], _col_results: List[Dict[str, Any]]
        ) -> Mapping[str, Any]:
            return prev

        out = run_agent4_verification(
            _make_recoverable_agent3_payload(),
            knowledge_base=KnowledgeBase([]),
            collection_runner=failing_runner,
            reevaluation_runner=passthrough_reeval,
            max_collection_passes=1,
        )

        self.assertEqual(out["summary"]["collection_passes_executed"], 1)
        self.assertEqual(out["collection_history"][0]["results"][0]["status"], "ERROR")
        self.assertIn("RuntimeError", out["collection_history"][0]["results"][0]["error"])

    def test_5_end_to_end_run1_sample_with_local_knowledge_base(self) -> None:
        """Bout-en-bout local sur data/agent3_result_run1_sample.json + data/knowledge_base/."""
        project_root = Path(__file__).resolve().parents[1]
        sample_path = project_root / "data" / "agent3_result_run1_sample.json"
        kb_dir = project_root / "data" / "knowledge_base"

        run1_payload = json.loads(sample_path.read_text(encoding="utf-8"))
        out = run_agent4_verification(
            run1_payload,
            kb_directory=kb_dir,
            use_openai=False,
        )

        self.assertEqual(out["summary"]["total_assessments"], 3)
        self.assertEqual(out["summary"]["rag_mode"], "deterministic")
        self.assertGreaterEqual(out["summary"]["kb_chunks_count"], 10)
        self.assertEqual(out["summary"]["requires_human_review_count"], 3)
        self.assertEqual(
            out["summary"]["status_counts"][ASSESSMENT_STATUS_INCONCLUSIVE],
            3,
        )


if __name__ == "__main__":
    unittest.main()