"""Tests unitaires locaux pour orchestrator.py (0 appel AWS/HTTP/LLM)."""

from __future__ import annotations

import unittest
from pathlib import Path
from typing import Any, Dict, List

from agents.agent4_alert_detector import (
    ASSESSMENT_STATUS_INCONCLUSIVE,
    ASSESSMENT_STATUS_VALIDATED,
)
from agents.agent4_rag_verifier import KnowledgeBase
from orchestrator import run_full_audit, run_verification_for_existing_run


class TestGlobalOrchestrator(unittest.TestCase):
    def test_1_run_full_audit_chains_all_four_agents_in_order(self) -> None:
        """run_full_audit() enchaîne Agent 1 -> save -> Agent 2 -> Agent 3 -> Agent 4."""
        call_order: List[str] = []

        def fake_cartography(**kwargs: Any) -> Dict[str, Any]:
            call_order.append("agent1")
            return {"scan_metadata": {"status": "COMPLETED"}, "resources": [{"resource_id": "bucket-1"}]}

        def fake_save(scan_result: Dict[str, Any], **kwargs: Any) -> Dict[str, int]:
            call_order.append("save_db")
            return {"run_id": 42, "snapshot_id": 100}

        def fake_analysis(**kwargs: Any) -> Dict[str, Any]:
            call_order.append("agent2")
            self.assertEqual(kwargs["run_id"], 42)
            self.assertEqual(kwargs["snapshot_id"], 100)
            return {"security_analysis": {"summary": {"total": 1}}}

        def fake_eval(**kwargs: Any) -> Dict[str, Any]:
            call_order.append("agent3")
            self.assertEqual(kwargs["run_id"], 42)
            return {
                "run_id": 42,
                "status": "COMPLETED",
                "assessments": [
                    {
                        "target_type": "FINDING",
                        "target_ref": "finding:1",
                        "factors": {
                            "resource_id": "bucket-1",
                            "rule_id": "prowler-aws-s3_bucket_public_access",
                            "llm_proposal": {"uncertainties": []},
                        },
                    }
                ],
                "service_statuses": {"s3": {"status": "COMPLETED"}},
            }

        result = run_full_audit(
            services=["s3"],
            regions=["eu-west-1"],
            use_llm_agent3=False,
            use_openai_agent4=False,
            save_to_db=False,
            knowledge_base=KnowledgeBase([]),
            cartography_fn=fake_cartography,
            save_cartography_fn=fake_save,
            analysis_fn=fake_analysis,
            evaluation_fn=fake_eval,
        )

        self.assertEqual(call_order, ["agent1", "save_db", "agent2", "agent3"])
        self.assertEqual(result["run_id"], 42)
        self.assertEqual(result["snapshot_id"], 100)
        self.assertEqual(result["summary"]["resources_collected"], 1)
        self.assertEqual(result["summary"]["findings_imported"], 1)
        self.assertEqual(result["summary"]["agent1_status"], "COMPLETED")
        self.assertEqual(
            result["agent4"]["assessments"][0]["assessment_status"],
            ASSESSMENT_STATUS_VALIDATED,
        )

    def test_2_run_full_audit_with_targeted_collection_executes_single_pass(self) -> None:
        """Avec enable_targeted_collection=True, Agent 4 déclenche 1 passe Agent 1 + réévaluation Agent 3."""
        eval_calls = 0
        carto_calls = 0
        merges: List[tuple] = []

        def fake_cartography(**kwargs: Any) -> Dict[str, Any]:
            nonlocal carto_calls
            carto_calls += 1
            return {"scan_metadata": {"status": "COMPLETED"}, "resources": []}

        def fake_save(scan_result: Dict[str, Any], **kwargs: Any) -> Dict[str, int]:
            return {"run_id": 7, "snapshot_id": 70 + carto_calls}

        def fake_merge(run_id: int, snapshot_id: int, scan: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
            merges.append((run_id, snapshot_id))
            return {"run_id": run_id, "snapshot_id": snapshot_id}

        def fake_analysis(**kwargs: Any) -> Dict[str, Any]:
            return {"security_analysis": {"summary": {"total": 1}}}

        def fake_eval(**kwargs: Any) -> Dict[str, Any]:
            nonlocal eval_calls
            eval_calls += 1
            uncertainties = (
                ["Données Boto3 absentes pour le bucket S3 demo-bucket : public_access_block manquant."]
                if eval_calls == 1
                else []
            )
            return {
                "run_id": 7,
                "status": "COMPLETED",
                "assessments": [
                    {
                        "target_type": "FINDING",
                        "target_ref": "finding:7",
                        "factors": {
                            "resource_id": "demo-bucket",
                            "rule_id": "prowler-aws-s3_bucket_public_access",
                            "llm_proposal": {"uncertainties": uncertainties},
                        },
                    }
                ],
                "service_statuses": {"s3": {"status": "COMPLETED"}},
            }

        result = run_full_audit(
            services=["s3"],
            use_llm_agent3=False,
            use_openai_agent4=False,
            enable_targeted_collection=True,
            max_collection_passes=1,
            save_to_db=False,
            knowledge_base=KnowledgeBase([]),
            cartography_fn=fake_cartography,
            save_cartography_fn=fake_save,
            merge_targeted_fn=fake_merge,
            analysis_fn=fake_analysis,
            evaluation_fn=fake_eval,
        )

        self.assertEqual(carto_calls, 2)  # 1 scan initial + 1 collecte ciblée
        self.assertEqual(merges, [(7, 71)])  # fusion dans le run initial
        self.assertEqual(eval_calls, 2)   # 1 éval initiale + 1 réévaluation
        self.assertEqual(result["agent4"]["summary"]["collection_passes_executed"], 1)
        self.assertEqual(
            result["agent4"]["assessments"][0]["assessment_status"],
            ASSESSMENT_STATUS_VALIDATED,
        )

    def test_3_run_verification_for_existing_run_reuses_persisted_run(self) -> None:
        """run_verification_for_existing_run() exécute Agent 3 + Agent 4 sans relancer Agent 1."""
        def fake_eval(**kwargs: Any) -> Dict[str, Any]:
            self.assertEqual(kwargs["run_id"], 99)
            return {
                "run_id": 99,
                "status": "COMPLETED",
                "assessments": [
                    {
                        "target_type": "FINDING",
                        "target_ref": "finding:99",
                        "factors": {
                            "resource_id": "arn:aws:iam::123456789012:root",
                            "rule_id": "iam_password_policy_minimum_length_14",
                            "llm_proposal": {
                                "uncertainties": ["Permission AccessDenied lors de la collecte IAM."]
                            },
                        },
                    }
                ],
                "service_statuses": {"iam": {"status": "ACCESS_DENIED"}},
            }

        kb_dir = Path(__file__).resolve().parents[1] / "data" / "knowledge_base"
        result = run_verification_for_existing_run(
            99,
            use_llm_agent3=False,
            use_openai_agent4=False,
            save_to_db=False,
            kb_directory=kb_dir,
            evaluation_fn=fake_eval,
        )

        self.assertEqual(result["run_id"], 99)
        self.assertEqual(result["summary"]["agent1_status"], "SKIPPED")
        self.assertEqual(
            result["agent4"]["assessments"][0]["assessment_status"],
            ASSESSMENT_STATUS_INCONCLUSIVE,
        )


if __name__ == "__main__":
    unittest.main()