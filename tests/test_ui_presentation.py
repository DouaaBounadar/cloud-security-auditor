"""Tests locaux de la couche de présentation et des vues (sans AWS, OpenAI ni DB réelle)."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from database import init_db, save_cartography_result
from ui import service
from ui.presentation import (
    build_audit_overview,
    build_problem_view,
    index_agent2_context,
    index_recommendations_by_target,
)


def _sample_assessment(
    *,
    target_ref: str = "finding:10",
    level: str = "HIGH",
    score: float = 68.0,
    mode: str = "hybrid_llm",
    rule_id: str = "iam_password_policy_minimum_length_14",
    resource_id: str = "arn:aws:iam:eu-west-3:123456789012:password-policy",
    llm_proposal: dict | None = None,
    missing_data: list[str] | None = None,
    uncertainties: list[str] | None = None,
) -> dict:
    proposal = llm_proposal if llm_proposal is not None else {
        "G": {
            "score": 3,
            "justification": "La longueur minimale des mots de passe est inférieure à 14 caractères.",
            "evidences": ["MinimumPasswordLength=8"],
        },
        "E": {
            "score": 3,
            "justification": "Exposition réelle indéterminée faute de contexte complet.",
            "evidences": [],
        },
        "I": {
            "score": 4,
            "justification": "Des mots de passe courts facilitent les attaques par force brute.",
            "evidences": ["severity=MEDIUM"],
        },
        "contradictions": [],
        "uncertainties": uncertainties or [],
        "global_summary": "La politique de mot de passe IAM est plus faible que le seuil recommandé.",
    }
    return {
        "target_type": "FINDING",
        "target_ref": target_ref,
        "score": score,
        "level": level,
        "factors": {
            "mode": mode,
            "formula": "Score = ((0.4*G + 0.3*E + 0.3*I) / 5) * 100",
            "G": 3.0,
            "E": 3.0,
            "I": 4.0,
            "R": 3.3,
            "rule_id": rule_id,
            "resource_id": resource_id,
            "llm_proposal": proposal,
            "validation_notes": [],
            "contradictions": [],
            "uncertainties": uncertainties or [],
            "missing_data": missing_data or [],
        },
        "justification": f"G=3, E=3, I=4 => R=3.30/5 => Score={score:.2f}/100 ({level}). Résumé.",
    }


class TestUiPresentation(unittest.TestCase):
    """Vérifie le parcours 4 étapes, la fidélité LLM et la prudence face à Agent 4."""

    def test_identification_and_risk_meaning_without_mutation(self) -> None:
        item = _sample_assessment(level="CRITICAL", score=82.0)
        original = copy.deepcopy(item)

        view = build_problem_view(item)
        ident = view["identification"]

        self.assertEqual(ident["target_ref"], "finding:10")
        self.assertIn("mot de passe", ident["title"].lower())
        self.assertEqual(ident["resource_short"], "password-policy")
        self.assertEqual(ident["risk"]["label"], "Critique")
        self.assertIn("Priorité immédiate", ident["risk"]["meaning"])
        self.assertEqual(item, original)

    def test_real_structured_llm_recommendations_are_displayed_as_unexecuted_proposals(self) -> None:
        item = _sample_assessment(
            llm_proposal={
                "G": {"score": 3, "justification": "Longueur < 14.", "evidences": ["len=8"]},
                "E": {"score": 3, "justification": "Exposition inconnue.", "evidences": []},
                "I": {"score": 3, "justification": "Risque force brute.", "evidences": []},
                "global_summary": "Politique trop courte.",
                "recommendations": [
                    {
                        "title": "Renforcer la longueur minimale",
                        "solution": "Passer la longueur minimale des mots de passe IAM à 14 caractères.",
                        "why": "Réduit fortement le risque de devinette ou force brute.",
                        "precautions": "Prévenir les utilisateurs avant le prochain renouvellement.",
                        "consequences": "Les nouveaux mots de passe de moins de 14 caractères seront refusés.",
                    }
                ],
            }
        )
        view = build_problem_view(item)
        recs = view["llm_recommendations"]

        self.assertEqual(recs["status"], "AVAILABLE")
        self.assertEqual(len(recs["items"]), 1)
        rec = recs["items"][0]
        self.assertEqual(rec["title"], "Renforcer la longueur minimale")
        self.assertIn("14 caractères", rec["solution"])
        self.assertIn("force brute", rec["why"])
        self.assertIn("Prévenir les utilisateurs", rec["precautions"])
        self.assertIn("seront refusés", rec["consequences"])
        self.assertFalse(rec["executed"])

    def test_single_string_recommendation_and_sqlite_recommendations_supported(self) -> None:
        item_str = _sample_assessment(
            llm_proposal={
                "G": {"score": 3, "justification": "Note G", "evidences": []},
                "I": {"score": 3, "justification": "Note I", "evidences": []},
                "recommendation": "Revoir la politique IAM et appliquer le moindre privilège.",
            }
        )
        view_str = build_problem_view(item_str)
        self.assertEqual(view_str["llm_recommendations"]["status"], "AVAILABLE")
        self.assertFalse(view_str["llm_recommendations"]["items"][0]["executed"])

        item_db = _sample_assessment(target_ref="finding:77")
        db_recs = [
            {
                "target_ref": "finding:77",
                "title": "Réduire les permissions",
                "explanation": "Limiter les actions IAM aux besoins réels.",
                "remediation_steps": ["Auditer les politiques", "Tester en préproduction"],
                "approval_status": "PENDING",
            }
        ]
        grouped = index_recommendations_by_target(db_recs)
        view_db = build_problem_view(item_db, db_recommendations=grouped.get("finding:77"))
        self.assertEqual(view_db["llm_recommendations"]["status"], "AVAILABLE")
        self.assertEqual(view_db["llm_recommendations"]["items"][0]["steps"], ["Auditer les politiques", "Tester en préproduction"])
        self.assertEqual(view_db["llm_recommendations"]["items"][0]["approval_status"], "PENDING")
        self.assertFalse(view_db["llm_recommendations"]["items"][0]["executed"])

    def test_never_invents_recommendations_on_missing_field_fallback_or_api_error(self) -> None:
        # 1. hybrid_llm sans champ recommendations (cas actuel des archives SQLite)
        item_no_rec = _sample_assessment(mode="hybrid_llm")
        view_no_rec = build_problem_view(item_no_rec)
        self.assertEqual(view_no_rec["llm_recommendations"]["status"], "UNAVAILABLE_NOT_GENERATED")
        self.assertEqual(view_no_rec["llm_recommendations"]["items"], [])
        self.assertIn("Aucune recommandation n'a été inventée", view_no_rec["llm_recommendations"]["unavailable_message"])

        # 2. Fallback déterministe volontaire (use_llm=False)
        item_fallback = _sample_assessment(
            mode="deterministic_fallback",
            uncertainties=["Raison du fallback : use_llm=False"],
        )
        view_fallback = build_problem_view(item_fallback)
        self.assertEqual(view_fallback["llm_recommendations"]["status"], "UNAVAILABLE_FALLBACK")
        self.assertEqual(view_fallback["llm_recommendations"]["items"], [])
        self.assertIn("secours déterministe", view_fallback["llm_recommendations"]["unavailable_message"])
        self.assertIn("use_llm=False", view_fallback["llm_recommendations"]["unavailable_message"])

        # 3. Erreur API / timeout
        item_api_err = _sample_assessment(
            mode="deterministic_fallback",
            uncertainties=["Raison du fallback : Timeout API OpenAI (429 rate limit)"],
        )
        view_api_err = build_problem_view(item_api_err)
        self.assertEqual(view_api_err["llm_recommendations"]["status"], "UNAVAILABLE_API_ERROR")
        self.assertEqual(view_api_err["llm_recommendations"]["items"], [])
        self.assertIn("erreur ou indisponibilité", view_api_err["llm_recommendations"]["unavailable_message"].lower())

    def test_prowler_remediation_is_kept_separate_from_llm_recommendations(self) -> None:
        item = _sample_assessment(target_ref="finding:4")
        agent2 = {
            "security_analysis": {
                "findings": [
                    {
                        "id": 4,
                        "title": "Admin privileges",
                        "details": {
                            "status_detail": "AdministratorAccess is attached.",
                            "remediation": "Detach AdministratorAccess.",
                            "remediation_references": ["https://hub.prowler.com/check/admin"],
                        },
                    }
                ]
            }
        }
        findings_map, _ = index_agent2_context(agent2)
        view = build_problem_view(item, finding=findings_map.get("finding:4"))
        self.assertEqual(view["llm_recommendations"]["items"], [])
        self.assertEqual(view["llm_recommendations"]["prowler_reference"]["text"], "Detach AdministratorAccess.")
        self.assertEqual(
            view["llm_recommendations"]["prowler_reference"]["references"],
            ["https://hub.prowler.com/check/admin"],
        )

    def test_never_confirms_problem_when_agent4_reports_insufficient_or_inconclusive(self) -> None:
        item = _sample_assessment(missing_data=["Données Boto3 absentes pour password-policy."])
        unconfirmed_checks = [
            None,
            {"assessment_status": "INCONCLUSIVE", "requires_human_review": True, "alerts": [{"alert_type": "INSUFFICIENT_INFORMATION", "alert_status": "HUMAN_REVIEW_REQUIRED"}]},
            {"assessment_status": "INCONCLUSIVE", "requires_human_review": False, "alerts": [{"alert_type": "INSUFFICIENT_INFORMATION", "alert_status": "UNVERIFIABLE_TECHNICAL"}]},
            {"assessment_status": "PENDING_VERIFICATION", "requires_human_review": False, "alerts": [{"alert_type": "INSUFFICIENT_INFORMATION", "alert_status": "PENDING_COLLECTION"}]},
            {"assessment_status": "INCONCLUSIVE", "requires_human_review": True, "alerts": [{"alert_type": "CONTRADICTION", "alert_status": "RAG_INCONCLUSIVE"}]},
            {"assessment_status": "INCONCLUSIVE", "requires_human_review": True, "alerts": [{"alert_type": "CONTRADICTION", "alert_status": "RAG_REFUTED"}]},
        ]
        for check in unconfirmed_checks:
            view = build_problem_view(item, check=check)
            self.assertFalse(view["interpretation"]["conclusion"]["is_confirmed"], msg=f"Check={check}")
            self.assertTrue(view["interpretation"]["missing_information"])

        validated_check = {"assessment_status": "VALIDATED", "requires_human_review": False, "alerts": []}
        view_ok = build_problem_view(item, check=validated_check)
        self.assertTrue(view_ok["interpretation"]["conclusion"]["is_confirmed"])

    def test_views_module_uses_3_tabs_and_no_hardcoded_clean_recommendation(self) -> None:
        views_src = Path(__file__).resolve().parents[1] / "ui" / "views.py"
        content = views_src.read_text(encoding="utf-8")
        self.assertNotIn("_clean_recommendation", content)
        self.assertIn("Vue d’ensemble", content)
        self.assertIn("Problèmes détectés", content)
        self.assertIn("Recommandations IA", content)
        self.assertIn("Informations techniques", content)
        self.assertIn("with st.sidebar:", content)

    def test_build_audit_overview_aggregates_counts_services_and_synthesis(self) -> None:
        items = [
            _sample_assessment(
                target_ref="finding:1",
                level="CRITICAL",
                score=85.0,
                mode="hybrid_llm",
                rule_id="s3_bucket_public_access",
                resource_id="arn:aws:s3:::exports-clients",
                llm_proposal={
                    "G": {"score": 4, "justification": "Bucket public.", "evidences": []},
                    "I": {"score": 5, "justification": "Fuite de données.", "evidences": []},
                    "recommendations": [
                        {
                            "title": "Bloquer l'accès public",
                            "solution": "Activer Block Public Access.",
                            "steps": ["Ouvrir S3"],
                            "why": "Protège les données.",
                            "precautions": "Vérifier les usages.",
                            "consequences": "Blocage immédiat des accès publics.",
                        }
                    ],
                },
            ),
            _sample_assessment(
                target_ref="finding:2",
                level="MEDIUM",
                score=45.0,
                mode="deterministic_fallback",
                rule_id="iam_password_policy_lowercase",
                resource_id="arn:aws:iam:eu-west-3:123456789012:password-policy",
                uncertainties=["Raison du fallback : use_llm=False"],
            ),
            {
                "target_type": "DRIFT",
                "target_ref": "drift:3",
                "score": 55.0,
                "level": "HIGH",
                "factors": {
                    "mode": "deterministic_fallback",
                    "rule_id": "",
                    "resource_id": "arn:aws:ec2:eu-west-3:123456789012:security-group/sg-0123abcd",
                    "llm_proposal": {
                        "uncertainties": ["Raison du fallback : Timeout API OpenAI"],
                    },
                },
                "justification": "Dérive détectée.",
            },
        ]
        checks = [
            {"target_ref": "finding:1", "assessment_status": "VALIDATED", "requires_human_review": False, "alerts": []},
            {"target_ref": "finding:2", "assessment_status": "INCONCLUSIVE", "requires_human_review": True, "alerts": [{"alert_type": "INSUFFICIENT_INFORMATION", "alert_status": "HUMAN_REVIEW_REQUIRED"}]},
            {"target_ref": "drift:3", "assessment_status": "PENDING_VERIFICATION", "requires_human_review": False, "alerts": [{"alert_type": "INSUFFICIENT_INFORMATION", "alert_status": "PENDING_COLLECTION"}]},
        ]
        data = {
            "agent1": {
                "scan_metadata": {"status": "PARTIAL"},
                "resources": [{"service": "s3"}, {"service": "iam"}, {"service": "ec2"}],
                "errors": [{"service": "kms", "error_code": "AccessDenied"}],
            },
            "agent3": {"assessments": items},
            "agent4": {"assessments": checks},
        }
        overview = build_audit_overview(data, items, checks)
        summary = overview["summary"]
        self.assertEqual(summary["resources_analyzed"], 3)
        self.assertEqual(summary["total_problems"], 3)
        self.assertEqual(summary["risk_counts"]["CRITICAL"], 1)
        self.assertEqual(summary["risk_counts"]["HIGH"], 1)
        self.assertEqual(summary["risk_counts"]["MEDIUM"], 1)
        self.assertEqual(summary["verification_counts"]["confirmed"], 1)
        self.assertEqual(summary["verification_counts"]["inconclusive"], 1)
        self.assertEqual(summary["verification_counts"]["needs_verification"], 1)
        self.assertEqual(summary["llm_available"], 1)
        self.assertEqual(summary["llm_unavailable"], 2)
        self.assertEqual(overview["priority_problems"][0]["identification"]["service"], "S3")
        self.assertEqual(
            dict(overview["charts"]["by_service"]),
            {"S3": 1, "IAM": 1, "EC2": 1},
        )
        self.assertTrue(any("PARTIAL" in lim for lim in overview["synthesis"]["limits"]))

    def test_service_history_loads_recommendations_read_only(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            db_path = Path(tmp_dir) / "temp_ui.db"
            init_db(db_path)
            ids = save_cartography_result(
                {
                    "scan_metadata": {
                        "scan_id": "scan-ui-1",
                        "started_at": "2026-12-25T10:00:00Z",
                        "finished_at": "2026-12-25T10:01:00Z",
                        "account_id": "123456789012",
                        "region": "eu-west-3",
                        "status": "COMPLETED",
                    },
                    "service_statuses": {},
                    "resources": [],
                    "errors": [],
                    "collection_summary": {},
                },
                is_simulated=True,
                db_path=db_path,
            )
            import contextlib
            import sqlite3
            with contextlib.closing(sqlite3.connect(db_path)) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO recommendations (
                            run_id, target_ref, title, explanation, remediation_steps_json,
                            approval_status, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ids["run_id"],
                            "finding:10",
                            "Activer MFA",
                            "Protège le compte contre le vol de mot de passe.",
                            json.dumps(["Activer un périphérique MFA"]),
                            "PENDING",
                            "2026-12-25T10:02:00Z",
                        ),
                    )
            before = db_path.read_bytes()
            with patch.dict("os.environ", {"DATABASE_PATH": str(db_path)}):
                row = service.runs()[0]
                archive = service.history(row)
            self.assertEqual(db_path.read_bytes(), before)
            self.assertEqual(len(archive["recommendations"]), 1)
            self.assertEqual(archive["recommendations"][0]["remediation_steps"], ["Activer un périphérique MFA"])
            import gc
            gc.collect()

    def test_streamlit_render_smoke_with_llm_and_fallback_items(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            script_path = Path(tmp_dir) / "smoke_app.py"
            project_root = str(Path(__file__).resolve().parents[1])
            script_path.write_text(
                f"""
import sys
sys.path.insert(0, {project_root!r})
from ui.views import render

data = {{
    "agent3": {{
        "assessments": [
            {{
                "target_type": "FINDING",
                "target_ref": "finding:1",
                "score": 60.0,
                "level": "HIGH",
                "justification": "G=3, E=3, I=3 => R=3.00/5 => Score=60.00/100 (HIGH). Résumé.",
                "factors": {{
                    "mode": "hybrid_llm",
                    "G": 3.0, "E": 3.0, "I": 3.0, "R": 3.0,
                    "rule_id": "iam_password_policy_minimum_length_14",
                    "resource_id": "arn:aws:iam:eu-west-3:123456789012:password-policy",
                    "llm_proposal": {{
                        "G": {{"score": 3, "justification": "Mot de passe court.", "evidences": ["len=8"]}},
                        "E": {{"score": 3, "justification": "Exposition inconnue.", "evidences": []}},
                        "I": {{"score": 3, "justification": "Risque force brute.", "evidences": []}},
                        "global_summary": "Longueur insuffisante.",
                        "recommendations": [{{
                            "title": "Allonger les mots de passe",
                            "solution": "Passer MinimumPasswordLength à 14.",
                            "why": "Renforce la résistance.",
                            "precautions": "Informer les utilisateurs.",
                            "consequences": "Refus des nouveaux mots de passe courts."
                        }}]
                    }},
                    "validation_notes": [],
                    "contradictions": [],
                    "uncertainties": [],
                    "missing_data": []
                }}
            }},
            {{
                "target_type": "FINDING",
                "target_ref": "finding:2",
                "score": 40.0,
                "level": "MEDIUM",
                "justification": "Évaluation de secours déterministe : use_llm=False",
                "factors": {{
                    "mode": "deterministic_fallback",
                    "G": 2.0, "E": 3.0, "I": 2.0, "R": 2.3,
                    "rule_id": "iam_password_policy_lowercase",
                    "resource_id": "arn:aws:iam:eu-west-3:123456789012:password-policy",
                    "llm_proposal": {{
                        "G": {{"score": 2, "justification": "Fallback G.", "evidences": []}},
                        "I": {{"score": 2, "justification": "Fallback I.", "evidences": []}},
                        "uncertainties": ["Raison du fallback : use_llm=False"],
                        "global_summary": "Évaluation de secours déterministe : use_llm=False"
                    }},
                    "validation_notes": [],
                    "contradictions": [],
                    "uncertainties": ["Raison du fallback : use_llm=False"],
                    "missing_data": ["Politique Boto3 absente."]
                }}
            }}
        ]
    }},
    "agent4": {{
        "assessments": [
            {{
                "target_ref": "finding:2",
                "assessment_status": "INCONCLUSIVE",
                "requires_human_review": True,
                "inconclusive_reason": "Permissions IAM non confirmées.",
                "alerts": [{{
                    "alert_type": "INSUFFICIENT_INFORMATION",
                    "alert_status": "HUMAN_REVIEW_REQUIRED",
                    "verification_route": "HUMAN_REVIEW",
                    "description": "Politique absente.",
                    "recommended_action": "MARK_INCONCLUSIVE_HUMAN_REVIEW_REQUIRED",
                    "missing_information": ["PasswordPolicy"]
                }}]
            }}
        ],
        "summary": {{"total_assessments": 1}},
        "collection_history": []
    }}
}}
render("Test UI", data, "25/12/2026 17:00", 0.12)
""",
                encoding="utf-8",
            )
            at = AppTest.from_file(str(script_path), default_timeout=20).run()
            self.assertFalse(at.exception, msg=f"Exceptions: {at.exception}")
            self.assertFalse(at.error, msg=f"Errors: {at.error}")
            self.assertGreaterEqual(len(at.expander), 4)


if __name__ == "__main__":
    unittest.main()
