"""Tests unitaires locaux pour la génération/validation des recommandations dans Agent 3."""

from __future__ import annotations

import unittest

from agents.agent3_evaluateur import (
    _deterministic_fallback_gei,
    _normalize_llm_recommendations,
)


class TestAgent3Recommendations(unittest.TestCase):
    """Vérifie le contrat structuré des recommandations sans appel OpenAI."""

    def test_normalize_valid_structured_recommendations(self) -> None:
        raw = [
            {
                "title": "Activer le blocage public S3",
                "solution": "Activer les quatre paramètres Block Public Access.",
                "steps": ["Ouvrir S3", "Activer les 4 options", ""],
                "why": "Évite l'exposition accidentelle des objets.",
                "precautions": "Vérifier qu'aucun site statique légitime ne dépend d'un accès public.",
                "consequences": "Les ACL et politiques publiques existantes seront bloquées.",
            },
            "Recommandation textuelle simple.",
            None,
            {},
            {"title": "", "solution": "", "steps": []},
            {"title": 123, "solution": None, "steps": "invalide"},
        ]
        normalized = _normalize_llm_recommendations(raw)
        self.assertEqual(len(normalized), 2)
        self.assertEqual(normalized[0]["title"], "Activer le blocage public S3")
        self.assertEqual(normalized[0]["steps"], ["Ouvrir S3", "Activer les 4 options"])
        self.assertEqual(normalized[1]["solution"], "Recommandation textuelle simple.")

    def test_normalize_rejects_non_list_without_inventing(self) -> None:
        self.assertEqual(_normalize_llm_recommendations(None), [])
        self.assertEqual(_normalize_llm_recommendations("texte"), [])
        self.assertEqual(_normalize_llm_recommendations({"a": 1}), [])

    def test_deterministic_fallback_never_invents_recommendations(self) -> None:
        context = {
            "event": {
                "type": "FINDING",
                "severity": "HIGH",
                "rule_id": "s3_bucket_public_access",
            },
            "missing_data": [],
            "agent1_resource": {},
            "correlated_unapproved_drifts": [],
        }
        result = _deterministic_fallback_gei(context, reason="Timeout API OpenAI")
        self.assertEqual(result["recommendations"], [])
        self.assertEqual(result["recommendations_status"], "UNAVAILABLE_FALLBACK")
        self.assertTrue(any("Timeout API OpenAI" in u for u in result["uncertainties"]))


if __name__ == "__main__":
    unittest.main()
