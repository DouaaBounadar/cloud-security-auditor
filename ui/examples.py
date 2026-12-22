import re
from typing import Any, Dict, List
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_RUN1_PATH = PROJECT_ROOT / "data" / "agent3_result_run1_sample.json"

def _build_showcase_payload() -> Dict[str, Any]:
    """Combine les 3 cas fournis avec 2 exemples fictifs."""
    base = {"run_id": 1, "status": "COMPLETED", "assessments": [], "service_statuses": {}}
    if SAMPLE_RUN1_PATH.exists():
        base = json.loads(SAMPLE_RUN1_PATH.read_text(encoding="utf-8"))

    assessments = list(base.get("assessments", []))
    extra_cases = [
        {
            "target_type": "FINDING",
            "target_ref": "finding:21",
            "score_g": 4,
            "score_e": 5,
            "score_i": 4,
            "risk_level": "CRITICAL",
            "factors": {
                "resource_id": "arn:aws:s3:::entreprise-clients-exports",
                "rule_id": "prowler-aws-s3_bucket_public_access",
                "finding_status": "FAIL",
                "llm_proposal": {"uncertainties": []},
            },
        },
        {
            "target_type": "FINDING",
            "target_ref": "finding:22",
            "score_g": 3,
            "score_e": 2,
            "score_i": 4,
            "risk_level": "HIGH",
            "factors": {
                "resource_id": "arn:aws:kms:eu-west-1:123456789012:key/prod-master-key",
                "rule_id": "prowler-aws-kms_key_rotation_enabled",
                "finding_status": "FAIL",
                "llm_proposal": {
                    "uncertainties": [
                        "Permission AccessDenied lors de la lecture KMS GetKeyRotationStatus."
                    ]
                },
            },
        },
    ]
    svc_statuses = dict(base.get("service_statuses", {}))
    svc_statuses.setdefault("s3", {"status": "COMPLETED"})
    svc_statuses["kms"] = {"status": "ACCESS_DENIED"}
    return {
        "run_id": base.get("run_id", 1),
        "status": "COMPLETED",
        "assessments": assessments + extra_cases,
        "service_statuses": svc_statuses,
    }



def _clean_recommendation(rule_id: str, raw_llm_text: str) -> List[str]:
    """Pistes historiques à valider manuellement."""
    r = rule_id.lower()
    if "administrative_privileges" in r or "admin" in r:
        return [
            "Détacher la politique globale 'AdministratorAccess' des utilisateurs ou rôles concernés.",
            "Créer des permissions limitées uniquement aux services réellement utilisés (moindre privilège).",
        ]
    if "minimum_length" in r:
        return [
            "Ouvrir la console AWS IAM → Paramètres du compte → Politique de mot de passe.",
            "Fixer la longueur minimale obligatoire à 14 caractères ou plus.",
        ]
    if "lowercase" in r:
        return [
            "Activer l'option « Exiger au moins une lettre minuscule » dans la politique de mots de passe IAM.",
            "Vérifier également la présence de majuscules, chiffres et symboles.",
        ]
    if "s3" in r and "public" in r:
        return [
            "Activer les 4 options « Block Public Access » sur le compartiment S3.",
            "Vérifier qu'aucune politique de bucket n'autorise l'accès anonyme ('*').",
        ]
    if "kms" in r:
        return [
            "Autoriser la permission de lecture KMS pour l'auditeur afin de vérifier l'état réel de la clé.",
            "Activer la rotation annuelle automatique sur les clés KMS gérées par le client.",
        ]

    # Nettoyage si un texte LLM propre en français existe sans formule mathématique
    if raw_llm_text and "=>" not in raw_llm_text and "Score=" not in raw_llm_text:
        if not re.search(r"\b(the|finding|highlights|policy|that)\b", raw_llm_text.lower()):
            return [raw_llm_text.strip()]

    return [
        "Mettre la configuration de cette ressource en conformité avec la règle de sécurité AWS.",
        "Relancer un scan de vérification après application du correctif.",
    ]

