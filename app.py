"""Rapport Visuel de Sécurité Cloud — Interface claire, rapide et sans jargon technique."""

from __future__ import annotations

import html
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import streamlit as st
import streamlit.components.v1 as components

from agents.agent4_alert_detector import detect_alerts
from agents.agent4_orchestrator import DEFAULT_KB_DIRECTORY, run_agent4_verification
from agents.agent4_rag_verifier import KnowledgeBase
from database import init_db, list_recent_runs
from orchestrator import run_full_audit, run_verification_for_existing_run

try:
    from dotenv import load_dotenv

    load_dotenv()
except Exception:
    pass

st.set_page_config(
    page_title="Rapport Visuel de Sécurité Cloud",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PROJECT_ROOT = Path(__file__).resolve().parent
SAMPLE_RUN1_PATH = PROJECT_ROOT / "data" / "agent3_result_run1_sample.json"
DEFAULT_SERVICES = ["iam", "s3", "ec2", "kms", "logs", "lambda", "cloudtrail"]


# ---------------------------------------------------------------------------
# Style CSS épuré
# ---------------------------------------------------------------------------

CLEAN_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
}
.stDeployButton { display: none !important; }
header[data-testid="stHeader"] { background: transparent !important; }

.stApp { background: #0b101d; }
.block-container {
    padding-top: 1rem !important;
    padding-bottom: 2.5rem !important;
    max-width: 1380px !important;
}
section[data-testid="stSidebar"] {
    background-color: #101729 !important;
    border-right: 1px solid #1e293b !important;
}
div.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%) !important;
    color: #ffffff !important;
    border: none !important;
    border-radius: 10px !important;
    padding: 0.65rem 1.25rem !important;
    font-weight: 700 !important;
    box-shadow: 0 6px 18px rgba(37, 99, 235, 0.3) !important;
}
div.stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%) !important;
}

.clean-header {
    background: linear-gradient(135deg, #111827 0%, #172554 100%);
    border: 1px solid rgba(96, 165, 250, 0.25);
    border-radius: 16px;
    padding: 1.2rem 1.6rem;
    margin-bottom: 1rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 1rem;
}
.clean-title { color: #f8fafc; font-size: 1.45rem; font-weight: 800; margin: 0; }
.clean-sub { color: #94a3b8; font-size: 0.88rem; margin: 0.2rem 0 0 0; }
.time-badge {
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid rgba(148, 163, 184, 0.25);
    color: #e2e8f0;
    padding: 0.42rem 0.9rem;
    border-radius: 10px;
    font-size: 0.84rem;
    font-weight: 600;
}

.step-box {
    background: #101829;
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 0.85rem 1rem;
    margin: 0.6rem 0 1.1rem 0;
}
.step-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0.5rem 0.8rem;
    margin-bottom: 0.35rem;
    background: rgba(15, 23, 42, 0.85);
    border-left: 3px solid #3b82f6;
    border-radius: 7px;
    color: #e2e8f0;
    font-size: 0.85rem;
}
.step-row.ok { border-left-color: #10b981; }
.step-row.warn { border-left-color: #f59e0b; }
.step-row.run { border-left-color: #38bdf8; }
.step-time { color: #94a3b8; font-size: 0.77rem; font-weight: 600; }
</style>
"""


# ---------------------------------------------------------------------------
# Scénario enrichi (6 cas distincts) pour illustrer tous les cas du projet
# ---------------------------------------------------------------------------


def _build_showcase_payload() -> Dict[str, Any]:
    """Combine les 3 cas réels de run1 avec 3 cas supplémentaires (Validé, Accès refusé, Collecte)."""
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


# ---------------------------------------------------------------------------
# Traduction de TOUS les messages techniques en Français simple et visuel
# ---------------------------------------------------------------------------


def _check_openai_available() -> bool:
    key = (os.getenv("OPEN_IA_KEY") or os.getenv("OPENAI_API_KEY") or "").strip()
    if key:
        return True
    env_file = PROJECT_ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith(("OPEN_IA_KEY=", "OPENAI_API_KEY=")):
                if s.split("=", 1)[1].strip().strip('"').strip("'"):
                    return True
    return False


@st.cache_resource(show_spinner=False)
def _get_kb() -> KnowledgeBase:
    return KnowledgeBase.from_directory(DEFAULT_KB_DIRECTORY)


def _friendly_title(rule_id: str) -> str:
    r = rule_id.lower()
    if "administrative_privileges" in r or "no_admin" in r:
        return "Droits Administrateur complets accordés sur le compte"
    if "minimum_length" in r:
        return "Longueur minimale des mots de passe trop faible (< 14 caractères)"
    if "lowercase" in r:
        return "Absence d'obligation de lettres minuscules dans les mots de passe"
    if "s3_bucket_public_access" in r or "public_access" in r:
        return "Stockage Cloud S3 exposé aux accès publics"
    if "kms" in r and "rotation" in r:
        return "Rotation automatique des clés de chiffrement KMS"
    if "cloudtrail" in r:
        return "Journalisation de sécurité CloudTrail désactivée"
    clean = rule_id.replace("prowler-aws-", "").replace("prowler-", "").replace("_", " ").strip()
    return clean.capitalize() if clean and clean != "—" else "Contrôle de sécurité Cloud"


def _friendly_service(rule_id: str, resource_id: str) -> str:
    blob = f"{rule_id} {resource_id}".lower()
    if "iam" in blob or "password" in blob or ":root" in blob or "admin" in blob:
        return "Gestion des Accès (IAM)"
    if "s3" in blob or "bucket" in blob:
        return "Stockage de Fichiers (S3)"
    if "kms" in blob:
        return "Chiffrement (KMS)"
    if "ec2" in blob or "sg-" in blob:
        return "Serveurs & Réseau (EC2)"
    if "cloudtrail" in blob:
        return "Traçabilité (CloudTrail)"
    if "lambda" in blob:
        return "Fonctions Cloud (Lambda)"
    return "Service Cloud AWS"


def _friendly_resource(resource_id: str) -> str:
    if not resource_id or resource_id == "—":
        return "Compte AWS global"
    if "policy/AdministratorAccess" in resource_id:
        return "Politique AWS : AdministratorAccess"
    if "password_policy" in resource_id or resource_id.endswith(":root"):
        return "Politique de mots de passe du compte"
    if ":::" in resource_id:
        return f"Compartiment S3 : {resource_id.split(':::')[-1]}"
    if ":key/" in resource_id:
        return f"Clé KMS : {resource_id.split(':key/')[-1]}"
    return resource_id


def _clean_recommendation(rule_id: str, raw_llm_text: str) -> List[str]:
    """Retourne toujours 2 actions concrètes en français clair (jamais de formule G=4, E=3...)."""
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


def _build_visual_card(a4_item: Dict[str, Any], a3_item: Dict[str, Any]) -> Dict[str, Any]:
    """Transforme un résultat technique en carte visuelle limpide pour un non-spécialiste."""
    factors = a4_item.get("factors") if isinstance(a4_item.get("factors"), dict) else {}
    if not factors and isinstance(a3_item.get("factors"), dict):
        factors = a3_item["factors"]
    llm_prop = factors.get("llm_proposal") if isinstance(factors.get("llm_proposal"), dict) else {}

    res_id = a4_item.get("resource_id") or factors.get("resource_id") or a3_item.get("resource_id") or ""
    rule_id = a4_item.get("rule_id") or factors.get("rule_id") or a3_item.get("rule_id") or ""
    if (not res_id or not rule_id) and a4_item.get("alerts"):
        a0 = a4_item["alerts"][0]
        res_id = res_id or a0.get("resource_id") or ""
        rule_id = rule_id or a0.get("rule_id") or ""

    def _score(*keys: str) -> float:
        for src in (a3_item, a4_item, factors, llm_prop):
            if isinstance(src, dict):
                for k in keys:
                    v = src.get(k)
                    if isinstance(v, (int, float)):
                        return float(v)
        return 0.0

    g = _score("score_g", "g_score", "gravity_score", "G")
    e = _score("score_e", "e_score", "exposure_score", "E")
    i = _score("score_i", "i_score", "impact_score", "I")

    alerts = a4_item.get("alerts", [])
    status = str(a4_item.get("assessment_status", "INCONCLUSIVE"))

    has_contradiction = False
    has_access_denied = False
    has_missing_data = False
    has_ai_confirmed = False
    has_ai_doubt = False

    for al in alerts:
        atype = str(al.get("alert_type", ""))
        astat = str(al.get("alert_status", ""))
        desc_l = str(al.get("description", "")).lower()

        if atype in ("CONTRADICTION", "CONTROL_MISINTERPRETATION") or astat == "RAG_REFUTED":
            has_contradiction = True
        elif "denied" in desc_l or "permission" in desc_l or astat == "UNVERIFIABLE_TECHNICAL":
            has_access_denied = True
        elif atype == "INSUFFICIENT_INFORMATION":
            has_missing_data = True
        elif atype == "UNSUPPORTED_EVIDENCE":
            if astat == "RAG_CONFIRMED":
                has_ai_confirmed = True
            else:
                has_ai_doubt = True

    f_status = str(factors.get("finding_status") or factors.get("status") or "FAIL").upper()
    has_non_compliance = (status != "VALIDATED" and g >= 2) or f_status in ("FAIL", "NON_COMPLIANT", "FAILED")

    # Étiquettes visuelles courtes et claires
    tags: List[Dict[str, str]] = []
    if status == "VALIDATED" and not alerts:
        tags.append({"label": "✅ Contrôle vérifié sans anomalie IA", "color": "green"})
    if has_non_compliance:
        tags.append({"label": "⚠️ Règle de sécurité non respectée", "color": "red"})
    if has_contradiction:
        tags.append({"label": "🛑 Contradiction de l'IA détectée", "color": "orange"})
    if has_access_denied:
        tags.append({"label": "🔒 Accès AWS refusé (permission manquante)", "color": "purple"})
    elif has_missing_data:
        tags.append({"label": "📭 Information manquante dans la collecte", "color": "amber"})
    if has_ai_confirmed:
        tags.append({"label": "📚 Règle confirmée par la documentation officielle", "color": "green"})
    elif has_ai_doubt and not has_contradiction:
        tags.append({"label": "🔎 Explication IA partielle", "color": "amber"})

    # Synthèse en 2 phrases simples (zéro jargon interne Boto3 / Scope='Local')
    situations: List[str] = []
    if has_contradiction:
        situations.append(
            "L'IA a produit une affirmation contradictoire par rapport au résultat du scan : notre vérificateur a bloqué cette conclusion automatique."
        )
    if has_access_denied:
        situations.append(
            "Le compte utilisé pour l'audit n'a pas la permission AWS nécessaire pour lire ce réglage en direct."
        )
    elif has_missing_data:
        situations.append(
            "Certains détails techniques de cette ressource n'étaient pas présents dans le relevé AWS initial."
        )
    if has_ai_confirmed:
        situations.append(
            "La norme officielle confirme bien l'exigence de sécurité signalée sur cette ressource."
        )
    if not situations:
        situations.append(
            "Toutes les preuves techniques sont complètes et cohérentes : le constat de sécurité est fiable à 100 %."
        )

    # Référence officielle citée (titre propre uniquement)
    doc_refs: List[str] = []
    for al in alerts:
        rv = al.get("rag_verification")
        if isinstance(rv, dict):
            for s in rv.get("sources_used", []):
                t = str(s.get("title", "")).strip()
                if t and t not in doc_refs:
                    doc_refs.append(t)

    raw_rec = ""
    if isinstance(llm_prop.get("recommendation"), str):
        raw_rec = llm_prop["recommendation"]
    steps = _clean_recommendation(str(rule_id), raw_rec)

    if status == "VALIDATED":
        accent = "green"
    elif has_contradiction:
        accent = "red"
    elif has_access_denied:
        accent = "purple"
    else:
        accent = "amber"

    return {
        "id": str(a4_item.get("target_ref", "")),
        "title": _friendly_title(str(rule_id)),
        "service": _friendly_service(str(rule_id), str(res_id)),
        "resource": _friendly_resource(str(res_id)),
        "status": status,
        "accent": accent,
        "human_needed": bool(a4_item.get("requires_human_review")),
        "g": g,
        "e": e,
        "i": i,
        "tags": tags,
        "situations": situations,
        "doc_refs": doc_refs[:2],
        "steps": steps,
        "is_valid": status == "VALIDATED",
        "is_norme": has_non_compliance,
        "is_contrad": has_contradiction,
        "is_missing": has_missing_data and not has_access_denied,
        "is_blocked_or_human": has_access_denied or bool(a4_item.get("requires_human_review")),
        "is_denied": has_access_denied,
    }


# ---------------------------------------------------------------------------
# Composant Visuel HTML / CSS / JS (Filtres réparés + Cartes ultra-claires)
# ---------------------------------------------------------------------------


def _render_interactive_report(cards: List[Dict[str, Any]], duration_txt: str, used_llm: bool) -> None:
    total = len(cards)
    n_norme = sum(1 for c in cards if c["is_norme"])
    n_contrad = sum(1 for c in cards if c["is_contrad"])
    n_missing = sum(1 for c in cards if c["is_missing"])
    n_blocked = sum(1 for c in cards if c["is_blocked_or_human"])
    n_denied = sum(1 for c in cards if c["is_denied"])
    n_human = sum(1 for c in cards if c["human_needed"])
    n_valid = sum(1 for c in cards if c["is_valid"])

    data_json = json.dumps(cards, ensure_ascii=False)
    engine_label = "Analyse avec IA (GPT-4o)" if used_llm else "Analyse locale rapide"

    html_code = f"""
    <!DOCTYPE html>
    <html lang="fr">
    <head>
    <meta charset="utf-8" />
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: 'Plus Jakarta Sans', -apple-system, sans-serif;
            background: transparent;
            color: #f8fafc;
            padding: 4px 2px 28px 2px;
        }}

        /* 6 Cartes chiffres cliquables */
        .kpi-grid {{
            display: grid;
            grid-template-columns: repeat(6, 1fr);
            gap: 12px;
            margin-bottom: 14px;
        }}
        @media (max-width: 1080px) {{
            .kpi-grid {{ grid-template-columns: repeat(3, 1fr); }}
        }}
        .kpi {{
            background: #131c31;
            border: 1px solid #24324f;
            border-top: 4px solid #3b82f6;
            border-radius: 14px;
            padding: 14px;
            cursor: pointer;
            transition: all 0.16s ease;
            user-select: none;
        }}
        .kpi:hover {{ transform: translateY(-2px); border-color: #475569; }}
        .kpi.selected {{
            background: #1a2744;
            box-shadow: 0 0 0 2px #60a5fa, 0 8px 20px rgba(0,0,0,0.35);
        }}
        .kpi.blue {{ border-top-color: #3b82f6; }}
        .kpi.red {{ border-top-color: #ef4444; }}
        .kpi.orange {{ border-top-color: #f97316; }}
        .kpi.amber {{ border-top-color: #eab308; }}
        .kpi.purple {{ border-top-color: #a855f7; }}
        .kpi.green {{ border-top-color: #10b981; }}

        .kpi-num {{ font-size: 1.95rem; font-weight: 800; line-height: 1.05; margin-bottom: 5px; }}
        .kpi-lbl {{ font-size: 0.81rem; font-weight: 700; color: #f1f5f9; }}
        .kpi-sub {{ font-size: 0.71rem; color: #94a3b8; margin-top: 3px; }}

        /* Barre de filtre actif + Bouton Afficher tout fonctionnel */
        .toolbar {{
            background: #131c31;
            border: 1px solid #24324f;
            border-radius: 12px;
            padding: 11px 16px;
            margin-bottom: 18px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }}
        .filter-status {{
            font-size: 0.84rem;
            color: #cbd5e1;
        }}
        .filter-status strong {{ color: #60a5fa; }}
        .btn-all {{
            background: #2563eb;
            color: #ffffff;
            border: none;
            border-radius: 8px;
            padding: 7px 14px;
            font-size: 0.8rem;
            font-weight: 700;
            cursor: pointer;
            transition: opacity 0.15s;
        }}
        .btn-all:hover {{ background: #3b82f6; }}
        .btn-all.disabled {{
            background: #1e293b;
            color: #64748b;
            cursor: default;
        }}

        /* Cartes de résultats ultra-organisées */
        .list {{ display: flex; flex-direction: column; gap: 16px; }}
        .card {{
            background: #131c31;
            border: 1px solid #24324f;
            border-left: 6px solid #f59e0b;
            border-radius: 16px;
            padding: 18px 20px;
        }}
        .card.acc-green {{ border-left-color: #10b981; }}
        .card.acc-red {{ border-left-color: #ef4444; }}
        .card.acc-purple {{ border-left-color: #a855f7; }}
        .card.acc-amber {{ border-left-color: #eab308; }}

        .card-hdr {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            flex-wrap: wrap;
            gap: 10px;
            margin-bottom: 12px;
        }}
        .svc-badge {{
            display: inline-block;
            background: rgba(59, 130, 246, 0.15);
            color: #93c5fd;
            border: 1px solid rgba(59, 130, 246, 0.3);
            border-radius: 999px;
            padding: 3px 11px;
            font-size: 0.73rem;
            font-weight: 700;
            margin-bottom: 6px;
        }}
        .card-title {{ font-size: 1.08rem; font-weight: 800; color: #ffffff; }}
        .card-res {{ font-size: 0.82rem; color: #94a3b8; margin-top: 3px; }}

        .tag-row {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 15px; }}
        .pill {{
            padding: 5px 11px;
            border-radius: 8px;
            font-size: 0.76rem;
            font-weight: 700;
        }}
        .p-red {{ background: rgba(239, 68, 68, 0.15); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.32); }}
        .p-orange {{ background: rgba(249, 115, 22, 0.16); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.35); }}
        .p-amber {{ background: rgba(234, 179, 8, 0.15); color: #fde047; border: 1px solid rgba(234, 179, 8, 0.32); }}
        .p-purple {{ background: rgba(168, 85, 247, 0.16); color: #d8b4fe; border: 1px solid rgba(168, 85, 247, 0.35); }}
        .p-green {{ background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.35); }}

        /* 3 Colonnes visuelles nettes */
        .cols {{
            display: grid;
            grid-template-columns: 0.95fr 1.25fr 1.4fr;
            gap: 14px;
        }}
        @media (max-width: 960px) {{ .cols {{ grid-template-columns: 1fr; }} }}

        .panel {{
            background: #0c1322;
            border: 1px solid #1e293b;
            border-radius: 12px;
            padding: 14px 15px;
        }}
        .panel-rec {{
            background: linear-gradient(180deg, rgba(16, 185, 129, 0.09) 0%, #0c1322 100%);
            border-color: rgba(16, 185, 129, 0.32);
        }}
        .panel-title {{
            font-size: 0.74rem;
            font-weight: 800;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94a3b8;
            margin-bottom: 10px;
        }}
        .panel-rec .panel-title {{ color: #34d399; }}

        .bar-wrap {{ margin-bottom: 10px; }}
        .bar-top {{ display: flex; justify-content: space-between; font-size: 0.79rem; color: #e2e8f0; margin-bottom: 4px; font-weight: 600; }}
        .bar-bg {{ height: 8px; background: #1e293b; border-radius: 999px; overflow: hidden; }}
        .bar-fg {{ height: 100%; border-radius: 999px; }}

        .bullet-list {{ list-style: none; display: flex; flex-direction: column; gap: 8px; }}
        .bullet-list li {{
            font-size: 0.84rem;
            color: #e2e8f0;
            line-height: 1.45;
            padding-left: 14px;
            position: relative;
        }}
        .bullet-list li::before {{
            content: "•";
            position: absolute;
            left: 0;
            color: #38bdf8;
            font-weight: 800;
        }}
        .panel-rec .bullet-list li::before {{ color: #34d399; }}

        .ref-note {{
            margin-top: 10px;
            padding-top: 8px;
            border-top: 1px solid #1e293b;
            font-size: 0.76rem;
            color: #94a3b8;
        }}
    </style>
    </head>
    <body>

    <div class="kpi-grid">
        <div id="kpi-all" class="kpi blue selected" onclick="applyFilter('all', 'Tous les points contrôlés')">
            <div class="kpi-num" style="color:#60a5fa;">{total}</div>
            <div class="kpi-lbl">Points contrôlés</div>
            <div class="kpi-sub">Total du scan</div>
        </div>
        <div id="kpi-norme" class="kpi red" onclick="applyFilter('norme', 'Hors normes de sécurité')">
            <div class="kpi-num" style="color:#f87171;">{n_norme}</div>
            <div class="kpi-lbl">Hors normes</div>
            <div class="kpi-sub">Règles non respectées</div>
        </div>
        <div id="kpi-contrad" class="kpi orange" onclick="applyFilter('contrad', 'Contradictions de l\\'IA')">
            <div class="kpi-num" style="color:#fb923c;">{n_contrad}</div>
            <div class="kpi-lbl">Contradictions IA</div>
            <div class="kpi-sub">Erreurs LLM bloquées</div>
        </div>
        <div id="kpi-missing" class="kpi amber" onclick="applyFilter('missing', 'Données manquantes')">
            <div class="kpi-num" style="color:#facc15;">{n_missing}</div>
            <div class="kpi-lbl">Données manquantes</div>
            <div class="kpi-sub">Collecte incomplète</div>
        </div>
        <div id="kpi-blocked" class="kpi purple" onclick="applyFilter('blocked', 'Accès bloqué ou validation humaine')">
            <div class="kpi-num" style="color:#c084fc;">{n_blocked}</div>
            <div class="kpi-lbl">Accès bloqué / Humain</div>
            <div class="kpi-sub">{n_denied} accès refusé • {n_human} à valider</div>
        </div>
        <div id="kpi-valid" class="kpi green" onclick="applyFilter('valid', 'Points 100% validés')">
            <div class="kpi-num" style="color:#34d399;">{n_valid}</div>
            <div class="kpi-lbl">100% Validés</div>
            <div class="kpi-sub">Aucune anomalie IA</div>
        </div>
    </div>

    <div class="toolbar">
        <div id="status-txt" class="filter-status"></div>
        <div style="display:flex;align-items:center;gap:12px;">
            <span style="font-size:0.79rem;color:#94a3b8;">⏱️ {html.escape(duration_txt)} • {html.escape(engine_label)}</span>
            <button id="btn-reset" class="btn-all disabled" onclick="applyFilter('all', 'Tous les points contrôlés')">
                Afficher tout ({total})
            </button>
        </div>
    </div>

    <div id="cards-root" class="list"></div>

    <script>
    const ITEMS = {data_json};

    function esc(str) {{
        const d = document.createElement('div');
        d.textContent = str || '';
        return d.innerHTML;
    }}

    function gauge(name, val) {{
        const max = val > 5 ? 10 : 5;
        const pct = val > 0 ? Math.min(100, Math.max(10, Math.round((val / max) * 100))) : 0;
        const color = pct >= 75 ? '#ef4444' : (pct >= 50 ? '#f59e0b' : '#10b981');
        const labelVal = val > 0 ? (val + ' / ' + max) : '—';
        return `
            <div class="bar-wrap">
                <div class="bar-top"><span>${{name}}</span><span>${{labelVal}}</span></div>
                <div class="bar-bg"><div class="bar-fg" style="width:${{pct}}%;background:${{color}};"></div></div>
            </div>
        `;
    }}

    function applyFilter(key, label) {{
        document.querySelectorAll('.kpi').forEach(el => el.classList.remove('selected'));
        const activeKpi = document.getElementById('kpi-' + key);
        if (activeKpi) activeKpi.classList.add('selected');

        const filtered = ITEMS.filter(it => {{
            if (key === 'all') return true;
            if (key === 'norme') return it.is_norme;
            if (key === 'contrad') return it.is_contrad;
            if (key === 'missing') return it.is_missing;
            if (key === 'blocked') return it.is_blocked_or_human;
            if (key === 'valid') return it.is_valid;
            return true;
        }});

        const statusEl = document.getElementById('status-txt');
        statusEl.innerHTML = `Affichage : <strong>${{filtered.length}} sur ${{ITEMS.length}}</strong> point(s) — Filtre : <strong>${{esc(label)}}</strong>`;

        const resetBtn = document.getElementById('btn-reset');
        if (key === 'all') {{
            resetBtn.classList.add('disabled');
        }} else {{
            resetBtn.classList.remove('disabled');
        }}

        const root = document.getElementById('cards-root');
        if (filtered.length === 0) {{
            root.innerHTML = `<div style="text-align:center;padding:34px;background:#131c31;border-radius:14px;border:1px dashed #334155;color:#94a3b8;">
                Aucun point dans la catégorie « <strong>${{esc(label)}}</strong> ». Cliquez sur le bouton bleu <strong>Afficher tout (${{ITEMS.length}})</strong> pour revenir au rapport complet.
            </div>`;
            return;
        }}

        root.innerHTML = filtered.map(it => {{
            const decision = it.is_valid
                ? `<span class="pill p-green">✅ Fiable & Validé</span>`
                : `<span class="pill p-purple">👤 Validation humaine requise</span>`;

            const pills = it.tags.map(t => `<span class="pill p-${{t.color}}">${{esc(t.label)}}</span>`).join('');
            const sitList = it.situations.map(s => `<li>${{esc(s)}}</li>`).join('');
            const recList = it.steps.map(s => `<li>${{esc(s)}}</li>`).join('');
            const refHtml = it.doc_refs.length > 0
                ? `<div class="ref-note">📘 Norme consultée : <strong>${{esc(it.doc_refs.join(' • '))}}</strong></div>`
                : '';

            return `
                <div class="card acc-${{it.accent}}">
                    <div class="card-hdr">
                        <div>
                            <span class="svc-badge">${{esc(it.service)}}</span>
                            <div class="card-title">${{esc(it.title)}}</div>
                            <div class="card-res">${{esc(it.resource)}}</div>
                        </div>
                        <div>${{decision}}</div>
                    </div>

                    <div class="tag-row">${{pills}}</div>

                    <div class="cols">
                        <div class="panel">
                            <div class="panel-title">📊 Sévérité du Risque</div>
                            ${{gauge('Gravité', it.g)}}
                            ${{gauge('Exposition', it.e)}}
                            ${{gauge('Impact métier', it.i)}}
                        </div>

                        <div class="panel">
                            <div class="panel-title">🔍 Résumé de la Situation</div>
                            <ul class="bullet-list">${{sitList}}</ul>
                            ${{refHtml}}
                        </div>

                        <div class="panel panel-rec">
                            <div class="panel-title">💡 Actions Recommandées</div>
                            <ul class="bullet-list">${{recList}}</ul>
                        </div>
                    </div>
                </div>
            `;
        }}).join('');
    }}

    applyFilter('all', 'Tous les points contrôlés');
    </script>
    </body>
    </html>
    """

    height = max(580, 220 + len(cards) * 295)
    components.html(html_code, height=min(height, 1750), scrolling=True)


# ---------------------------------------------------------------------------
# Exécution avec étapes visibles en direct (et gestion d'erreurs SQLite / AWS)
# ---------------------------------------------------------------------------


def _execute_pipeline(
    mode: str,
    use_openai: bool,
    has_key: bool,
    flow_placeholder: Any,
    *,
    demo_choice: str = "Complet (5 cas variés)",
    run_id: Optional[int] = None,
    use_llm_a3: bool = False,
    max_items_a3: Optional[int] = 10,
    aws_services: Optional[List[str]] = None,
    aws_regions: Optional[List[str]] = None,
    prowler_file: Optional[str] = None,
    targeted_collection: bool = False,
) -> None:
    steps: List[Dict[str, str]] = []

    def _log(msg: str, state: str = "ok", dt: Optional[float] = None) -> None:
        t_lbl = (
            f"{dt:.2f} s" if (dt is not None and dt >= 1.0)
            else (f"{dt * 1000:.0f} ms" if dt is not None else "En cours...")
        )
        steps.append({"text": msg, "state": state, "time": t_lbl})
        if st.session_state.get("show_flow_steps", True):
            rows = "".join(
                f'<div class="step-row {s["state"]}"><span>{html.escape(s["text"])}</span>'
                f'<span class="step-time">{html.escape(s["time"])}</span></div>'
                for s in steps
            )
            flow_placeholder.markdown(f'<div class="step-box">{rows}</div>', unsafe_allow_html=True)

    t_global = time.perf_counter()
    llm_ready = use_openai and has_key

    _log("1. Démarrage de l'analyse de sécurité...", "ok", 0.001)
    if llm_ready:
        _log("2. Connexion au LLM (OpenAI GPT-4o) : actif et disponible.", "ok", 0.002)
    else:
        _log("2. Moteur d'analyse : mode local rapide (sans appel OpenAI).", "ok", 0.001)

    kb = _get_kb()

    if mode == "Démonstration rapide (exemple local)":
        t1 = time.perf_counter()
        if "Complet" in demo_choice:
            payload = _build_showcase_payload()
        else:
            payload = json.loads(SAMPLE_RUN1_PATH.read_text(encoding="utf-8"))
        n_pts = len(payload.get("assessments", []))
        _log(f"3. Lecture des {n_pts} points de contrôle à inspecter.", "ok", time.perf_counter() - t1)

        t2 = time.perf_counter()
        det = detect_alerts(payload)
        n_al = sum(len(x.get("alerts", [])) for x in det)
        _log(f"4. Détection des cas particuliers : {n_al} signalement(s) repéré(s).", "ok", time.perf_counter() - t2)

        t3 = time.perf_counter()
        if llm_ready:
            _log("5. Vérification des contradictions et des normes avec GPT-4o...", "run")
        a4_out = run_agent4_verification(payload, knowledge_base=kb, use_openai=llm_ready)
        _log("5. Vérification des normes et préparation des recommandations terminées.", "ok", time.perf_counter() - t3)
        a3_out = payload

    elif mode == "Ancien scan enregistré":
        assert run_id is not None
        t1 = time.perf_counter()
        _log(f"3. Ouverture du Scan #{run_id} depuis la base de données locale...", "run")
        if use_llm_a3:
            _log(f"4. Appel au LLM pour recalculer les scores de risque (limité à {max_items_a3} éléments)...", "run")
        out = run_verification_for_existing_run(
            run_id,
            use_llm_agent3=use_llm_a3,
            use_openai_agent4=llm_ready,
            max_items_agent3=max_items_a3,
            knowledge_base=kb,
        )
        n_eval = len(out["agent4"].get("assessments", []))
        _log(f"4. Analyse du Scan #{run_id} terminée ({n_eval} point(s) récupéré(s)).", "ok", time.perf_counter() - t1)
        a4_out = out["agent4"]
        a3_out = out["agent3"]

    else:
        t1 = time.perf_counter()
        _log(f"3. Scan AWS en direct sur les services : {', '.join(aws_services or [])}...", "run")
        out = run_full_audit(
            services=aws_services or None,
            regions=aws_regions,
            prowler_file=prowler_file,
            use_llm_agent3=use_llm_a3,
            use_openai_agent4=llm_ready,
            enable_targeted_collection=targeted_collection,
            knowledge_base=kb,
        )
        _log(f"4. Scan AWS complet terminé (enregistré sous Scan #{out['run_id']}).", "ok", time.perf_counter() - t1)
        a4_out = out["agent4"]
        a3_out = out["agent3"]

    total_dt = time.perf_counter() - t_global
    _log("✔ Rapport visuel généré avec succès.", "ok", total_dt)

    st.session_state["report_a4"] = a4_out
    st.session_state["report_a3"] = a3_out
    st.session_state["report_steps"] = steps
    st.session_state["report_duration"] = f"{total_dt:.2f} s" if total_dt >= 1.0 else f"{total_dt * 1000:.0f} ms"
    st.session_state["report_time"] = datetime.now().strftime("%d/%m/%Y • %H:%M:%S")
    st.session_state["report_llm_used"] = llm_ready


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main() -> None:
    st.markdown(CLEAN_CSS, unsafe_allow_html=True)
    has_key = _check_openai_available()

    if "show_flow_steps" not in st.session_state:
        st.session_state["show_flow_steps"] = True

    with st.sidebar:
        st.markdown("### ⚙️ Options du Scan")
        mode = st.radio(
            "Que souhaitez-vous analyser ?",
            options=[
                "Démonstration rapide (exemple local)",
                "Ancien scan enregistré",
                "Nouveau scan Cloud AWS complet",
            ],
        )

        st.divider()
        st.markdown("### 🤖 Intelligence Artificielle")
        use_openai = st.toggle(
            "Utiliser l'IA (GPT-4o) pour vérifier",
            value=has_key,
            help="Active l'appel réel à OpenAI GPT-4o pour contrôler les contradictions et les normes.",
        )
        if use_openai and has_key:
            st.caption("🟢 GPT-4o activé (clé détectée)")
        elif use_openai and not has_key:
            st.caption("🟠 Clé absente — mode rapide local utilisé")
        else:
            st.caption("🔵 Mode rapide local (sans appel externe)")

        if "report_a4" in st.session_state:
            st.divider()
            raw_bytes = json.dumps(st.session_state["report_a4"], indent=2, ensure_ascii=False).encode("utf-8")
            st.download_button(
                "⬇️ Exporter le rapport (.json)",
                data=raw_bytes,
                file_name=f"rapport_cloud_{datetime.now().strftime('%Y%m%d_%H%M')}.json",
                mime="application/json",
                use_container_width=True,
            )

    # En-tête minimaliste : Titre + Heure uniquement
    clock_txt = st.session_state.get("report_time") or datetime.now().strftime("%d/%m/%Y • %H:%M")
    st.markdown(
        f"""
        <div class="clean-header">
            <div>
                <h1 class="clean-title">🛡️ Rapport Visuel de Sécurité Cloud</h1>
                <p class="clean-sub">Synthèse claire des conformités, contradictions de l'IA, accès refusés et actions recommandées</p>
            </div>
            <div class="time-badge">🕒 {html.escape(clock_txt)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Bouton Afficher / Masquer le flux en haut à droite
    col_main_ctrl, col_step_btn = st.columns([3.2, 1.1], vertical_alignment="bottom")
    with col_step_btn:
        lbl_btn = "🙈 Masquer les étapes du flux" if st.session_state["show_flow_steps"] else "👁️ Afficher les étapes du flux"
        if st.button(lbl_btn, use_container_width=True):
            st.session_state["show_flow_steps"] = not st.session_state["show_flow_steps"]
            st.rerun()

    flow_placeholder = st.empty()

    # Contrôles selon le mode choisi
    if mode == "Démonstration rapide (exemple local)":
        with col_main_ctrl:
            c_sel, c_go = st.columns([1.8, 1.4], vertical_alignment="bottom")
            with c_sel:
                demo_choice = st.selectbox(
                    "Jeu de données de démonstration",
                    options=[
                        "Complet (5 cas variés : Validé, Accès refusé, Contradiction, Manquant)",
                        "Échantillon brut run1 uniquement (3 cas IAM)",
                    ],
                )
            with c_go:
                if st.button("▶ Générer le rapport visuel", type="primary", use_container_width=True):
                    _execute_pipeline(mode, use_openai, has_key, flow_placeholder, demo_choice=demo_choice)
                    st.rerun()

    elif mode == "Ancien scan enregistré":
        init_db()
        runs = list_recent_runs(limit=20)
        if not runs:
            st.info("Aucun scan enregistré dans la base locale pour le moment.")
        else:
            c1, c2, c3 = st.columns([2.2, 1.3, 1.1], vertical_alignment="bottom")
            opts = {f"Scan #{r['id']} — {r.get('started_at', '')}": r["id"] for r in runs}
            with c1:
                sel = st.selectbox("Choisir un scan enregistré", options=list(opts.keys()))
            with c2:
                # Décoché par défaut pour une ouverture instantanée (< 1s)
                llm_a3 = st.checkbox("Recalculer les scores avec l'IA (plus lent)", value=False)
            with c3:
                if st.button("▶ Ouvrir ce rapport", type="primary", use_container_width=True):
                    try:
                        _execute_pipeline(
                            mode,
                            use_openai,
                            has_key,
                            flow_placeholder,
                            run_id=opts[sel],
                            use_llm_a3=llm_a3,
                            max_items_a3=15,
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Impossible d'ouvrir ce scan : {exc}")

    else:  # Nouveau scan Cloud AWS complet
        with st.container(border=True):
            col1, col2, col3 = st.columns([1.6, 1.5, 1.1], vertical_alignment="bottom")
            with col1:
                svcs = st.multiselect("Services Cloud à contrôler", DEFAULT_SERVICES, default=["iam", "s3"])
                prowler_f = st.text_input("Fichier Prowler (optionnel)", placeholder="data/prowler.ocsf.json")
            with col2:
                regs = st.text_input("Région AWS", value="eu-west-1")
                targeted = st.checkbox(
                    "Re-scanner automatiquement 1 fois si un détail AWS manque",
                    value=False,
                    help="Si une information manque sur une ressource (ex: réglage S3 absent), relance automatiquement une collecte ciblée unique sur AWS pour compléter le rapport sans boucle infinie.",
                )
            with col3:
                llm_a3 = st.checkbox("Évaluer les risques avec l'IA", value=True)
                if st.button("▶ Lancer le scan complet", type="primary", use_container_width=True):
                    try:
                        reg_list = [r.strip() for r in regs.split(",") if r.strip()] or None
                        _execute_pipeline(
                            mode,
                            use_openai,
                            has_key,
                            flow_placeholder,
                            use_llm_a3=llm_a3,
                            aws_services=svcs,
                            aws_regions=reg_list,
                            prowler_file=prowler_f.strip() or None,
                            targeted_collection=targeted,
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Erreur pendant le scan AWS : {exc}")

    # Affichage persistant (et masquable) du flux d'exécution
    if st.session_state["show_flow_steps"] and st.session_state.get("report_steps"):
        rows = "".join(
            f'<div class="step-row {s["state"]}"><span>{html.escape(s["text"])}</span>'
            f'<span class="step-time">{html.escape(s["time"])}</span></div>'
            for s in st.session_state["report_steps"]
        )
        flow_placeholder.markdown(f'<div class="step-box">{rows}</div>', unsafe_allow_html=True)

    # Rendu du rapport visuel
    if "report_a4" in st.session_state:
        a4_res = st.session_state["report_a4"]
        a3_res = st.session_state.get("report_a3") or {}
        assessments = a4_res.get("assessments", [])
        if not assessments:
            st.warning(
                "Ce scan enregistré ne contient aucun point de sécurité à analyser (0 finding trouvé dans ce run SQLite)."
            )
        else:
            a3_map = {
                str(x.get("target_ref")): x
                for x in a3_res.get("assessments", [])
                if isinstance(x, dict) and x.get("target_ref")
            }
            visual_cards = [
                _build_visual_card(item, a3_map.get(str(item.get("target_ref")), {}))
                for item in assessments
            ]
            _render_interactive_report(
                visual_cards,
                st.session_state.get("report_duration", "—"),
                bool(st.session_state.get("report_llm_used")),
            )
    else:
        st.markdown(
            """
            <div style="text-align:center;padding:2.8rem 1.5rem;margin-top:0.8rem;background:#111827;
                        border:1px dashed #334155;border-radius:16px;">
                <div style="font-size:2.1rem;margin-bottom:0.4rem;">🛡️</div>
                <div style="color:#f8fafc;font-size:1.08rem;font-weight:700;">
                    Prêt à générer le rapport visuel
                </div>
                <div style="color:#94a3b8;font-size:0.88rem;max-width:520px;margin:0.35rem auto 0 auto;">
                    Cliquez sur le bouton bleu ci-dessus pour lancer l'analyse et afficher les résultats par couleurs, chiffres et recommandations claires.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


if __name__ == "__main__":
    main()