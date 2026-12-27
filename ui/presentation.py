"""Construction non destructive des vues métier pour l'interface Streamlit.

Transforme les sorties brutes des agents 2, 3 et 4 (et les recommandations
SQLite éventuelles) en sections lisibles suivant le parcours :

1. Identification du problème
2. Interprétation du problème (sans jamais confirmer un constat non vérifié)
3. Solutions réellement recommandées par le LLM (sans jamais en inventer)
4. Informations techniques complémentaires (pour les experts)

Ce module ne modifie jamais les objets d'entrée, ne réalise aucun appel réseau
ou LLM, et conserve intégralement les sorties originales des agents.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

# Signification pédagogique des niveaux de risque produits par l'Agent 3
RISK_LEVEL_INFO: Dict[str, Tuple[str, str, str]] = {
    "CRITICAL": (
        "Critique",
        "risk-critical",
        "Priorité immédiate : une faiblesse grave ou une exposition majeure pourrait compromettre le compte ou ses données.",
    ),
    "HIGH": (
        "Élevé",
        "risk-high",
        "À traiter rapidement : ce constat mérite une vérification prioritaire et une correction planifiée.",
    ),
    "MEDIUM": (
        "Modéré",
        "risk-medium",
        "À planifier : écart de sécurité pouvant contribuer à un incident s'il est combiné à d'autres faiblesses.",
    ),
    "LOW": (
        "Faible",
        "risk-low",
        "Amélioration recommandée : impact limité pris isolément, à corriger dans l'hygiène de sécurité.",
    ),
}

# Titres pédagogiques pour les règles courantes (ne fabrique aucun fait technique)
READABLE_RULE_TITLES: Tuple[Tuple[str, str], ...] = (
    ("administrative_privileges", "Politique IAM accordant des privilèges administrateur complets"),
    ("minimum_length", "Longueur minimale insuffisante dans la politique de mot de passe IAM"),
    ("expires_passwords", "Absence d'expiration des mots de passe IAM sous 90 jours"),
    ("lowercase", "Absence d'exigence de lettre minuscule dans les mots de passe IAM"),
    ("uppercase", "Absence d'exigence de lettre majuscule dans les mots de passe IAM"),
    ("symbol", "Absence d'exigence de symbole dans les mots de passe IAM"),
    ("number", "Absence d'exigence de chiffre dans les mots de passe IAM"),
    ("reuse", "Historique de réutilisation des mots de passe IAM insuffisant"),
    ("mfa", "Authentification multifacteur (MFA) à vérifier sur IAM"),
    ("s3_bucket_public_access", "Exposition publique potentielle d'un bucket S3"),
    ("public_access", "Exposition publique potentielle d'un bucket S3"),
    ("kms_key_rotation", "Rotation automatique des clés de chiffrement KMS à vérifier"),
    ("kms_cmk_rotation", "Rotation automatique des clés de chiffrement KMS à vérifier"),
    ("cloudtrail", "Journalisation d'audit CloudTrail à vérifier"),
    ("security_group", "Règles de filtrage réseau (Security Group) à vérifier"),
)

# Alertes / statuts interdisant formellement de présenter un problème comme confirmé
_UNCONFIRMED_ALERT_TYPES = {
    "INSUFFICIENT_INFORMATION",
    "UNSUPPORTED_EVIDENCE",
    "CONTRADICTION",
    "CONTROL_MISINTERPRETATION",
}
_UNCONFIRMED_ALERT_STATUSES = {
    "PENDING_RAG",
    "PENDING_COLLECTION",
    "UNVERIFIABLE_TECHNICAL",
    "HUMAN_REVIEW_REQUIRED",
    "RAG_INCONCLUSIVE",
    "RAG_REFUTED",
}

_API_ERROR_MARKERS = re.compile(
    r"\b(?:api|openai|timeout|timed\s*out|rate\s*limit|429|500|502|503|connection|"
    r"network|http\s*error|unauthorized|401|clé\s+api\s+absente|erreur\s+api|json\s+invalide|"
    r"re[s]?ponse\s+openai\s+absente|exception|quota)\b",
    re.IGNORECASE,
)


def _clean_text(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    return ""


def _unique_texts(values: Sequence[Any]) -> List[str]:
    result: List[str] = []
    seen: set[str] = set()
    for raw in values:
        text = _clean_text(raw)
        if not text:
            continue
        key = re.sub(r"\s+", " ", text.casefold())
        if key not in seen:
            seen.add(key)
            result.append(text)
    return result


def _strip_score_prefix(justification: str) -> str:
    """Retire le préfixe mathématique 'G=..., E=..., I=... => Score=... ' pour la lecture simple."""
    cleaned = _clean_text(justification)
    if not cleaned:
        return ""
    stripped = re.sub(
        r"^G\s*=\s*[\d.,]+\s*,\s*E\s*=\s*[\d.,]+\s*,\s*I\s*=\s*[\d.,]+\s*=>.*?\([^)]+\)\.\s*",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    return stripped.strip()


# Noms lisibles des services AWS pour les filtres, graphiques et fiches
_SERVICE_LABELS: Dict[str, str] = {
    "iam": "IAM",
    "s3": "S3",
    "ec2": "EC2",
    "vpc": "EC2 / Réseau",
    "kms": "KMS",
    "cloudtrail": "CloudTrail",
    "lambda": "Lambda",
    "awslambda": "Lambda",
    "logs": "CloudWatch Logs",
    "cloudwatch": "CloudWatch Logs",
    "rds": "RDS",
    "dynamodb": "DynamoDB",
    "ecs": "ECS",
    "eks": "EKS",
    "sns": "SNS",
    "sqs": "SQS",
    "cloudfront": "CloudFront",
    "route53": "Route 53",
    "config": "AWS Config",
    "guardduty": "GuardDuty",
    "securityhub": "Security Hub",
    "secretsmanager": "Secrets Manager",
    "ssm": "Systems Manager",
}

_RISK_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}


def _infer_service_label(
    rule_id: str,
    resource_id: str,
    finding: Optional[Mapping[str, Any]] = None,
    drift: Optional[Mapping[str, Any]] = None,
) -> str:
    """Identifie le service AWS concerné à partir de l'ARN, de la règle ou du type de ressource."""
    if resource_id and resource_id.startswith("arn:"):
        parts = resource_id.split(":", 5)
        if len(parts) >= 3 and parts[2].strip():
            key = parts[2].strip().lower()
            return _SERVICE_LABELS.get(key, key.upper())

    for prefix_match in (
        (r"^(?:i|vol|sg|vpc|subnet|acl|rtb|eni|igw|nat|snap)-[0-9a-f]+$", "ec2"),
    ):
        if resource_id and re.match(prefix_match[0], resource_id, re.IGNORECASE):
            return _SERVICE_LABELS[prefix_match[1]]

    if rule_id:
        cleaned = re.sub(r"^(?:prowler[-_])?(?:aws[-_])?", "", rule_id.strip().lower())
        prefix = re.split(r"[-_]", cleaned)[0] if cleaned else ""
        if prefix in _SERVICE_LABELS:
            return _SERVICE_LABELS[prefix]

    for record in (finding, drift):
        if not isinstance(record, Mapping):
            continue
        res_type = str(
            record.get("resource_type")
            or (record.get("details") or {}).get("resource_type")
            or ""
        ).lower()
        for key, label in _SERVICE_LABELS.items():
            if f"::{key}::" in res_type or f"aws{key}" in res_type:
                return label

    return "Non précisé"


def _resolve_problem_type_label(target_type: str) -> str:
    if target_type == "DRIFT":
        return "Dérive de configuration"
    if target_type == "FINDING":
        return "Constat de sécurité"
    return "Élément d'audit"


def _format_resource_short(resource_id: str) -> str:
    """Extrait un libellé lisible à partir d'un ARN AWS tout en conservant l'identifiant complet ailleurs."""
    if not resource_id:
        return "Ressource non précisée"
    if resource_id.startswith("arn:"):
        parts = resource_id.split(":", 5)
        if len(parts) == 6 and parts[5]:
            return parts[5]
    return resource_id


def _humanize_rule_id(rule_id: str) -> str:
    if not rule_id:
        return "Évaluation de sécurité"
    cleaned = re.sub(r"^(?:prowler[-_])?(?:aws[-_])?", "", rule_id.strip(), flags=re.IGNORECASE)
    return cleaned.replace("_", " ").replace("-", " ").strip().capitalize()


def _resolve_title(item: Mapping[str, Any], rule_id: str, finding: Optional[Mapping[str, Any]]) -> str:
    target_type = str(item.get("target_type") or "").upper()
    if target_type == "DRIFT":
        resource_short = _format_resource_short(_clean_text((item.get("factors") or {}).get("resource_id")))
        return f"Dérive de configuration détectée ({resource_short})"

    lowered = rule_id.lower()
    for token, readable in READABLE_RULE_TITLES:
        if token in lowered:
            return readable

    if finding:
        f_title = _clean_text(finding.get("title"))
        if f_title:
            return f_title

    return _humanize_rule_id(rule_id)


def _extract_risk_info(item: Mapping[str, Any]) -> Dict[str, Any]:
    raw_level = str(item.get("level") or item.get("risk_level") or "").strip().upper()
    if raw_level in RISK_LEVEL_INFO:
        label, css_class, meaning = RISK_LEVEL_INFO[raw_level]
    else:
        label = raw_level or "Non évalué"
        css_class = "risk-unknown"
        meaning = "Niveau de risque non fourni par l'Agent 3 : interpréter avec prudence."
    return {
        "code": raw_level or "UNKNOWN",
        "label": label,
        "css_class": css_class,
        "meaning": meaning,
        "score": item.get("score"),
    }


def _extract_description(
    item: Mapping[str, Any],
    factors: Mapping[str, Any],
    proposal: Mapping[str, Any],
    finding: Optional[Mapping[str, Any]],
    drift: Optional[Mapping[str, Any]],
) -> str:
    """Construit une description simple à partir des seules données réellement disponibles."""
    if finding:
        details = finding.get("details") if isinstance(finding.get("details"), Mapping) else {}
        status_detail = _clean_text(details.get("status_detail"))
        if status_detail:
            return status_detail
        desc = _clean_text(details.get("description"))
        if desc:
            return desc
        f_title = _clean_text(finding.get("title"))
        if f_title:
            return f_title

    if drift:
        change_type = _clean_text(drift.get("change_type"))
        res_type = _clean_text(drift.get("resource_type"))
        if change_type:
            label = {
                "ADDED": "ajoutée",
                "REMOVED": "supprimée",
                "MODIFIED": "modifiée",
            }.get(change_type.upper(), change_type.lower())
            return f"Ressource {res_type or 'AWS'} {label} par rapport à la référence approuvée."

    summary = _clean_text(proposal.get("global_summary"))
    if summary and not summary.lower().startswith("évaluation de secours déterministe"):
        return summary

    stripped = _strip_score_prefix(_clean_text(item.get("justification")))
    if stripped and not stripped.lower().startswith("évaluation de secours déterministe"):
        return stripped

    control_ctx = factors.get("control_context") if isinstance(factors.get("control_context"), Mapping) else {}
    ctrl_detail = _clean_text(control_ctx.get("status_detail")) or _clean_text(control_ctx.get("description"))
    if ctrl_detail:
        return ctrl_detail

    if summary:
        return summary

    return "Aucune description détaillée n'a été fournie par les agents pour cet élément."


def _iam_notes(iam_risk: Any) -> List[str]:
    """Informations IAM utilisées et inconnues, pour le détail technique."""
    if not isinstance(iam_risk, Mapping):
        return []
    return [f"IAM : {text}" for text in iam_risk.get("reasons") or []] + [
        f"IAM inconnu : {text}" for text in iam_risk.get("unknown") or []]


def _build_conclusion(check: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Détermine prudemment ce que l'audit permet réellement de conclure."""
    if not isinstance(check, Mapping) or not check:
        return {
            "status_code": "UNVERIFIED",
            "label": "Non vérifié par l'Agent 4",
            "badge_class": "verdict-pending",
            "is_confirmed": False,
            "summary": (
                "Ce constat n'a pas encore été vérifié par l'Agent 4 : "
                "il ne doit pas être considéré comme définitivement confirmé."
            ),
        }

    assessment_status = str(check.get("assessment_status") or "").upper()
    alerts = [a for a in (check.get("alerts") or []) if isinstance(a, Mapping)]

    has_insufficient = any(a.get("alert_type") == "INSUFFICIENT_INFORMATION" for a in alerts)
    has_refuted = any(a.get("alert_status") == "RAG_REFUTED" for a in alerts)
    has_rag_inconclusive = any(a.get("alert_status") == "RAG_INCONCLUSIVE" for a in alerts)
    has_pending_collection = any(a.get("alert_status") == "PENDING_COLLECTION" for a in alerts)
    has_tech_blocker = any(a.get("alert_status") == "UNVERIFIABLE_TECHNICAL" for a in alerts)
    has_human_review = bool(check.get("requires_human_review")) or any(
        a.get("alert_status") == "HUMAN_REVIEW_REQUIRED" for a in alerts
    )
    has_any_blocking = any(
        a.get("alert_status") in _UNCONFIRMED_ALERT_STATUSES
        or (a.get("alert_type") in _UNCONFIRMED_ALERT_TYPES and a.get("alert_status") != "RAG_CONFIRMED")
        for a in alerts
    )

    if has_refuted:
        return {
            "status_code": "REFUTED_NEEDS_REVIEW",
            "label": "Non confirmé · affirmation réfutée à revoir",
            "badge_class": "verdict-inconclusive",
            "is_confirmed": False,
            "summary": (
                "L'Agent 4 a relevé une affirmation contredite par la documentation de référence. "
                "L'évaluation reste non concluante jusqu'à revue humaine et éventuelle réévaluation."
            ),
        }

    if has_tech_blocker or has_rag_inconclusive or has_human_review or assessment_status == "INCONCLUSIVE":
        details: List[str] = []
        if has_insufficient:
            details.append("informations techniques insuffisantes")
        if has_tech_blocker:
            details.append("blocage technique ou refus de permission")
        if has_rag_inconclusive:
            details.append("vérification documentaire non concluante")
        if has_human_review:
            details.append("revue humaine requise")
        detail_txt = f" ({', '.join(details)})" if details else ""
        return {
            "status_code": "INCONCLUSIVE",
            "label": "Non confirmé · informations insuffisantes ou non concluantes",
            "badge_class": "verdict-inconclusive",
            "is_confirmed": False,
            "summary": (
                f"Les données actuelles ne permettent pas de confirmer ce problème{detail_txt}. "
                "Ne le traitez pas comme une certitude tant que les éléments manquants ne sont pas vérifiés."
            ),
        }

    if has_pending_collection or assessment_status == "PENDING_VERIFICATION" or has_any_blocking:
        return {
            "status_code": "PENDING_VERIFICATION",
            "label": "Non confirmé · vérification en attente",
            "badge_class": "verdict-pending",
            "is_confirmed": False,
            "summary": (
                "Une vérification complémentaire (collecte ciblée Agent 1 ou contrôle documentaire RAG) "
                "est encore en attente. Ce constat ne peut pas encore être considéré comme confirmé."
            ),
        }

    if has_insufficient:
        return {
            "status_code": "INCONCLUSIVE",
            "label": "Non confirmé · informations insuffisantes",
            "badge_class": "verdict-inconclusive",
            "is_confirmed": False,
            "summary": (
                "Les informations techniques disponibles sont insuffisantes pour confirmer ce problème. "
                "Ne le traitez pas comme une certitude tant que les données manquantes ne sont pas collectées."
            ),
        }

    if assessment_status == "VALIDATED" and not alerts:
        return {
            "status_code": "VALIDATED",
            "label": "Aucune anomalie détectée par l'Agent 4",
            "badge_class": "verdict-validated",
            "is_confirmed": True,
            "summary": (
                "Aucune anomalie interne n'a été détectée par l'Agent 4 dans l'évaluation de l'Agent 3. "
                "Cette validation porte sur la cohérence de l'analyse, et ne remplace pas un contrôle en direct sur AWS."
            ),
        }

    if assessment_status == "VALIDATED":
        return {
            "status_code": "VALIDATED",
            "label": "Aucune anomalie restante (vérification documentaire cohérente)",
            "badge_class": "verdict-validated",
            "is_confirmed": True,
            "summary": (
                "Les vérifications déclenchées par l'Agent 4 sont confirmées sans blocage restant. "
                "Cette validation ne prouve pas l'état en direct des paramètres non collectés sur AWS."
            ),
        }

    return {
        "status_code": assessment_status or "UNKNOWN",
        "label": "Statut indéterminé",
        "badge_class": "verdict-pending",
        "is_confirmed": False,
        "summary": "Le statut retourné par l'Agent 4 ne permet pas de confirmer ce problème.",
    }


def _extract_missing_information(
    factors: Mapping[str, Any],
    check: Optional[Mapping[str, Any]],
) -> List[str]:
    missing: List[Any] = []
    if isinstance(factors.get("missing_data"), list):
        missing.extend(factors["missing_data"])
    if isinstance(factors.get("uncertainties"), list):
        missing.extend(factors["uncertainties"])
    if isinstance(check, Mapping):
        inc_reason = _clean_text(check.get("inconclusive_reason"))
        if inc_reason:
            missing.append(inc_reason)
        for alert in check.get("alerts") or []:
            if not isinstance(alert, Mapping):
                continue
            if isinstance(alert.get("missing_information"), list):
                for entry in alert["missing_information"]:
                    if isinstance(entry, str) and entry.strip():
                        missing.append(entry)
    return _unique_texts(missing)


def _normalize_single_llm_recommendation(
    raw: Any,
    *,
    source: str,
    approval_status: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Normalise une recommandation RÉELLEMENT émise par le LLM sans jamais inventer de champ."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        return {
            "title": "Solution proposée par le LLM",
            "solution": text,
            "why": "",
            "precautions": "",
            "consequences": "",
            "source": source,
            "approval_status": approval_status or "PROPOSED",
            "executed": False,
        }

    if isinstance(raw, Mapping):
        title = _clean_text(raw.get("title") or raw.get("titre") or raw.get("name"))
        solution = _clean_text(
            raw.get("solution")
            or raw.get("action")
            or raw.get("recommendation")
            or raw.get("description")
            or raw.get("explanation")
        )
        steps_raw = raw.get("remediation_steps") or raw.get("steps")
        steps: List[str] = []
        if isinstance(steps_raw, str) and steps_raw.strip():
            try:
                parsed = json.loads(steps_raw)
                if isinstance(parsed, list):
                    steps = _unique_texts(parsed)
                elif isinstance(parsed, str) and parsed.strip():
                    steps = [parsed.strip()]
            except (json.JSONDecodeError, TypeError, ValueError):
                steps = [steps_raw.strip()]
        elif isinstance(steps_raw, list):
            steps = _unique_texts(steps_raw)

        why = _clean_text(raw.get("why") or raw.get("rationale") or raw.get("reason") or raw.get("pourquoi"))
        precautions = _clean_text(
            raw.get("precautions") or raw.get("précautions") or raw.get("risks") or raw.get("warnings")
        )
        consequences = _clean_text(
            raw.get("consequences")
            or raw.get("conséquences")
            or raw.get("side_effects")
            or raw.get("impact")
            or raw.get("remediation_impact")
        )

        if not any([title, solution, steps]):
            return None

        return {
            "title": title or "Solution proposée par le LLM",
            "solution": solution,
            "steps": steps,
            "why": why,
            "precautions": precautions,
            "consequences": consequences,
            "source": source,
            "approval_status": approval_status or _clean_text(raw.get("approval_status")) or "PROPOSED",
            "executed": False,
        }

    return None


def _extract_fallback_reason(factors: Mapping[str, Any], proposal: Mapping[str, Any]) -> str:
    for entry in factors.get("uncertainties") or []:
        text = _clean_text(entry)
        if text.lower().startswith("raison du fallback"):
            return text.split(":", 1)[1].strip() if ":" in text else text
    for entry in proposal.get("uncertainties") or []:
        text = _clean_text(entry)
        if text.lower().startswith("raison du fallback"):
            return text.split(":", 1)[1].strip() if ":" in text else text
    summary = _clean_text(proposal.get("global_summary"))
    if summary.lower().startswith("évaluation de secours déterministe"):
        return summary.split(":", 1)[1].strip() if ":" in summary else summary
    return ""


def _extract_llm_recommendations(
    factors: Mapping[str, Any],
    proposal: Mapping[str, Any],
    db_recommendations: Optional[Sequence[Mapping[str, Any]]],
    finding: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Extrait exclusivement les recommandations réellement générées par le LLM."""
    mode = _clean_text(factors.get("mode")).lower()
    items: List[Dict[str, Any]] = []

    raw_list = proposal.get("recommendations")
    if isinstance(raw_list, list):
        for entry in raw_list:
            normalized = _normalize_single_llm_recommendation(entry, source="Agent 3 · LLM")
            if normalized:
                items.append(normalized)

    raw_single = proposal.get("recommendation")
    if raw_single is not None:
        normalized = _normalize_single_llm_recommendation(raw_single, source="Agent 3 · LLM")
        if normalized:
            items.append(normalized)

    # Une recommandation LLM archivée figure aussi dans les facteurs d'Agent 3.
    proposal_titles = {item["title"] for item in items}
    for db_rec in db_recommendations or []:
        if not isinstance(db_rec, Mapping):
            continue
        normalized = _normalize_single_llm_recommendation(
            db_rec,
            source="Archive SQLite · Recommandation enregistrée",
            approval_status=_clean_text(db_rec.get("approval_status")) or "PENDING",
        )
        if normalized and normalized["title"] not in proposal_titles:
            items.append(normalized)

    # Référence Prowler officielle (séparée des recommandations LLM)
    prowler_reference: Dict[str, Any] = {"text": "", "references": []}
    if isinstance(finding, Mapping):
        f_details = finding.get("details") if isinstance(finding.get("details"), Mapping) else {}
        prowler_reference = {
            "text": _clean_text(f_details.get("remediation")),
            "references": _unique_texts(f_details.get("remediation_references") or [])
            if isinstance(f_details.get("remediation_references"), list)
            else [],
        }

    if items:
        return {
            "status": "AVAILABLE",
            "status_label": "Disponibles",
            "unavailable_message": "",
            "fallback_reason": "",
            "items": items,
            "prowler_reference": prowler_reference,
        }

    # Aucune recommandation LLM réelle -> indiquer clairement pourquoi sans rien inventer
    fallback_reason = _extract_fallback_reason(factors, proposal)
    explicit_status = _clean_text(proposal.get("recommendations_status")).upper()
    if mode == "deterministic_fallback" or fallback_reason or explicit_status == "UNAVAILABLE_FALLBACK":
        if fallback_reason and _API_ERROR_MARKERS.search(fallback_reason):
            status = "UNAVAILABLE_API_ERROR"
            status_label = "Échec API LLM"
            msg = (
                "Recommandations LLM indisponibles suite à une erreur ou indisponibilité de l'API "
                f"({fallback_reason}). Aucune recommandation n'a été inventée."
            )
        else:
            status = "UNAVAILABLE_FALLBACK"
            status_label = "Fallback déterministe"
            reason_suffix = f" ({fallback_reason})" if fallback_reason else ""
            msg = (
                "Recommandations LLM indisponibles : cette évaluation a été calculée en mode de "
                f"secours déterministe{reason_suffix}. Aucune recommandation n'a été inventée."
            )
    elif mode == "hybrid_llm" or explicit_status == "UNAVAILABLE_NOT_GENERATED":
        status = "UNAVAILABLE_NOT_GENERATED"
        status_label = "Non générée par le LLM"
        msg = (
            "Le LLM a produit l'évaluation G/E/I et le résumé, mais n'a pas fourni de "
            "recommandations de remédiation structurées pour cet élément. "
            "Aucune recommandation n'a été inventée."
        )
    else:
        status = "UNAVAILABLE_UNKNOWN"
        status_label = "Indisponible"
        msg = (
            "Aucune recommandation du LLM n'est disponible dans les résultats de cet audit. "
            "Aucune recommandation n'a été inventée."
        )

    return {
        "status": status,
        "status_label": status_label,
        "unavailable_message": msg,
        "fallback_reason": fallback_reason,
        "items": [],
        "prowler_reference": prowler_reference,
    }


def _extract_evidences_by_axis(proposal: Mapping[str, Any]) -> Dict[str, List[str]]:
    result: Dict[str, List[str]] = {}
    for axis in ("G", "E", "I"):
        block = proposal.get(axis)
        if isinstance(block, Mapping) and isinstance(block.get("evidences"), list):
            result[axis] = _unique_texts(block["evidences"])
        else:
            result[axis] = []
    return result


def build_problem_view(
    item: Mapping[str, Any],
    *,
    check: Optional[Mapping[str, Any]] = None,
    finding: Optional[Mapping[str, Any]] = None,
    drift: Optional[Mapping[str, Any]] = None,
    db_recommendations: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Assemble la vue pédagogique complète en 4 sections sans altérer les données sources."""
    factors = item.get("factors") if isinstance(item.get("factors"), Mapping) else {}
    proposal = factors.get("llm_proposal") if isinstance(factors.get("llm_proposal"), Mapping) else {}
    rule_id = _clean_text(factors.get("rule_id") or item.get("rule_id"))
    resource_id = _clean_text(factors.get("resource_id") or item.get("resource_id"))
    mode = _clean_text(factors.get("mode")) or "non précisé"
    is_fallback = mode == "deterministic_fallback"

    g_block = proposal.get("G") if isinstance(proposal.get("G"), Mapping) else {}
    i_block = proposal.get("I") if isinstance(proposal.get("I"), Mapping) else {}
    f_details = (
        finding.get("details")
        if isinstance(finding, Mapping) and isinstance(finding.get("details"), Mapping)
        else {}
    )

    why_important = (
        _clean_text(g_block.get("justification"))
        or _clean_text(f_details.get("description"))
        or "Explication détaillée non fournie par l'évaluation."
    )
    why_origin = (
        "Mode de secours déterministe"
        if is_fallback and _clean_text(g_block.get("justification"))
        else "Analyse LLM (Agent 3)"
        if _clean_text(g_block.get("justification"))
        else "Description Prowler (Agent 2)"
        if _clean_text(f_details.get("description"))
        else "Non disponible"
    )

    consequences = (
        _clean_text(i_block.get("justification"))
        or _clean_text(f_details.get("risk_details"))
        or "Conséquences potentielles non détaillées dans les résultats actuels."
    )
    consequences_origin = (
        "Estimation provisoire (fallback déterministe)"
        if is_fallback and _clean_text(i_block.get("justification"))
        else "Analyse LLM (Agent 3)"
        if _clean_text(i_block.get("justification"))
        else "Détails de risque Prowler (Agent 2)"
        if _clean_text(f_details.get("risk_details"))
        else "Non disponible"
    )

    conclusion = _build_conclusion(check)
    missing_information = _extract_missing_information(factors, check)
    llm_recommendations = _extract_llm_recommendations(
        factors=factors,
        proposal=proposal,
        db_recommendations=db_recommendations,
        finding=finding,
    )

    target_type = _clean_text(item.get("target_type")).upper() or "FINDING"
    service_label = _infer_service_label(rule_id, resource_id, finding, drift)
    problem_type_label = _resolve_problem_type_label(target_type)
    description = _extract_description(item, factors, proposal, finding, drift)

    return {
        "identification": {
            "target_ref": _clean_text(item.get("target_ref")) or "cible-inconnue",
            "target_type": target_type,
            "problem_type_label": problem_type_label,
            "service": service_label,
            "title": _resolve_title(item, rule_id, finding),
            "description": description,
            "resource_id": resource_id,
            "resource_short": _format_resource_short(resource_id),
            "risk": _extract_risk_info(item),
        },
        "interpretation": {
            "what_happened": description,
            "why_important": why_important,
            "why_origin": why_origin,
            "potential_consequences": consequences,
            "consequences_origin": consequences_origin,
            "conclusion": conclusion,
            "missing_information": missing_information,
        },
        "llm_recommendations": llm_recommendations,
        "technical": {
            "rule_id": rule_id,
            "resource_id": resource_id,
            "mode": mode,
            "score": item.get("score"),
            "axes": [
                factors.get(key, item.get("score_" + key.lower()))
                for key in ("G", "E", "I")
            ],
            "r_value": factors.get("R"),
            "formula": _clean_text(factors.get("formula")),
            "justification": _clean_text(item.get("justification")),
            "validation_notes": _unique_texts(
                (factors["validation_notes"] if isinstance(factors.get("validation_notes"), list) else [])
                + _iam_notes(factors.get("iam_risk"))
            ),
            "contradictions": _unique_texts(factors.get("contradictions") or [])
            if isinstance(factors.get("contradictions"), list)
            else [],
            "uncertainties": _unique_texts(factors.get("uncertainties") or [])
            if isinstance(factors.get("uncertainties"), list)
            else [],
            "evidences_by_axis": _extract_evidences_by_axis(proposal),
            "alerts": list(check.get("alerts") or []) if isinstance(check, Mapping) else [],
            "raw_factors": factors,
            "raw_check": check or {},
        },
    }


def index_agent2_context(
    agent2: Optional[Mapping[str, Any]],
) -> Tuple[Dict[str, Mapping[str, Any]], Dict[str, Mapping[str, Any]]]:
    """Indexe les findings et drifts d'Agent 2 par 'finding:<id>' et 'drift:<id>'."""
    findings_map: Dict[str, Mapping[str, Any]] = {}
    drifts_map: Dict[str, Mapping[str, Any]] = {}
    if not isinstance(agent2, Mapping):
        return findings_map, drifts_map

    sec = agent2.get("security_analysis")
    if isinstance(sec, Mapping):
        for f in sec.get("findings") or []:
            if isinstance(f, Mapping) and f.get("id") is not None:
                findings_map[f"finding:{f['id']}"] = f

    drift_sec = agent2.get("drift_analysis")
    if isinstance(drift_sec, Mapping):
        for d in drift_sec.get("drifts") or []:
            if isinstance(d, Mapping) and d.get("id") is not None:
                drifts_map[f"drift:{d['id']}"] = d

    return findings_map, drifts_map


def index_recommendations_by_target(
    recommendations: Optional[Sequence[Mapping[str, Any]]],
) -> Dict[str, List[Mapping[str, Any]]]:
    """Regroupe les recommandations archivées par target_ref."""
    grouped: Dict[str, List[Mapping[str, Any]]] = {}
    if not recommendations:
        return grouped
    for rec in recommendations:
        if not isinstance(rec, Mapping):
            continue
        target = _clean_text(rec.get("target_ref"))
        if not target:
            continue
        grouped.setdefault(target, []).append(rec)
    return grouped


def build_audit_overview(
    data: Mapping[str, Any],
    items: Sequence[Mapping[str, Any]],
    checks: Sequence[Mapping[str, Any]],
    *,
    agent2: Optional[Mapping[str, Any]] = None,
    recommendations: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Construit la synthèse exécutive complète partagée par les 3 onglets."""
    checks_map = {
        str(c.get("target_ref")): c
        for c in checks
        if isinstance(c, Mapping) and c.get("target_ref") is not None
    }
    findings_map, drifts_map = index_agent2_context(agent2)
    recs_map = index_recommendations_by_target(recommendations)

    views: List[Dict[str, Any]] = []
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    service_counts: Dict[str, int] = {}
    type_counts: Dict[str, int] = {}
    verification_counts = {
        "confirmed": 0,
        "needs_verification": 0,
        "inconclusive": 0,
        "refuted": 0,
        "unverified": 0,
    }
    llm_by_status: Dict[str, int] = {}
    llm_available = 0
    llm_unavailable = 0

    for item in items:
        if not isinstance(item, Mapping):
            continue
        ref = _clean_text(item.get("target_ref"))
        view = build_problem_view(
            item,
            check=checks_map.get(ref),
            finding=findings_map.get(ref),
            drift=drifts_map.get(ref),
            db_recommendations=recs_map.get(ref),
        )
        views.append(view)

        ident = view["identification"]
        r_code = ident["risk"]["code"]
        risk_counts[r_code if r_code in risk_counts else "UNKNOWN"] += 1

        svc = ident["service"]
        service_counts[svc] = service_counts.get(svc, 0) + 1

        ptype = ident["problem_type_label"]
        type_counts[ptype] = type_counts.get(ptype, 0) + 1

        st = view["interpretation"]["conclusion"]["status_code"]
        if st == "VALIDATED":
            verification_counts["confirmed"] += 1
        elif st == "PENDING_VERIFICATION":
            verification_counts["needs_verification"] += 1
        elif st == "REFUTED_NEEDS_REVIEW":
            verification_counts["refuted"] += 1
            verification_counts["needs_verification"] += 1
        elif st == "INCONCLUSIVE":
            verification_counts["inconclusive"] += 1
        else:
            verification_counts["unverified"] += 1

        rec_status = view["llm_recommendations"]["status"]
        llm_by_status[rec_status] = llm_by_status.get(rec_status, 0) + 1
        if rec_status == "AVAILABLE":
            llm_available += 1
        else:
            llm_unavailable += 1

    # Nombre total de ressources AWS analysées (si Agent 1 présent)
    agent1 = data.get("agent1") if isinstance(data.get("agent1"), Mapping) else None
    resources_analyzed: Optional[int] = None
    scan_status: Optional[str] = None
    collection_errors_count = 0
    if agent1 is not None:
        raw_res = agent1.get("resources")
        if isinstance(raw_res, list):
            resources_analyzed = len(raw_res)
        scan_meta = agent1.get("scan_metadata")
        if isinstance(scan_meta, Mapping):
            scan_status = _clean_text(scan_meta.get("status")) or None
        raw_errs = agent1.get("errors")
        if isinstance(raw_errs, list):
            collection_errors_count = len(raw_errs)

    # Problèmes prioritaires (critiques/élevés puis score décroissant)
    sorted_views = sorted(
        views,
        key=lambda v: (
            _RISK_ORDER.get(v["identification"]["risk"]["code"], 4),
            -(
                float(v["identification"]["risk"]["score"])
                if isinstance(v["identification"]["risk"]["score"], (int, float))
                else -1.0
            ),
            v["identification"]["target_ref"],
        ),
    )
    priority_problems = sorted_views[:5]

    # Synthèse générale en langage clair dérivée uniquement des résultats réels
    total = len(views)
    bullets: List[str] = []
    if total == 0:
        headline = "Aucun problème n'a été remonté dans les résultats disponibles."
    else:
        urgent = risk_counts["CRITICAL"] + risk_counts["HIGH"]
        headline = (
            f"{total} problème(s) détecté(s) dont {risk_counts['CRITICAL']} critique(s) "
            f"et {risk_counts['HIGH']} élevé(s) ({urgent} prioritaire(s))."
        )
        top_services = sorted(service_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
        if top_services:
            svc_txt = ", ".join(f"{name} ({cnt})" for name, cnt in top_services)
            bullets.append(f"Services AWS les plus concernés : {svc_txt}.")

        if priority_problems:
            lead = priority_problems[0]["identification"]
            bullets.append(
                f"Point majeur à examiner en premier : « {lead['title']} » "
                f"(niveau {lead['risk']['label'].lower()}, service {lead['service']})."
            )

        attention_parts: List[str] = []
        if verification_counts["inconclusive"]:
            attention_parts.append(f"{verification_counts['inconclusive']} non concluant(s)")
        if verification_counts["needs_verification"]:
            attention_parts.append(f"{verification_counts['needs_verification']} nécessitant une vérification")
        if verification_counts["confirmed"]:
            attention_parts.append(f"{verification_counts['confirmed']} évaluation(s) sans anomalie détectée")
        if attention_parts:
            bullets.append("État de vérification : " + ", ".join(attention_parts) + ".")

        if llm_available:
            bullets.append(
                f"Solutions du LLM disponibles pour {llm_available} problème(s) sur {total} "
                "(propositions à valider avant exécution)."
            )
        else:
            bullets.append(
                "Aucune recommandation du LLM n'est disponible pour cet audit "
                "(voir l'onglet « Recommandations IA » pour le motif exact)."
            )

    limits: List[str] = []
    if scan_status and scan_status != "COMPLETED":
        limits.append(
            f"La collecte AWS s'est terminée avec le statut « {scan_status} » : certaines ressources peuvent être absentes."
        )
    if collection_errors_count:
        limits.append(
            f"{collection_errors_count} erreur(s) ou refus de permission ont été enregistrés lors de la collecte."
        )
    if agent1 is None:
        limits.append("Aucun inventaire AWS détaillé (Agent 1) n'est joint à ce rapport.")
    if "agent4" not in data:
        limits.append("Les vérifications de l'Agent 4 ne sont pas présentes pour ce rapport : aucun problème ne doit être considéré comme confirmé.")
    elif verification_counts["inconclusive"] or verification_counts["refuted"]:
        limits.append(
            "Certaines vérifications restent non concluantes ou à revoir : une validation humaine est recommandée avant toute remédiation."
        )

    charts = {
        "by_risk": [
            ("Critique", risk_counts["CRITICAL"]),
            ("Élevé", risk_counts["HIGH"]),
            ("Modéré", risk_counts["MEDIUM"]),
            ("Faible", risk_counts["LOW"]),
            *(
                [("Non évalué", risk_counts["UNKNOWN"])]
                if risk_counts["UNKNOWN"]
                else []
            ),
        ],
        "by_service": sorted(service_counts.items(), key=lambda kv: (-kv[1], kv[0])),
        "by_verification": [
            ("Sans anomalie détectée", verification_counts["confirmed"]),
            ("À vérifier / en attente", verification_counts["needs_verification"]),
            ("Non concluante", verification_counts["inconclusive"]),
            ("Non vérifiée", verification_counts["unverified"]),
        ],
        "by_type": sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0])),
        "by_llm": [
            ("Disponibles", llm_available),
            ("Indisponibles", llm_unavailable),
        ],
    }

    return {
        "views": views,
        "summary": {
            "resources_analyzed": resources_analyzed,
            "total_problems": total,
            "risk_counts": risk_counts,
            "verification_counts": verification_counts,
            "llm_available": llm_available,
            "llm_unavailable": llm_unavailable,
            "llm_by_status": llm_by_status,
            "scan_status": scan_status,
            "collection_errors_count": collection_errors_count,
        },
        "charts": charts,
        "synthesis": {
            "headline": headline,
            "bullets": bullets,
            "limits": limits,
        },
        "priority_problems": priority_problems,
    }


if __name__ == "__main__":
    # Lancé seul avec Streamlit, ce module n'afficherait qu'une page blanche.
    import streamlit as st

    st.warning(
        "Ce fichier contient des fonctions internes et n'est pas une page. "
        "Lancez plutôt : streamlit run app.py"
    )
