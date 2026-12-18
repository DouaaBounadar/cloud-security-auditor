"""Module RAG de vérification documentaire pour l'Agent 4 (Agent de Vérification des Alertes).

Ce module vérifie exclusivement les affirmations techniques associées aux alertes
routées vers ``RAG`` (``CONTRADICTION``, ``UNSUPPORTED_EVIDENCE``,
``CONTROL_MISINTERPRETATION``) par ``detect_alerts()`` sans jamais :
- effectuer d'appel AWS ou modifier l'infrastructure ;
- inventer des données Boto3 manquantes ou traiter ``INSUFFICIENT_INFORMATION`` ;
- confondre la documentation générale avec l'état réel d'une ressource AWS ;
- confondre une recommandation normative (CIS Benchmark) avec une obligation
  technique imposée par le moteur AWS ;
- écraser la nécessité d'une collecte Agent 1 ou d'une revue humaine présente
  sur la même évaluation.

Architecture :
- ``DocumentChunk`` & ``KnowledgeBase`` : représentation traçable et recherche
  pertinente dans les 4 sources autorisées (``AWS_OFFICIAL``, ``PROWLER_CONTROL``,
  ``CIS_BENCHMARK``, ``NIST_NVD`` — cette dernière uniquement lorsque le sujet
  concerne une vulnérabilité/CVE pertinente).
- ``extract_claims_from_alert()`` : identification précise des affirmations à
  vérifier et détection des affirmations portant sur l'état réel d'un compte AWS.
- ``verify_alert_with_rag()`` : pipeline complet de recherche, filtrage de
  pertinence, évaluation (via un évaluateur LLM injectable ou un évaluateur
  déterministe de secours) et validation stricte des garde-fous métier.
- ``verify_agent4_alerts()`` : intégration propre avec la sortie de
  ``detect_alerts()`` d'Agent 4, mettant à jour les statuts sans mélanger les
  responsabilités.
"""

from __future__ import annotations

import copy
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from agents.agent4_alert_detector import (
    ALERT_CONTRADICTION,
    ALERT_CONTROL_MISINTERPRETATION,
    ALERT_INSUFFICIENT_INFORMATION,
    ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
    ALERT_STATUS_PENDING_COLLECTION,
    ALERT_STATUS_PENDING_RAG,
    ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
    ALERT_UNSUPPORTED_EVIDENCE,
    ASSESSMENT_STATUS_INCONCLUSIVE,
    ASSESSMENT_STATUS_PENDING_VERIFICATION,
    ASSESSMENT_STATUS_VALIDATED,
    ROUTE_AGENT1_COLLECTION,
    ROUTE_HUMAN_REVIEW,
    ROUTE_NONE,
    ROUTE_RAG,
)

# Verdicts documentaires normalisés du RAG
VERDICT_CONFIRMED = "CONFIRMED"
VERDICT_REFUTED = "REFUTED"
VERDICT_INCONCLUSIVE = "INCONCLUSIVE"
VALID_VERDICTS: Set[str] = {
    VERDICT_CONFIRMED,
    VERDICT_REFUTED,
    VERDICT_INCONCLUSIVE,
}

# Nouveaux statuts d'alerte après passage du RAG (séparés du statut d'évaluation)
ALERT_STATUS_RAG_CONFIRMED = "RAG_CONFIRMED"
ALERT_STATUS_RAG_REFUTED = "RAG_REFUTED"
ALERT_STATUS_RAG_INCONCLUSIVE = "RAG_INCONCLUSIVE"

# Sources documentaires autorisées par l'architecture
SOURCE_AWS_OFFICIAL = "AWS_OFFICIAL"
SOURCE_PROWLER_CONTROL = "PROWLER_CONTROL"
SOURCE_CIS_BENCHMARK = "CIS_BENCHMARK"
SOURCE_NIST_NVD = "NIST_NVD"

ALLOWED_SOURCE_TYPES: Set[str] = {
    SOURCE_AWS_OFFICIAL,
    SOURCE_PROWLER_CONTROL,
    SOURCE_CIS_BENCHMARK,
    SOURCE_NIST_NVD,
}

# Catégories d'alertes éligibles au RAG
RAG_ELIGIBLE_ALERT_TYPES: Set[str] = {
    ALERT_CONTRADICTION,
    ALERT_UNSUPPORTED_EVIDENCE,
    ALERT_CONTROL_MISINTERPRETATION,
}

# Type du callback LLM injectable : (prompt_payload: Dict[str, Any]) -> str | Dict[str, Any]
LLMVerifierCallback = Callable[[Dict[str, Any]], Any]

# Seuil minimal de pertinence lexicale pour retenir un passage documentaire
DEFAULT_MIN_RELEVANCE_SCORE = 0.18

# Mots vides FR/EN ignorés lors du calcul de pertinence documentaire
_STOPWORDS: Set[str] = {
    "le", "la", "les", "un", "une", "des", "du", "de", "d", "et", "ou", "dans",
    "sur", "pour", "par", "avec", "sans", "est", "sont", "pas", "ne", "plus",
    "que", "qui", "quoi", "dont", "ce", "cet", "cette", "ces", "au", "aux",
    "en", "il", "elle", "on", "nous", "vous", "ils", "elles", "etre", "avoir",
    "the", "a", "an", "of", "to", "in", "on", "for", "with", "without", "is",
    "are", "be", "by", "or", "and", "not", "that", "this", "from", "as", "at",
    "it", "its", "can", "may", "should", "must", "when", "if", "into", "than",
}

# Motifs détectant que la requête concerne une vulnérabilité (autorisant NIST/NVD)
_VULNERABILITY_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bcve-\d{4}-\d{4,7}\b", re.IGNORECASE),
    re.compile(
        r"\b(?:vuln[eé]rabilit[eé]s?|vulnerability|vulnerabilities|cvss|nvd|exploit|"
        r"patch|correctif\s+de\s+s[eé]curit[eé]|failles?\s+de\s+s[eé]curit[eé]|cwe-\d+)\b",
        re.IGNORECASE,
    ),
)

# Motifs détectant qu'une affirmation porte sur l'état réel d'une ressource ou d'un compte AWS
# (ce que la documentation technique générale ne peut JAMAIS confirmer ni réfuter seule).
_LIVE_AWS_STATE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # Identifiants concrets d'infrastructure AWS
    re.compile(r"\barn:aws[a-z0-9-]*:[a-z0-9-]*:[a-z0-9-]*:\d{0,12}:[^\s]+", re.IGNORECASE),
    re.compile(r"\b(?:i|vol|sg|vpc|subnet|acl|rtb|eni|igw|nat|snap)-[0-9a-f]{6,17}\b", re.IGNORECASE),
    # Valeurs d'observation runtime typiques (findings Prowler / attributs Boto3 d'instance)
    re.compile(
        r"\b(?:dans\s+le\s+snapshot\s+boto3|boto3\s+indique|observ[eé]e?s?\s+sur\s+le\s+(?:bucket|compte|volume|r[oô]le)|"
        r"actuellement\s+(?:activ[eé]|d[eé]sactiv[eé]|expos[eé]|configur[eé]|ouvert)|"
        r"sur\s+(?:notre|ce|le)\s+compte\s+aws|ressource\s+r[eé]elle|"
        r"tag\s+environment\s*=|status_extended\s+mentionne|"
        r"corp-[a-z0-9-]+|prod-[a-z0-9-]+)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:le\s+bucket|l'instance|le\s+volume|le\s+r[oô]le|la\s+cl[eé]|l'utilisateur)\s+"
        r"[a-z0-9][a-z0-9._-]{2,}\s+(?:est|a|autorise|poss[eè]de|stocke|contient|indique)\b",
        re.IGNORECASE,
    ),
)

# Motifs détectant qu'une affirmation prétend une obligation/impossibilité technique stricte AWS
_AWS_TECHNICAL_MANDATE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:aws\s+(?:oblige|impose|interdit|bloque\s+toujours|emp[eê]che\s+techniquement|refuse\s+toujours)|"
        r"techniquement\s+(?:obligatoire|impossible)\s+dans\s+aws|"
        r"il\s+est\s+impossible\s+dans\s+aws\s+de\s+cr[eé]er|"
        r"aws\s+requires\s+by\s+technical\s+constraint|technically\s+enforced\s+by\s+aws)\b",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True)
class DocumentChunk:
    """ Extrait documentaire identifiable et traçable de la base de connaissances."""

    doc_id: str
    source_type: str
    title: str
    content: str
    reference: str
    service: Optional[str] = None
    rule_id: Optional[str] = None
    section: Optional[str] = None
    tags: Tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.source_type not in ALLOWED_SOURCE_TYPES:
            raise ValueError(
                f"Type de source documentaire non autorisé : '{self.source_type}'. "
                f"Attendu parmi {sorted(ALLOWED_SOURCE_TYPES)}."
            )
        if not self.doc_id or not self.doc_id.strip():
            raise ValueError("doc_id doit être renseigné pour garantir la traçabilité.")
        if not self.content or not self.content.strip():
            raise ValueError("content ne peut pas être vide.")
        if not self.reference or not self.reference.strip():
            raise ValueError("reference doit être renseignée pour garantir la traçabilité.")

    def to_trace_dict(self, relevance_score: Optional[float] = None) -> Dict[str, Any]:
        """Sérialise la référence et l'extrait documentaire pour le résultat du RAG."""
        payload: Dict[str, Any] = {
            "doc_id": self.doc_id,
            "source_type": self.source_type,
            "title": self.title,
            "reference": self.reference,
            "section": self.section,
            "service": self.service,
            "rule_id": self.rule_id,
            "excerpt": self.content.strip(),
        }
        if relevance_score is not None:
            payload["relevance_score"] = round(float(relevance_score), 4)
        return payload


class KnowledgeBase:
    """Base documentaire technique locale interrogeable par pertinence lexicale et métadonnées.

    Gère les 4 familles de sources de l'architecture :
    1. ``AWS_OFFICIAL`` : comportement technique des services, permissions, configurations.
    2. ``PROWLER_CONTROL`` : définition exacte des contrôles et conditions de conformité.
    3. ``CIS_BENCHMARK`` : bonnes pratiques et recommandations de sécurité.
    4. ``NIST_NVD`` : vulnérabilités/CVE (consultée uniquement si l'analyse porte
       sur une vulnérabilité pertinente).
    """

    def __init__(
        self,
        chunks: Optional[Sequence[DocumentChunk]] = None,
        *,
        min_relevance_score: float = DEFAULT_MIN_RELEVANCE_SCORE,
    ) -> None:
        self._chunks: List[DocumentChunk] = list(chunks or [])
        self.min_relevance_score = float(min_relevance_score)

    @property
    def chunks(self) -> Tuple[DocumentChunk, ...]:
        """Retourne les extraits enregistrés en lecture seule."""
        return tuple(self._chunks)

    def add_chunk(self, chunk: DocumentChunk) -> None:
        """Ajoute un extrait documentaire validé à la base."""
        if not isinstance(chunk, DocumentChunk):
            raise TypeError("chunk doit être une instance de DocumentChunk.")
        self._chunks.append(chunk)

    @classmethod
    def from_dicts(
        cls,
        records: Iterable[Mapping[str, Any]],
        *,
        min_relevance_score: float = DEFAULT_MIN_RELEVANCE_SCORE,
    ) -> "KnowledgeBase":
        """Construit une ``KnowledgeBase`` à partir d'une collection de dictionnaires."""
        parsed: List[DocumentChunk] = []
        for rec in records:
            if not isinstance(rec, Mapping):
                continue
            source_type = str(rec.get("source_type", "")).strip().upper()
            doc_id = str(rec.get("doc_id", "")).strip()
            title = str(rec.get("title", "")).strip() or doc_id
            content = str(rec.get("content", "")).strip()
            reference = str(rec.get("reference", "")).strip()
            if (
                source_type not in ALLOWED_SOURCE_TYPES
                or not doc_id
                or not content
                or not reference
            ):
                continue
            raw_tags = rec.get("tags")
            tags = (
                tuple(str(t).strip().lower() for t in raw_tags if str(t).strip())
                if isinstance(raw_tags, (list, tuple, set))
                else ()
            )
            parsed.append(
                DocumentChunk(
                    doc_id=doc_id,
                    source_type=source_type,
                    title=title,
                    content=content,
                    reference=reference,
                    service=_optional_clean_str(rec.get("service")),
                    rule_id=_optional_clean_str(rec.get("rule_id")),
                    section=_optional_clean_str(rec.get("section")),
                    tags=tags,
                )
            )
        return cls(parsed, min_relevance_score=min_relevance_score)

    def search(
        self,
        query: str,
        *,
        rule_id: Optional[str] = None,
        service: Optional[str] = None,
        include_nist_nvd: Optional[bool] = None,
        top_k: int = 5,
    ) -> List[Tuple[DocumentChunk, float]]:
        """Recherche les passages documentaires pertinents et écarte le bruit hors sujet.

        - Filtre automatiquement les sources ``NIST_NVD`` lorsque la requête ne
          concerne aucune vulnérabilité pertinente (sauf forçage explicite).
        - Exige un recouvrement lexical réel entre l'affirmation et le passage
          afin qu'un document hors sujet ne soit jamais retenu uniquement grâce
          à un bonus de métadonnée.
        """
        if not query or not query.strip() or not self._chunks or top_k <= 0:
            return []

        allow_nvd = (
            include_nist_nvd
            if include_nist_nvd is not None
            else _is_vulnerability_related(f"{query} {rule_id or ''}")
        )

        query_tokens = _tokenize(query)
        if not query_tokens:
            return []

        normalized_rule = _normalize_rule_id(rule_id)
        normalized_service = service.strip().lower() if isinstance(service, str) and service.strip() else None

        scored: List[Tuple[DocumentChunk, float]] = []
        for chunk in self._chunks:
            if chunk.source_type == SOURCE_NIST_NVD and not allow_nvd:
                continue

            doc_text = " ".join(
                part
                for part in (
                    chunk.title,
                    chunk.content,
                    chunk.section or "",
                    " ".join(chunk.tags),
                )
                if part
            )
            doc_tokens = _tokenize(doc_text)
            if not doc_tokens:
                continue

            overlap = query_tokens & doc_tokens
            if not overlap:
                continue

            # Score lexical : couverture de la requête + similarité cosinus binaire
            query_coverage = len(overlap) / len(query_tokens)
            cosine = len(overlap) / math.sqrt(len(query_tokens) * len(doc_tokens))
            lexical_score = (0.65 * query_coverage) + (0.35 * cosine)

            # Un minimum strict de recouvrement lexical est requis avant tout bonus
            # pour éviter de retenir une source hors sujet du même service.
            if len(overlap) < 2 and query_coverage < 0.34:
                continue

            metadata_bonus = 0.0
            if normalized_rule and chunk.rule_id:
                chunk_rule = _normalize_rule_id(chunk.rule_id)
                if chunk_rule == normalized_rule or normalized_rule in chunk_rule or chunk_rule in normalized_rule:
                    metadata_bonus += 0.20

            if normalized_service and chunk.service:
                if chunk.service.strip().lower() == normalized_service:
                    metadata_bonus += 0.08

            total_score = min(1.0, lexical_score + metadata_bonus)
            if total_score >= self.min_relevance_score:
                scored.append((chunk, total_score))

        scored.sort(key=lambda pair: (-pair[1], pair[0].doc_id))
        return scored[:top_k]


# ---------------------------------------------------------------------------
# Extraction structurée des affirmations à vérifier depuis une alerte Agent 4
# ---------------------------------------------------------------------------


def extract_claims_from_alert(alert: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Identifie précisément les affirmations à soumettre au RAG pour une alerte.

    Examine ``alert_type``, ``description``, ``evidence_to_verify`` et
    ``evidence_context`` afin de produire une liste ordonnée et dédupliquée
    d'affirmations typées.
    """
    alert_type = _optional_clean_str(alert.get("alert_type")) or ""
    description = _optional_clean_str(alert.get("description")) or ""
    rule_id = _optional_clean_str(alert.get("rule_id"))
    evidences = alert.get("evidence_to_verify")

    claims: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    def _add_claim(
        text: str,
        *,
        origin: str,
        axis: Optional[str] = None,
        control_name: Optional[str] = None,
    ) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        key = re.sub(r"\s+", " ", cleaned.lower())
        if key in seen:
            return
        seen.add(key)
        claims.append(
            {
                "claim_id": f"claim_{len(claims) + 1}",
                "claim_text": cleaned,
                "origin": origin,
                "axis": axis,
                "control_name": control_name,
                "rule_id": rule_id,
                "requires_live_aws_state": _claim_requires_live_aws_state(cleaned),
                "claims_aws_technical_mandate": _claim_asserts_aws_technical_mandate(cleaned),
            }
        )

    if alert_type == ALERT_UNSUPPORTED_EVIDENCE:
        if isinstance(evidences, list):
            for item in evidences:
                if isinstance(item, Mapping):
                    ev_text = _optional_clean_str(item.get("evidence") or item.get("text"))
                    ev_axis = _optional_clean_str(item.get("axis"))
                    if ev_text:
                        _add_claim(ev_text, origin="evidence_to_verify", axis=ev_axis)
                elif isinstance(item, str):
                    _add_claim(item, origin="evidence_to_verify")
        if not claims and description:
            _add_claim(description, origin="alert_description")

    elif alert_type == ALERT_CONTROL_MISINTERPRETATION:
        if isinstance(evidences, list):
            for item in evidences:
                if isinstance(item, Mapping):
                    ctrl_name = _optional_clean_str(item.get("control_name")) or rule_id
                    mismatch = _optional_clean_str(item.get("reported_mismatch"))
                    summary = _optional_clean_str(item.get("llm_global_summary"))
                    if mismatch:
                        _add_claim(
                            mismatch,
                            origin="control_mismatch",
                            control_name=ctrl_name,
                        )
                    elif summary:
                        _add_claim(
                            summary,
                            origin="llm_global_summary",
                            control_name=ctrl_name,
                        )
                elif isinstance(item, str):
                    _add_claim(item, origin="evidence_to_verify", control_name=rule_id)
        if not claims and description:
            _add_claim(
                description,
                origin="alert_description",
                control_name=_optional_clean_str(alert.get("control_name")) or rule_id,
            )

    else:
        # CONTRADICTION ou autre alerte routée RAG
        if isinstance(evidences, list):
            for item in evidences:
                if isinstance(item, str):
                    _add_claim(item, origin="evidence_to_verify")
                elif isinstance(item, Mapping):
                    ev_text = _optional_clean_str(
                        item.get("claim") or item.get("evidence") or item.get("description")
                    )
                    if ev_text:
                        _add_claim(ev_text, origin="evidence_to_verify")
        if description:
            _add_claim(description, origin="alert_description")

    return claims


# ---------------------------------------------------------------------------
# Vérification documentaire RAG d'une alerte individuelle
# ---------------------------------------------------------------------------


def verify_alert_with_rag(
    alert: Mapping[str, Any],
    knowledge_base: KnowledgeBase,
    *,
    llm_verifier: Optional[LLMVerifierCallback] = None,
    top_k_per_claim: int = 4,
) -> Dict[str, Any]:
    """Vérifie une alerte éligible au RAG à l'aide de la base documentaire.

    Respecte strictement les garde-fous d'architecture :
    - Refuse de traiter toute alerte ``INSUFFICIENT_INFORMATION`` ou dont
      ``verification_route != "RAG"``.
    - N'extrapole jamais l'état réel d'un compte AWS à partir de la documentation :
      toute affirmation nécessitant une observation live d'une ressource AWS est
      classée ``INCONCLUSIVE`` avec explication dans ``verification_limits``.
    - Ne permet jamais à une simple recommandation ``CIS_BENCHMARK`` de confirmer
      à elle seule une prétendue obligation/contrainte technique du moteur AWS.
    - En cas de sources contradictoires, d'absence de passage pertinent ou de
      réponse LLM malformée/incomplète, force le verdict à ``INCONCLUSIVE``.
    """
    if not isinstance(alert, Mapping):
        return _build_skipped_rag_result(
            reason="Format d'alerte invalide (dictionnaire attendu)."
        )

    alert_type = _optional_clean_str(alert.get("alert_type")) or ""
    route = _optional_clean_str(alert.get("verification_route")) or ""

    if alert_type == ALERT_INSUFFICIENT_INFORMATION or route != ROUTE_RAG:
        return _build_skipped_rag_result(
            alert=alert,
            reason=(
                "Alerte non éligible au RAG : les absences de données d'infrastructure "
                "(INSUFFICIENT_INFORMATION) ou les routes hors RAG relèvent d'Agent 1 "
                "ou d'une revue humaine, jamais de la documentation."
            ),
        )

    if alert_type not in RAG_ELIGIBLE_ALERT_TYPES:
        return _build_skipped_rag_result(
            alert=alert,
            reason=f"Catégorie d'alerte '{alert_type}' hors périmètre de vérification documentaire RAG.",
        )

    target_ref = _optional_clean_str(alert.get("target_ref"))
    resource_id = _optional_clean_str(alert.get("resource_id"))
    rule_id = _optional_clean_str(alert.get("rule_id"))
    description = _optional_clean_str(alert.get("description")) or ""
    evidence_context = (
        dict(alert["evidence_context"])
        if isinstance(alert.get("evidence_context"), Mapping)
        else {}
    )
    inferred_service = _infer_service_hint(resource_id=resource_id, rule_id=rule_id, text=description)

    claims = extract_claims_from_alert(alert)
    if not claims:
        return {
            "skipped": False,
            "target_ref": target_ref,
            "resource_id": resource_id,
            "rule_id": rule_id,
            "alert_type": alert_type,
            "verdict": VERDICT_INCONCLUSIVE,
            "justification": "Aucune affirmation vérifiable n'a pu être extraite de l'alerte.",
            "confirmed_claims": [],
            "refuted_claims": [],
            "unverifiable_claims": [],
            "sources_used": [],
            "verification_limits": [
                "L'alerte ne contient aucun énoncé exploitable pour une recherche documentaire."
            ],
            "claim_evaluations": [],
        }

    # Recherche documentaire par affirmation
    retrieved_by_claim: Dict[str, List[Tuple[DocumentChunk, float]]] = {}
    all_retrieved_chunks: Dict[str, Tuple[DocumentChunk, float]] = {}

    for claim in claims:
        cid = claim["claim_id"]
        query_parts = [claim["claim_text"]]
        if claim.get("control_name"):
            query_parts.append(str(claim["control_name"]))
        elif rule_id and alert_type == ALERT_CONTROL_MISINTERPRETATION:
            query_parts.append(rule_id)

        matches = knowledge_base.search(
            " ".join(query_parts),
            rule_id=rule_id,
            service=inferred_service,
            top_k=top_k_per_claim,
        )
        retrieved_by_claim[cid] = matches
        for chunk, score in matches:
            prev = all_retrieved_chunks.get(chunk.doc_id)
            if prev is None or score > prev[1]:
                all_retrieved_chunks[chunk.doc_id] = (chunk, score)

    # Évaluation des affirmations (callback LLM simulé/injecté ou évaluateur lexical déterministe)
    verification_limits: List[str] = [
        "La vérification RAG porte uniquement sur les connaissances techniques et définitions "
        "documentaires, jamais sur la configuration réelle en vigueur sur le compte AWS."
    ]

    llm_evaluations_map: Optional[Dict[str, Dict[str, Any]]] = None
    if llm_verifier is not None:
        llm_evaluations_map, llm_error = _invoke_and_parse_llm_verifier(
            llm_verifier=llm_verifier,
            alert=alert,
            evidence_context=evidence_context,
            claims=claims,
            retrieved_by_claim=retrieved_by_claim,
        )
        if llm_error:
            _append_unique(verification_limits, llm_error)

    confirmed_claims: List[Dict[str, Any]] = []
    refuted_claims: List[Dict[str, Any]] = []
    unverifiable_claims: List[Dict[str, Any]] = []
    claim_evaluations: List[Dict[str, Any]] = []
    used_doc_ids: Set[str] = set()
    has_conflicting_sources = False

    for claim in claims:
        cid = claim["claim_id"]
        claim_text = claim["claim_text"]
        matches = retrieved_by_claim.get(cid, [])
        valid_chunk_map = {chunk.doc_id: (chunk, score) for chunk, score in matches}

        # Garde-fou 1 : une affirmation décrivant l'état réel d'une ressource AWS
        # ne peut jamais être confirmée ou réfutée par la seule documentation.
        if claim["requires_live_aws_state"]:
            limit_msg = (
                f"L'affirmation '{claim_text}' porte sur l'état réel d'une ressource ou "
                "d'un snapshot AWS : la documentation générale ne peut pas prouver la "
                "configuration effective du compte."
            )
            _append_unique(verification_limits, limit_msg)
            eval_item = {
                "claim_id": cid,
                "claim": claim_text,
                "axis": claim.get("axis"),
                "verdict": VERDICT_INCONCLUSIVE,
                "explanation": (
                    "Affirmation dépendante de l'état réel de l'infrastructure AWS "
                    "(non vérifiable par simple documentation technique)."
                ),
                "supporting_doc_ids": [],
            }
            unverifiable_claims.append(eval_item)
            claim_evaluations.append(eval_item)
            continue

        # Garde-fou 2 : aucun passage pertinent trouvé -> INCONCLUSIVE (jamais REFUTED par défaut)
        if not matches:
            _append_unique(
                verification_limits,
                f"Aucune source documentaire pertinente trouvée pour l'affirmation : '{claim_text}'.",
            )
            eval_item = {
                "claim_id": cid,
                "claim": claim_text,
                "axis": claim.get("axis"),
                "verdict": VERDICT_INCONCLUSIVE,
                "explanation": (
                    "Aucun passage pertinent dans la base documentaire ; l'absence de "
                    "source ne vaut pas réfutation."
                ),
                "supporting_doc_ids": [],
            }
            unverifiable_claims.append(eval_item)
            claim_evaluations.append(eval_item)
            continue

        # Garde-fou 3 : si un LLM a été fourni mais a renvoyé une sortie malformée/incomplète
        if llm_verifier is not None and (llm_evaluations_map is None or cid not in llm_evaluations_map):
            _append_unique(
                verification_limits,
                f"Réponse LLM absente, malformée ou incomplète pour '{cid}' : maintien en INCONCLUSIVE.",
            )
            eval_item = {
                "claim_id": cid,
                "claim": claim_text,
                "axis": claim.get("axis"),
                "verdict": VERDICT_INCONCLUSIVE,
                "explanation": "Impossible d'exploiter la réponse du vérificateur LLM ; conclusion prudente INCONCLUSIVE.",
                "supporting_doc_ids": [],
            }
            unverifiable_claims.append(eval_item)
            claim_evaluations.append(eval_item)
            continue

        # Obtention de l'évaluation brute (LLM validé ou heuristique documentaire déterministe)
        if llm_evaluations_map is not None:
            raw_eval = llm_evaluations_map[cid]
            verdict = raw_eval["verdict"]
            explanation = raw_eval["explanation"]
            cited_ids = [d for d in raw_eval["doc_ids"] if d in valid_chunk_map]
            if raw_eval.get("conflicting_sources"):
                has_conflicting_sources = True
        else:
            det_eval = _deterministic_compare_claim_with_chunks(claim_text, matches)
            verdict = det_eval["verdict"]
            explanation = det_eval["explanation"]
            cited_ids = det_eval["doc_ids"]
            if det_eval["conflicting_sources"]:
                has_conflicting_sources = True
                _append_unique(
                    verification_limits,
                    f"Sources documentaires contradictoires détectées pour l'affirmation : '{claim_text}'.",
                )

        # Garde-fou 4 : un verdict CONFIRMED ou REFUTED doit obligatoirement s'appuyer
        # sur au moins une source pertinente récupérée et traçable.
        if verdict in (VERDICT_CONFIRMED, VERDICT_REFUTED) and not cited_ids:
            _append_unique(
                verification_limits,
                f"Aucune référence documentaire valide citée à l'appui du verdict pour '{claim_text}' : repli en INCONCLUSIVE.",
            )
            verdict = VERDICT_INCONCLUSIVE
            explanation = (
                "Verdict ramené à INCONCLUSIVE faute de référence documentaire pertinente traçable."
            )

        # Garde-fou 5 : ne pas confondre une recommandation CIS Benchmark avec une obligation technique AWS
        if verdict == VERDICT_CONFIRMED and claim["claims_aws_technical_mandate"]:
            cited_source_types = {valid_chunk_map[d][0].source_type for d in cited_ids}
            if cited_source_types == {SOURCE_CIS_BENCHMARK}:
                _append_unique(
                    verification_limits,
                    "Une recommandation CIS Benchmark ne constitue pas une obligation ou "
                    "contrainte technique du moteur AWS : confirmation refusée sans source AWS officielle.",
                )
                verdict = VERDICT_INCONCLUSIVE
                explanation = (
                    "Les sources citées relèvent uniquement de bonnes pratiques CIS Benchmark "
                    "et ne prouvent pas une obligation technique imposée par AWS."
                )

        used_doc_ids.update(cited_ids)

        eval_item = {
            "claim_id": cid,
            "claim": claim_text,
            "axis": claim.get("axis"),
            "verdict": verdict,
            "explanation": explanation,
            "supporting_doc_ids": cited_ids,
        }
        claim_evaluations.append(eval_item)

        if verdict == VERDICT_CONFIRMED:
            confirmed_claims.append(eval_item)
        elif verdict == VERDICT_REFUTED:
            refuted_claims.append(eval_item)
        else:
            unverifiable_claims.append(eval_item)

    overall_verdict, overall_justification = _aggregate_claim_verdicts(
        confirmed_claims=confirmed_claims,
        refuted_claims=refuted_claims,
        unverifiable_claims=unverifiable_claims,
        has_conflicting_sources=has_conflicting_sources,
    )

    # Construction de la liste traçable des sources réellement utilisées (avec extraits)
    sources_used: List[Dict[str, Any]] = []
    for doc_id in sorted(used_doc_ids):
        if doc_id in all_retrieved_chunks:
            chunk, score = all_retrieved_chunks[doc_id]
            sources_used.append(chunk.to_trace_dict(relevance_score=score))

    return {
        "skipped": False,
        "target_ref": target_ref,
        "resource_id": resource_id,
        "rule_id": rule_id,
        "alert_type": alert_type,
        "verdict": overall_verdict,
        "justification": overall_justification,
        "confirmed_claims": confirmed_claims,
        "refuted_claims": refuted_claims,
        "unverifiable_claims": unverifiable_claims,
        "sources_used": sources_used,
        "verification_limits": verification_limits,
        "claim_evaluations": claim_evaluations,
    }


# ---------------------------------------------------------------------------
# Intégration propre avec la sortie de detect_alerts() d'Agent 4
# ---------------------------------------------------------------------------


def verify_agent4_alerts(
    agent4_assessments: Sequence[Mapping[str, Any]],
    knowledge_base: KnowledgeBase,
    *,
    llm_verifier: Optional[LLMVerifierCallback] = None,
    top_k_per_claim: int = 4,
) -> List[Dict[str, Any]]:
    """Traite les alertes routées vers ``RAG`` produites par ``detect_alerts()`` d'Agent 4.

    Responsabilités respectées :
    - Ne modifie pas l'entrée originale (travaille sur copie profonde).
    - Traite uniquement les alertes dont ``verification_route == ROUTE_RAG`` et
      ``alert_type != ALERT_INSUFFICIENT_INFORMATION``.
    - Préserve intégralement les alertes ``AGENT1_COLLECTION``, ``HUMAN_REVIEW``
      et ``NONE`` ainsi que leurs ``collection_request`` et statuts.
    - Actualise ``alert_status`` de chaque alerte RAG traitée
      (``RAG_CONFIRMED``, ``RAG_REFUTED`` ou ``RAG_INCONCLUSIVE``) et recalcule
      proprement ``assessment_status`` sans jamais effacer une nécessité de
      collecte Agent 1 ou de revue humaine présente par ailleurs sur l'évaluation.
    """
    if not isinstance(agent4_assessments, Sequence) or isinstance(
        agent4_assessments, (str, bytes)
    ):
        return []

    updated_assessments: List[Dict[str, Any]] = []

    for raw_assessment in agent4_assessments:
        if not isinstance(raw_assessment, Mapping):
            continue

        assessment = copy.deepcopy(dict(raw_assessment))
        raw_alerts = assessment.get("alerts")
        if not isinstance(raw_alerts, list) or not raw_alerts:
            updated_assessments.append(assessment)
            continue

        for alert in raw_alerts:
            if not isinstance(alert, dict):
                continue

            route = _optional_clean_str(alert.get("verification_route"))
            alert_type = _optional_clean_str(alert.get("alert_type"))

            # Ignorer strictement toute alerte hors route RAG ou INSUFFICIENT_INFORMATION
            if route != ROUTE_RAG or alert_type == ALERT_INSUFFICIENT_INFORMATION:
                continue

            rag_result = verify_alert_with_rag(
                alert,
                knowledge_base,
                llm_verifier=llm_verifier,
                top_k_per_claim=top_k_per_claim,
            )
            if rag_result.get("skipped"):
                continue

            alert["rag_verification"] = rag_result
            verdict = rag_result["verdict"]

            if verdict == VERDICT_CONFIRMED:
                alert["alert_status"] = ALERT_STATUS_RAG_CONFIRMED
                alert["verification_required"] = False
                alert["human_review_required"] = False
            elif verdict == VERDICT_REFUTED:
                alert["alert_status"] = ALERT_STATUS_RAG_REFUTED
                alert["verification_required"] = False
                alert["human_review_required"] = False
            else:
                # INCONCLUSIVE : le RAG n'a pas pu trancher -> escalade prudente vers revue humaine
                alert["alert_status"] = ALERT_STATUS_RAG_INCONCLUSIVE
                alert["verification_required"] = True
                alert["human_review_required"] = True

        _refresh_assessment_status_after_rag(assessment)
        updated_assessments.append(assessment)

    return updated_assessments


def _refresh_assessment_status_after_rag(assessment: Dict[str, Any]) -> None:
    """Recalcule le statut global de l'évaluation après passage du RAG sans écraser les autres routes.

    Règles de priorité :
    1. Si au moins une alerte est en ``UNVERIFIABLE_TECHNICAL``,
       ``HUMAN_REVIEW_REQUIRED``, ``RAG_INCONCLUSIVE`` ou ``RAG_REFUTED`` :
       - S'il reste par ailleurs une collecte ``AGENT1_COLLECTION`` en attente,
         la nécessité de collecte reste intégralement conservée sur son alerte,
         et l'évaluation signale ``requires_human_review`` si applicable.
       - Une alerte ``UNVERIFIABLE_TECHNICAL``, ``HUMAN_REVIEW_REQUIRED`` ou
         ``RAG_INCONCLUSIVE`` maintient l'évaluation en ``INCONCLUSIVE``.
    2. S'il reste une collecte ``PENDING_COLLECTION`` (Agent 1) ou un
       ``PENDING_RAG`` non traité -> ``PENDING_VERIFICATION``.
    3. Si une affirmation du LLM d'Agent 3 est ``RAG_REFUTED`` par la documentation
       officielle -> ``INCONCLUSIVE`` avec ``requires_human_review = True`` afin
       qu'Agent 3 / l'auditeur corrige l'évaluation erronée (on ne valide jamais
       silencieusement une évaluation réfutée).
    4. Si toutes les alertes étaient documentaires et sont ``RAG_CONFIRMED``
       (aucune collecte Agent 1 ni revue humaine restante) -> ``VALIDATED``.
    """
    alerts = [a for a in assessment.get("alerts", []) if isinstance(a, dict)]
    if not alerts:
        assessment["assessment_status"] = ASSESSMENT_STATUS_VALIDATED
        assessment["requires_human_review"] = False
        return

    requires_human = any(
        bool(a.get("human_review_required"))
        or a.get("verification_route") == ROUTE_HUMAN_REVIEW
        or a.get("alert_status")
        in {
            ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            ALERT_STATUS_RAG_INCONCLUSIVE,
            ALERT_STATUS_RAG_REFUTED,
        }
        for a in alerts
    )

    has_inconclusive_blocker = any(
        a.get("alert_status")
        in {
            ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
            ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            ALERT_STATUS_RAG_INCONCLUSIVE,
        }
        for a in alerts
    )
    has_refuted = any(a.get("alert_status") == ALERT_STATUS_RAG_REFUTED for a in alerts)
    has_pending_automated = any(
        a.get("alert_status") in {ALERT_STATUS_PENDING_COLLECTION, ALERT_STATUS_PENDING_RAG}
        or (
            a.get("verification_route") == ROUTE_AGENT1_COLLECTION
            and bool(a.get("verification_required", True))
        )
        for a in alerts
    )

    reasons: List[str] = []
    for a in alerts:
        st = a.get("alert_status")
        if st in {ALERT_STATUS_UNVERIFIABLE_TECHNICAL, ALERT_STATUS_HUMAN_REVIEW_REQUIRED}:
            r = _optional_clean_str(a.get("inconclusive_reason")) or _optional_clean_str(
                a.get("description")
            )
            if r:
                _append_unique(reasons, r)
        elif st in {ALERT_STATUS_RAG_INCONCLUSIVE, ALERT_STATUS_RAG_REFUTED}:
            rag_info = a.get("rag_verification")
            r = (
                _optional_clean_str(rag_info.get("justification"))
                if isinstance(rag_info, Mapping)
                else None
            )
            if r:
                _append_unique(reasons, r)

    assessment["requires_human_review"] = requires_human

    if has_inconclusive_blocker or has_refuted:
        assessment["assessment_status"] = ASSESSMENT_STATUS_INCONCLUSIVE
        if reasons:
            assessment["inconclusive_reason"] = " ; ".join(reasons)
    elif has_pending_automated:
        assessment["assessment_status"] = ASSESSMENT_STATUS_PENDING_VERIFICATION
        assessment.pop("inconclusive_reason", None)
    else:
        assessment["assessment_status"] = ASSESSMENT_STATUS_VALIDATED
        assessment.pop("inconclusive_reason", None)


# ---------------------------------------------------------------------------
# Parsing défensif du LLM injectable & comparateur documentaire déterministe
# ---------------------------------------------------------------------------


def _invoke_and_parse_llm_verifier(
    *,
    llm_verifier: LLMVerifierCallback,
    alert: Mapping[str, Any],
    evidence_context: Dict[str, Any],
    claims: Sequence[Dict[str, Any]],
    retrieved_by_claim: Mapping[str, Sequence[Tuple[DocumentChunk, float]]],
) -> Tuple[Optional[Dict[str, Dict[str, Any]]], Optional[str]]:
    """Appelle le callback LLM injectable et valide défensivement sa réponse JSON."""
    prompt_payload = {
        "target_ref": alert.get("target_ref"),
        "resource_id": alert.get("resource_id"),
        "rule_id": alert.get("rule_id"),
        "alert_type": alert.get("alert_type"),
        "description": alert.get("description"),
        "evidence_context": evidence_context,
        "claims": [
            {
                "claim_id": c["claim_id"],
                "claim_text": c["claim_text"],
                "passages": [
                    chunk.to_trace_dict(relevance_score=score)
                    for chunk, score in retrieved_by_claim.get(c["claim_id"], [])
                ],
            }
            for c in claims
        ],
    }

    try:
        raw_response = llm_verifier(prompt_payload)
    except Exception as exc:
        return None, f"Échec lors de l'appel au vérificateur LLM ({type(exc).__name__}) : repli en INCONCLUSIVE."

    parsed_obj: Any = raw_response
    if isinstance(raw_response, str):
        stripped = raw_response.strip()
        # Nettoyage éventuel d'un bloc markdown ```json ... ```
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped, flags=re.IGNORECASE)
        stripped = re.sub(r"\s*```$", "", stripped)
        try:
            parsed_obj = json.loads(stripped)
        except Exception:
            return None, "Réponse LLM malformée (JSON invalide) : repli en INCONCLUSIVE."

    if not isinstance(parsed_obj, Mapping):
        return None, "Réponse LLM malformée (objet JSON attendu) : repli en INCONCLUSIVE."

    raw_evals = parsed_obj.get("claim_evaluations")
    if not isinstance(raw_evals, list) or not raw_evals:
        return None, "Réponse LLM incomplète ('claim_evaluations' absent ou vide) : repli en INCONCLUSIVE."

    parsed_map: Dict[str, Dict[str, Any]] = {}
    partial_warning: Optional[str] = None

    for entry in raw_evals:
        if not isinstance(entry, Mapping):
            partial_warning = "Certaines entrées de 'claim_evaluations' du LLM étaient malformées."
            continue

        cid = _optional_clean_str(entry.get("claim_id"))
        verdict = (_optional_clean_str(entry.get("verdict")) or "").upper()
        explanation = _optional_clean_str(entry.get("explanation") or entry.get("justification"))
        raw_docs = entry.get("supporting_doc_ids")
        if raw_docs is None:
            raw_docs = entry.get("doc_ids")

        if not cid or verdict not in VALID_VERDICTS or not explanation:
            partial_warning = (
                "Entrée LLM incomplète (claim_id, verdict valide ou explication manquants)."
            )
            continue

        doc_ids = (
            [str(d).strip() for d in raw_docs if isinstance(d, str) and d.strip()]
            if isinstance(raw_docs, list)
            else []
        )
        parsed_map[cid] = {
            "verdict": verdict,
            "explanation": explanation,
            "doc_ids": doc_ids,
            "conflicting_sources": bool(entry.get("conflicting_sources", False)),
        }

    if not parsed_map:
        return None, "Aucune évaluation d'affirmation valide dans la réponse LLM : repli en INCONCLUSIVE."

    return parsed_map, partial_warning


_NEGATION_TOKENS: Set[str] = {
    "ne", "pas", "non", "jamais", "aucun", "aucune", "sans", "interdit",
    "impossible", "desactive", "disabled", "not", "never", "no", "cannot",
    "false", "faux", "unencrypted", "inactive",
}


def _has_negation_polarity(text: str) -> bool:
    """Détecte la polarité négative principale d'un énoncé court."""
    lowered = _strip_accents(text.lower())
    if re.search(
        r"\b(?:n'[a-z]+|ne\s+\w+\s+pas|n'est\s+pas|ne\s+sont\s+pas|"
        r"is\s+not|are\s+not|does\s+not|do\s+not|cannot|can't|never|jamais|aucune?)\b",
        lowered,
    ):
        return True
    tokens = set(re.findall(r"[a-z0-9_]+", lowered))
    return bool(tokens & {"disabled", "desactive", "interdit", "impossible", "false", "faux"})


def _deterministic_compare_claim_with_chunks(
    claim_text: str,
    matches: Sequence[Tuple[DocumentChunk, float]],
) -> Dict[str, Any]:
    """Compare de manière déterministe une affirmation technique aux passages retenus.

    Utilisé lorsque aucun callback LLM externe n'est injecté (ex. exécution 100 %
    hors-ligne sans clé API). Ne conclut ``CONFIRMED`` ou ``REFUTED`` que sur
    recouvrement conceptuel fort ; en cas de divergence entre sources ou de
    couverture partielle, retourne ``INCONCLUSIVE``.
    """
    claim_tokens = _tokenize(claim_text) - _NEGATION_TOKENS
    if not claim_tokens:
        return {
            "verdict": VERDICT_INCONCLUSIVE,
            "explanation": "Affirmation trop courte ou générique pour conclure.",
            "doc_ids": [],
            "conflicting_sources": False,
        }

    claim_neg = _has_negation_polarity(claim_text)

    supporting_ids: List[str] = []
    refuting_ids: List[str] = []

    for chunk, _ in matches:
        # Découpage du passage en phrases pour localiser précisément l'accord ou la contradiction
        sentences = [
            s.strip()
            for s in re.split(r"(?<=[.!?])\s+|\n+", chunk.content)
            if s and s.strip()
        ] or [chunk.content]

        chunk_supports = False
        chunk_refutes = False

        for sentence in sentences:
            sent_tokens = _tokenize(sentence) - _NEGATION_TOKENS
            if not sent_tokens:
                continue
            overlap = claim_tokens & sent_tokens
            coverage = len(overlap) / len(claim_tokens)

            # Seuil exigeant pour éviter toute conclusion sur un passage vaguement lié
            if coverage < 0.50 and len(overlap) < 4:
                continue

            sent_neg = _has_negation_polarity(sentence)
            explicit_contradiction_marker = bool(
                re.search(
                    r"\b(?:contrairement|faux|incorrect|erron[eé]|myth|contrary\s+to|does\s+not\s+mean)\b",
                    sentence,
                    flags=re.IGNORECASE,
                )
            )

            if explicit_contradiction_marker or (claim_neg != sent_neg):
                chunk_refutes = True
            else:
                chunk_supports = True

        # Dans un même passage officiel cohérent, une phrase de réfutation explicite
        # ("ne supprime pas...", "contrairement à...") suivie d'une phrase explicative
        # de remédiation constitue une réfutation nette du document (et non un conflit
        # entre deux sources distinctes). Les conflits sont évalués entre documents distincts.
        if chunk_refutes:
            refuting_ids.append(chunk.doc_id)
        elif chunk_supports:
            supporting_ids.append(chunk.doc_id)

    if supporting_ids and refuting_ids:
        return {
            "verdict": VERDICT_INCONCLUSIVE,
            "explanation": (
                "Les sources documentaires récupérées présentent des éléments "
                "contradictoires ou nuancés qui ne permettent pas de trancher."
            ),
            "doc_ids": list(dict.fromkeys(supporting_ids + refuting_ids)),
            "conflicting_sources": True,
        }

    if refuting_ids:
        return {
            "verdict": VERDICT_REFUTED,
            "explanation": "L'affirmation est contredite par la documentation technique de référence.",
            "doc_ids": list(dict.fromkeys(refuting_ids)),
            "conflicting_sources": False,
        }

    if supporting_ids:
        return {
            "verdict": VERDICT_CONFIRMED,
            "explanation": "L'affirmation est soutenue par la documentation technique de référence.",
            "doc_ids": list(dict.fromkeys(supporting_ids)),
            "conflicting_sources": False,
        }

    return {
        "verdict": VERDICT_INCONCLUSIVE,
        "explanation": (
            "Les passages récupérés mentionnent le sujet mais ne contiennent pas "
            "d'élément suffisant pour confirmer ou réfuter précisément l'affirmation."
        ),
        "doc_ids": [],
        "conflicting_sources": False,
    }


def _aggregate_claim_verdicts(
    *,
    confirmed_claims: Sequence[Mapping[str, Any]],
    refuted_claims: Sequence[Mapping[str, Any]],
    unverifiable_claims: Sequence[Mapping[str, Any]],
    has_conflicting_sources: bool,
) -> Tuple[str, str]:
    """Agrège les conclusions par affirmation en un verdict global d'alerte prudent."""
    total = len(confirmed_claims) + len(refuted_claims) + len(unverifiable_claims)

    if has_conflicting_sources:
        return (
            VERDICT_INCONCLUSIVE,
            "Sources documentaires contradictoires : le verdict global reste INCONCLUSIVE.",
        )

    if confirmed_claims and not refuted_claims and not unverifiable_claims:
        return (
            VERDICT_CONFIRMED,
            f"Les {total} affirmation(s) examinée(s) sont confirmées par la documentation technique.",
        )

    if refuted_claims and not confirmed_claims and not unverifiable_claims:
        return (
            VERDICT_REFUTED,
            f"Les {total} affirmation(s) examinée(s) sont contredites par la documentation officielle.",
        )

    if refuted_claims and confirmed_claims:
        return (
            VERDICT_REFUTED,
            (
                f"Conclusions mixtes comportant au moins une affirmation contredite par la "
                f"documentation ({len(refuted_claims)} réfutée(s), {len(confirmed_claims)} "
                f"confirmée(s), {len(unverifiable_claims)} non vérifiable(s))."
            ),
        )

    if refuted_claims and unverifiable_claims:
        return (
            VERDICT_REFUTED,
            (
                f"Au moins une affirmation est formellement contredite par la documentation "
                f"({len(refuted_claims)} réfutée(s), {len(unverifiable_claims)} non vérifiable(s))."
            ),
        )

    if confirmed_claims and unverifiable_claims:
        return (
            VERDICT_INCONCLUSIVE,
            (
                f"Vérification partielle : {len(confirmed_claims)} affirmation(s) confirmée(s), "
                f"mais {len(unverifiable_claims)} affirmation(s) restent non vérifiables par la documentation."
            ),
        )

    return (
        VERDICT_INCONCLUSIVE,
        "Les sources documentaires disponibles ne permettent pas de conclure sur les affirmations examinées.",
    )


# ---------------------------------------------------------------------------
# Fonctions utilitaires internes
# ---------------------------------------------------------------------------


def _build_skipped_rag_result(
    *,
    alert: Optional[Mapping[str, Any]] = None,
    reason: str,
) -> Dict[str, Any]:
    """Construit une réponse explicite lorsqu'une alerte ne doit pas être soumise au RAG."""
    return {
        "skipped": True,
        "target_ref": _optional_clean_str(alert.get("target_ref")) if alert else None,
        "resource_id": _optional_clean_str(alert.get("resource_id")) if alert else None,
        "rule_id": _optional_clean_str(alert.get("rule_id")) if alert else None,
        "alert_type": _optional_clean_str(alert.get("alert_type")) if alert else None,
        "verdict": VERDICT_INCONCLUSIVE,
        "justification": reason,
        "confirmed_claims": [],
        "refuted_claims": [],
        "unverifiable_claims": [],
        "sources_used": [],
        "verification_limits": [reason],
        "claim_evaluations": [],
    }


def _claim_requires_live_aws_state(text: str) -> bool:
    """Indique si l'énoncé porte sur l'état concret d'une ressource AWS réelle."""
    return any(pat.search(text) is not None for pat in _LIVE_AWS_STATE_PATTERNS)


def _claim_asserts_aws_technical_mandate(text: str) -> bool:
    """Indique si l'énoncé affirme une obligation ou impossibilité technique du moteur AWS."""
    return any(pat.search(text) is not None for pat in _AWS_TECHNICAL_MANDATE_PATTERNS)


def _is_vulnerability_related(text: str) -> bool:
    """Détecte si le texte concerne une vulnérabilité/CVE justifiant l'usage de NIST/NVD."""
    return any(pat.search(text) is not None for pat in _VULNERABILITY_PATTERNS)


def _infer_service_hint(
    *,
    resource_id: Optional[str],
    rule_id: Optional[str],
    text: str,
) -> Optional[str]:
    """Déduit un indice léger de service AWS pour affiner le tri documentaire."""
    if resource_id and resource_id.startswith("arn:"):
        parts = resource_id.split(":")
        if len(parts) >= 3 and parts[2].strip():
            return parts[2].strip().lower()

    if rule_id:
        cleaned = _normalize_rule_id(rule_id)
        prefix = cleaned.split("_")[0] if cleaned else ""
        alias = {"cloudwatch": "logs", "awslambda": "lambda", "vpc": "ec2"}
        if prefix:
            return alias.get(prefix, prefix)

    lowered = text.lower()
    for candidate in ("s3", "iam", "ec2", "kms", "cloudtrail", "lambda", "rds"):
        if re.search(rf"\b{candidate}\b", lowered):
            return candidate
    return None


def _normalize_rule_id(rule_id: Optional[str]) -> str:
    """Normalise un identifiant de contrôle Prowler (ex. 'prowler-aws-s3_...' -> 's3_...')."""
    if not rule_id:
        return ""
    cleaned = rule_id.strip().lower()
    cleaned = re.sub(r"^(?:prowler[-_])?(?:aws[-_])?", "", cleaned)
    return cleaned.replace("-", "_")


def _strip_accents(text: str) -> str:
    """Simplifie les caractères accentués courants du français pour la tokenisation."""
    translations = str.maketrans(
        {
            "à": "a", "â": "a", "ä": "a",
            "é": "e", "è": "e", "ê": "e", "ë": "e",
            "î": "i", "ï": "i",
            "ô": "o", "ö": "o",
            "ù": "u", "û": "u", "ü": "u",
            "ç": "c",
        }
    )
    return text.translate(translations)


def _tokenize(text: str) -> Set[str]:
    """Découpe un texte en lemmes simplifiés FR/EN pour le calcul de recouvrement lexical."""
    normalized = _strip_accents(text.lower())
    raw_tokens = re.findall(r"[a-z0-9_]{2,}", normalized)
    tokens: Set[str] = set()
    for tok in raw_tokens:
        if tok in _STOPWORDS:
            continue
        # Normalisation légère des pluriels simples pour améliorer l'appariement FR/EN
        stem = tok.rstrip("s") if len(tok) > 4 and tok.endswith("s") else tok
        if stem and stem not in _STOPWORDS:
            tokens.add(stem)
    return tokens


def _optional_clean_str(value: Any) -> Optional[str]:
    """Retourne une chaîne nettoyée non vide ou ``None``."""
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned if cleaned else None
    return None


def _append_unique(target: List[str], message: str) -> None:
    """Ajoute un message dans une liste s'il n'y figure pas déjà."""
    if message and message not in target:
        target.append(message)
