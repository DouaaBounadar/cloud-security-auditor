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
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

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

# Niveaux d'autorité documentaire (distingue règle technique AWS, contrôle Prowler, recommandation CIS et vulnérabilité)
AUTHORITY_TECHNICAL_BEHAVIOR = "TECHNICAL_BEHAVIOR"
AUTHORITY_CONTROL_DEFINITION = "CONTROL_DEFINITION"
AUTHORITY_BEST_PRACTICE = "BEST_PRACTICE"
AUTHORITY_VULNERABILITY = "VULNERABILITY"

SOURCE_AUTHORITY_LEVELS: Dict[str, str] = {
    SOURCE_AWS_OFFICIAL: AUTHORITY_TECHNICAL_BEHAVIOR,
    SOURCE_PROWLER_CONTROL: AUTHORITY_CONTROL_DEFINITION,
    SOURCE_CIS_BENCHMARK: AUTHORITY_BEST_PRACTICE,
    SOURCE_NIST_NVD: AUTHORITY_VULNERABILITY,
}

ALLOWED_AUTHORITY_LEVELS: Set[str] = set(SOURCE_AUTHORITY_LEVELS.values())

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
# ARNs publics officiels gérés par AWS (namespace 'aws' au lieu d'un account_id client à 12 chiffres),
# ex. arn:aws:iam::aws:policy/AdministratorAccess, dont la définition est publique et documentée.
_AWS_PUBLIC_MANAGED_ARN_PATTERN = re.compile(
    r"\barn:aws[a-z0-9-]*:[a-z0-9-]*:[a-z0-9-]*:aws:[a-z0-9_-]+/[A-Za-z0-9+=,.@_-]+",
    re.IGNORECASE,
)

# Noms connus de politiques ou artefacts globaux AWS-managed fréquemment cités sans ARN
_AWS_PUBLIC_POLICY_NAMES_PATTERN = re.compile(
    r"\b(?:AWSManaged|AdministratorAccess|PowerUserAccess|ReadOnlyAccess|SecurityAudit|"
    r"ViewOnlyAccess|SystemAdministrator|NetworkAdministrator|DatabaseAdministrator|"
    r"AWS[A-Z][A-Za-z0-9]+(?:RolePolicy|ExecutionRole|FullAccess|ReadOnlyAccess|ServiceRolePolicy))\b"
)

# Métadonnées scalaires courtes d'événement (ex. "severity: LOW", "status_code=FAIL", "event.severity=HIGH")
# qui sont des étiquettes factuelles du finding/drift et non des affirmations documentaires techniques.
_SHORT_CONTEXT_METADATA_PATTERN = re.compile(
    r"^\s*(?:event\.)?(?:severity|status_code|status|level|change_type|score|g|e|i)\s*[:=]\s*"
    r"['\"]?[a-z0-9_.-]+['\"]?\s*$",
    re.IGNORECASE,
)

_LIVE_AWS_STATE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    # Identifiants concrets d'infrastructure AWS appartenant à un compte client (account_id numérique ou ARN hors namespace ':aws:')
    re.compile(r"\barn:aws[a-z0-9-]*:[a-z0-9-]*:[a-z0-9-]*:(?!aws:)\d{0,12}:[^\s]+", re.IGNORECASE),
    re.compile(r"\b(?:i|vol|sg|vpc|subnet|acl|rtb|eni|igw|nat|snap)-[0-9a-f]{6,17}\b", re.IGNORECASE),
    # Valeurs d'observation runtime / snapshots / compte concret (FR & EN)
    re.compile(
        r"\b(?:"
        r"dans\s+le\s+snapshot\s+boto3|boto3\s+indique|in\s+the\s+boto3\s+snapshot|boto3\s+shows|"
        r"observ[eé]e?s?\s+sur\s+(?:le|la|l'|ce|notre)|observed\s+on\s+(?:the|this|our|my)|"
        r"actuellement\s+(?:activ[eé]|d[eé]sactiv[eé]|expos[eé]|configur[eé]|ouvert|public|publique|chiffr[eé]|attach[eé])|"
        r"currently\s+(?:enabled|disabled|exposed|configured|open|public|encrypted|attached)|"
        r"sur\s+(?:notre|ce|le|mon)\s+compte(?:\s+aws)?|dans\s+(?:notre|ce|le|mon)\s+compte(?:\s+aws)?|"
        r"on\s+(?:our|this|the|my)\s+(?:aws\s+)?account|in\s+(?:our|this|the|my)\s+(?:aws\s+)?account|"
        r"ressource\s+r[eé]elle|live\s+resource|actual\s+configuration|configuration\s+r[eé]elle|"
        r"tag\s+[a-z0-9_.-]+\s*=|status_extended\s+mentionne|blockpublicacls\s*=\s*(?:true|false)|"
        r"minimumpasswordlength\s*=\s*\d+|is\s+attached\s+to|est\s+attach[eé]e?\s+[àa]"
        r")\b",
        re.IGNORECASE,
    ),
    # Formulations FR génériques sur l'état d'une ressource (avec ou sans nom de ressource)
    re.compile(
        r"\b(?:le|ce|notre|mon)\s+(?:bucket|compartiment|volume|r[oô]le|groupe\s+de\s+s[eé]curit[eé]|trail|compte|snapshot)"
        r"(?:\s+(?:de\s+production|de\s+prod|d'audit|s3|ec2|iam|kms|cloudtrail))?"
        r"(?:\s+['\"]?[a-z0-9][a-z0-9._-]{1,}['\"]?)?"
        r"\s+(?:est|n'est|sont|a|n'a|autorise|n'autorise|poss[eè]de|dispose|stocke|contient|indique|expose|permet|bloque)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:l'|cette|notre|ma)\s*(?:instance|utilisateur|cl[eé](?:\s+kms)?|fonction\s+lambda|politique(?:\s+iam)?)"
        r"(?:\s+(?:ec2|iam|kms|lambda))?"
        r"(?:\s+['\"]?[a-z0-9][a-z0-9._-]{1,}['\"]?)?"
        r"\s+(?:est|n'est|sont|a|n'a|autorise|n'autorise|poss[eè]de|dispose|stocke|contient|indique|expose|permet)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:l'acc[eè]s\s+public|le\s+chiffrement|la\s+rotation|le\s+mfa|le\s+versioning|la\s+journalisation)"
        r"\s+(?:est|n'est)\s+(?:pas\s+)?(?:activ[eé]|d[eé]sactiv[eé]|public|publique|expos[eé]|ouvert|active|inactive|en\s+place)\b",
        re.IGNORECASE,
    ),
    # Formulations FR/EN sur l'état concret de la politique de mot de passe IAM
    re.compile(
        r"\bla\s+politique\s+de\s+mot\s+de\s+passe(?:\s+iam)?(?:\s+du\s+compte)?"
        r"\s+(?:n'expire\s+pas|ne\s+requiert\s+pas|n'exige\s+pas|est\s+|n'est\s+pas|a\s+une\s+longueur|autorise|permet)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:the|this|our|my)\s+(?:(?:s3|ec2|iam|kms|cloudtrail|lambda)\s+)?"
        r"(?:bucket|instance|volume|role|user|key|security\s+group|trail|function|account|password\s+policy)"
        r"(?:\s+['\"]?[a-z0-9][a-z0-9._-]{1,}['\"]?)?"
        r"\s+(?:is|isn't|are|has|have|allows?|does\s+not|doesn't|stores?|contains?|exposes?|enables?|disables?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:public\s+access|encryption|key\s+rotation|mfa|versioning|logging)"
        r"\s+(?:is|isn't)\s+(?:currently\s+)?(?:not\s+)?(?:enabled|disabled|public|exposed|open|off|on|active|inactive|configured)\b",
        re.IGNORECASE,
    ),
)

# Motifs indiquant que l'énoncé définit un contrôle / référentiel ou une politique publique gérée par AWS (et non l'état privé d'un compte)
_CONTROL_DEFINITION_CONTEXT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:le\s+contr[oô]le\s+prowler|ce\s+contr[oô]le\s+v[eé]rifie|d[eé]finition\s+prowler|"
        r"prowler\s+check|this\s+check\s+(?:verifies|checks|ensures)|recommandation\s+cis|cis\s+benchmark|"
        r"aws[-\s]managed\s+(?:iam\s+)?policy|politique\s+(?:iam\s+)?g[eé]r[eé]e\s+par\s+aws)\b",
        re.IGNORECASE,
    ),
)

# Identifiants concrets d'infrastructure / runtime qui forcent toujours le statut état réel AWS
_HARD_LIVE_STATE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    _LIVE_AWS_STATE_PATTERNS[0],
    _LIVE_AWS_STATE_PATTERNS[1],
    _LIVE_AWS_STATE_PATTERNS[2],
)

# Motifs détectant qu'une affirmation prétend une obligation/impossibilité technique stricte AWS
_AWS_TECHNICAL_MANDATE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:"
        r"aws\s+(?:oblige|impose|interdit|requiert|exige|bloque\s+toujours|emp[eê]che\s+techniquement|refuse\s+toujours)|"
        r"techniquement\s+(?:obligatoire|impossible|requis|exig[eé]|interdit)\s+(?:dans|par)\s+aws|"
        r"(?:obligatoire|exig[eé]e?|interdite?|impos[eé]e?)\s+par\s+aws|"
        r"il\s+est\s+impossible\s+(?:dans|avec)\s+aws\s+de\s+cr[eé]er|"
        r"aws\s+(?:technically\s+)?(?:requires?|mandates?|enforces?|forbids?|prohibits?|disallows?)|"
        r"(?:technically\s+)?(?:enforced|required|mandatory|forbidden|prohibited)\s+(?:by|in)\s+aws"
        r")\b",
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
    authority_level: Optional[str] = None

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
        if self.authority_level is None:
            object.__setattr__(
                self, "authority_level", SOURCE_AUTHORITY_LEVELS[self.source_type]
            )
        elif self.authority_level not in ALLOWED_AUTHORITY_LEVELS:
            raise ValueError(
                f"Niveau d'autorité non autorisé : '{self.authority_level}'. "
                f"Attendu parmi {sorted(ALLOWED_AUTHORITY_LEVELS)}."
            )

    def to_trace_dict(self, relevance_score: Optional[float] = None) -> Dict[str, Any]:
        """Sérialise la référence et l'extrait documentaire pour le résultat du RAG."""
        payload: Dict[str, Any] = {
            "doc_id": self.doc_id,
            "source_type": self.source_type,
            "authority_level": self.authority_level,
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
        bm25_k1: float = 1.5,
        bm25_b: float = 0.75,
    ) -> None:
        self._chunks: List[DocumentChunk] = list(chunks or [])
        self.min_relevance_score = float(min_relevance_score)
        self.bm25_k1 = float(bm25_k1)
        self.bm25_b = float(bm25_b)
        self._doc_term_freqs: List[Counter[str]] = []
        self._doc_lengths: List[int] = []
        self._doc_freq: Counter[str] = Counter()
        self._avg_doc_len: float = 0.0
        self._rebuild_bm25_index()

    def _chunk_indexable_text(self, chunk: DocumentChunk) -> str:
        return " ".join(
            part
            for part in (
                chunk.title,
                chunk.content,
                chunk.section or "",
                " ".join(chunk.tags),
            )
            if part
        )

    def _rebuild_bm25_index(self) -> None:
        """Construit l'index inversé BM25 Okapi (TF, DF, longueurs de documents) en mémoire."""
        self._doc_term_freqs = []
        self._doc_lengths = []
        self._doc_freq = Counter()
        total_len = 0
        for chunk in self._chunks:
            terms = _tokenize_list(self._chunk_indexable_text(chunk))
            tf = Counter(terms)
            self._doc_term_freqs.append(tf)
            doc_len = len(terms)
            self._doc_lengths.append(doc_len)
            total_len += doc_len
            for term in tf.keys():
                self._doc_freq[term] += 1
        self._avg_doc_len = (total_len / len(self._chunks)) if self._chunks else 0.0

    @property
    def chunks(self) -> Tuple[DocumentChunk, ...]:
        """Retourne les extraits enregistrés en lecture seule."""
        return tuple(self._chunks)

    def add_chunk(self, chunk: DocumentChunk) -> None:
        """Ajoute un extrait documentaire validé à la base et met à jour l'index BM25."""
        if not isinstance(chunk, DocumentChunk):
            raise TypeError("chunk doit être une instance de DocumentChunk.")
        self._chunks.append(chunk)
        self._rebuild_bm25_index()

    @classmethod
    def from_json_file(
        cls,
        file_path: Union[str, Path],
        *,
        min_relevance_score: float = DEFAULT_MIN_RELEVANCE_SCORE,
    ) -> "KnowledgeBase":
        """Charge une ``KnowledgeBase`` depuis un fichier JSON local (liste d'objets ou ``{"chunks": [...]}``)."""
        path = Path(file_path)
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            records = raw.get("chunks") or raw.get("documents") or []
        elif isinstance(raw, list):
            records = raw
        else:
            records = []
        return cls.from_dicts(records, min_relevance_score=min_relevance_score)

    @classmethod
    def from_directory(
        cls,
        directory: Union[str, Path],
        *,
        min_relevance_score: float = DEFAULT_MIN_RELEVANCE_SCORE,
    ) -> "KnowledgeBase":
        """Charge et fusionne tous les fichiers ``*.json`` d'un répertoire local de connaissances."""
        dir_path = Path(directory)
        if not dir_path.exists() or not dir_path.is_dir():
            return cls([], min_relevance_score=min_relevance_score)
        all_records: List[Mapping[str, Any]] = []
        for json_file in sorted(dir_path.glob("*.json")):
            raw = json.loads(json_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                records = raw.get("chunks") or raw.get("documents") or []
            elif isinstance(raw, list):
                records = raw
            else:
                records = []
            all_records.extend(r for r in records if isinstance(r, Mapping))
        return cls.from_dicts(all_records, min_relevance_score=min_relevance_score)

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
                    authority_level=_optional_clean_str(rec.get("authority_level")),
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

        n_docs = len(self._chunks)
        avgdl = self._avg_doc_len if self._avg_doc_len > 0 else 1.0
        k1 = self.bm25_k1
        b = self.bm25_b

        # Précalcul de l'IDF BM25 lissé (positif même sur de petites bases) pour les termes de la requête
        query_idf: Dict[str, float] = {}
        max_possible_bm25 = 0.0
        for term in query_tokens:
            df = self._doc_freq.get(term, 0)
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            query_idf[term] = idf
            # Borne supérieure asymptotique par terme lorsque TF -> infini : idf * (k1 + 1)
            max_possible_bm25 += idf * (k1 + 1.0)
        if max_possible_bm25 <= 0.0:
            max_possible_bm25 = 1.0

        scored: List[Tuple[DocumentChunk, float]] = []
        for idx, chunk in enumerate(self._chunks):
            if chunk.source_type == SOURCE_NIST_NVD and not allow_nvd:
                continue

            tf_map = self._doc_term_freqs[idx]
            doc_len = self._doc_lengths[idx]
            if not tf_map or doc_len <= 0:
                continue

            overlap = query_tokens & set(tf_map.keys())
            if not overlap:
                continue

            query_coverage = len(overlap) / len(query_tokens)

            # Un minimum strict de recouvrement lexical est requis avant tout bonus
            # pour éviter de retenir une source hors sujet du même service.
            if len(overlap) < 2 and query_coverage < 0.34:
                continue

            # Score BM25 Okapi normalisé dans [0, 1] + pondération de couverture
            raw_bm25 = 0.0
            norm_len_factor = 1.0 - b + b * (doc_len / avgdl)
            for term in overlap:
                tf = tf_map[term]
                idf = query_idf[term]
                raw_bm25 += idf * ((tf * (k1 + 1.0)) / (tf + k1 * norm_len_factor))

            bm25_normalized = min(1.0, raw_bm25 / max_possible_bm25)
            lexical_score = (0.75 * bm25_normalized) + (0.25 * query_coverage)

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


def _resolve_control_claim_with_proper_polarity(
    *,
    llm_claim: Optional[str],
    reported_mismatch: Optional[str],
    llm_summary: Optional[str],
    control_name: Optional[str],
) -> Tuple[Optional[str], str, bool]:
    """Résout l'énoncé exact à soumettre au RAG pour ``CONTROL_MISINTERPRETATION`` sans inverser la polarité."""
    if llm_claim:
        return llm_claim, "llm_claim", False

    ctrl_label = control_name or "Prowler"

    if reported_mismatch:
        fr_match = re.search(
            r"\b(?:le\s+llm|l'[eé]valuation|la\s+proposition)\s+"
            r"(?:interpr[eè]te(?:\s+[àa]\s+tort)?|confond|consid[eè]re|traite)\s+"
            r"(?:le\s+contr[oô]le(?:\s+[^\s]+)?\s+)?(?:comme\s+)?(?:une\s+v[eé]rification\s+(?:de\s+l'|du\s+|de\s+|d')?)?"
            r"(.+?)\s+(?:alors\s+que|tandis\s+que|au\s+lieu\s+de|contrairement\s+[àa])\b",
            reported_mismatch,
            flags=re.IGNORECASE,
        )
        if fr_match:
            wrong_topic = fr_match.group(1).strip(" .,:;'\"")
            if wrong_topic:
                prefix = "l'" if re.match(r"^[aeiouyéèêàâîïôûh]", wrong_topic, re.IGNORECASE) else ""
                if re.match(r"^(?:le|la|les|l'|un|une|des)\b", wrong_topic, re.IGNORECASE):
                    prefix = ""
                return (
                    f"Le contrôle Prowler {ctrl_label} vérifie {prefix}{wrong_topic}.",
                    "extracted_llm_hypothesis",
                    False,
                )

        en_match = re.search(
            r"\b(?:the\s+llm|llm|proposal)\s+"
            r"(?:misinterprets|interprets|treats|considers)\s+"
            r"(?:the\s+(?:control|check)(?:\s+[^\s]+)?\s+)?as\s+(?:checking\s+|verifying\s+|a\s+check\s+for\s+)?"
            r"(.+?)\s+(?:whereas|while|instead\s+of|contrary\s+to)\b",
            reported_mismatch,
            flags=re.IGNORECASE,
        )
        if en_match:
            wrong_topic = en_match.group(1).strip(" .,:;'\"")
            if wrong_topic:
                return (
                    f"Prowler check {ctrl_label} verifies {wrong_topic}.",
                    "extracted_llm_hypothesis",
                    False,
                )

        is_meta_mismatch = bool(
            re.search(
                r"\b(?:mauvaise\s+interpr[eé]tation|interpr[eé]tation\s+erron[eé]e|"
                r"incoh[eé]rence\s+entre\s+l'interpr[eé]tation\s+du\s+llm|"
                r"le\s+llm\s+(?:interpr[eè]te|confond|pr[eé]sente|conclut)|"
                r"control\s+misinterpretation|the\s+llm\s+misinterprets)\b",
                reported_mismatch,
                flags=re.IGNORECASE,
            )
        )
        if is_meta_mismatch:
            quoted = re.findall(r'"([^"]+)"|«\s*([^»]+?)\s*»', reported_mismatch)
            for q_pair in quoted:
                candidate_quote = (q_pair[0] or q_pair[1]).strip()
                if candidate_quote:
                    return candidate_quote, "quoted_llm_claim", False
            if llm_summary:
                return llm_summary, "llm_global_summary", False
            return reported_mismatch, "unresolvable_meta_mismatch", True

        return reported_mismatch, "control_mismatch", False

    if llm_summary:
        return llm_summary, "llm_global_summary", False

    return None, "none", False


def _is_short_context_metadata(text: str) -> bool:
    """Détecte une métadonnée scalaire courte d'événement (ex. ``severity: LOW``, ``status_code: FAIL``)."""
    return _SHORT_CONTEXT_METADATA_PATTERN.match(text) is not None


def extract_claims_from_alert(alert: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Identifie précisément les affirmations à soumettre au RAG pour une alerte."""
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
        is_unresolvable_meta_mismatch: bool = False,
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
                "is_short_context_metadata": _is_short_context_metadata(cleaned),
                "is_unresolvable_meta_mismatch": is_unresolvable_meta_mismatch,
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
                    resolved_text, resolved_origin, is_meta = (
                        _resolve_control_claim_with_proper_polarity(
                            llm_claim=_optional_clean_str(item.get("llm_claim")),
                            reported_mismatch=_optional_clean_str(item.get("reported_mismatch")),
                            llm_summary=_optional_clean_str(item.get("llm_global_summary")),
                            control_name=ctrl_name,
                        )
                    )
                    if resolved_text:
                        _add_claim(
                            resolved_text,
                            origin=resolved_origin,
                            control_name=ctrl_name,
                            is_unresolvable_meta_mismatch=is_meta,
                        )
                elif isinstance(item, str):
                    ctrl_name = _optional_clean_str(alert.get("control_name")) or rule_id
                    resolved_text, resolved_origin, is_meta = (
                        _resolve_control_claim_with_proper_polarity(
                            llm_claim=None,
                            reported_mismatch=item,
                            llm_summary=None,
                            control_name=ctrl_name,
                        )
                    )
                    if resolved_text:
                        _add_claim(
                            resolved_text,
                            origin=resolved_origin,
                            control_name=ctrl_name,
                            is_unresolvable_meta_mismatch=is_meta,
                        )
        if not claims and description:
            ctrl_name = _optional_clean_str(alert.get("control_name")) or rule_id
            resolved_text, resolved_origin, is_meta = (
                _resolve_control_claim_with_proper_polarity(
                    llm_claim=None,
                    reported_mismatch=description,
                    llm_summary=None,
                    control_name=ctrl_name,
                )
            )
            if resolved_text:
                _add_claim(
                    resolved_text,
                    origin=resolved_origin,
                    control_name=ctrl_name,
                    is_unresolvable_meta_mismatch=is_meta,
                )

    else:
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

    verification_limits: List[str] = [
        "La vérification RAG porte uniquement sur les connaissances techniques et définitions "
        "documentaires, jamais sur la configuration réelle en vigueur sur le compte AWS."
    ]

    # Garde-fou 1 (exécuté AVANT toute recherche documentaire et AVANT tout appel LLM) :
    # une affirmation portant sur l'état réel d'une ressource ou d'un compte AWS ne peut
    # jamais être confirmée ou réfutée par la seule documentation générale.
    retrieved_by_claim: Dict[str, List[Tuple[DocumentChunk, float]]] = {}
    all_retrieved_chunks: Dict[str, Tuple[DocumentChunk, float]] = {}
    document_claims: List[Dict[str, Any]] = []

    has_substantive_claims = any(not c.get("is_short_context_metadata") for c in claims)

    for claim in claims:
        if claim.get("is_short_context_metadata"):
            _append_unique(
                verification_limits,
                (
                    f"Métadonnée courte de contexte '{claim['claim_text']}' ignorée par la recherche "
                    "documentaire RAG (relève du formatage littéral de l'événement et non d'une règle technique)."
                ),
            )
            continue

        if claim.get("is_unresolvable_meta_mismatch"):
            _append_unique(
                verification_limits,
                (
                    f"Énoncé méta de mauvaise interprétation sans affirmation LLM isolable "
                    f"('{claim['claim_text']}') : maintien prudent en INCONCLUSIVE pour éviter "
                    "toute inversion de polarité."
                ),
            )
            continue

        if claim["requires_live_aws_state"]:
            _append_unique(
                verification_limits,
                (
                    f"L'affirmation '{claim['claim_text']}' porte sur l'état réel d'une ressource ou "
                    "d'un snapshot AWS : la documentation générale ne peut pas prouver la "
                    "configuration effective du compte (aucune recherche ni appel LLM effectué)."
                ),
            )
            continue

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
        if matches:
            document_claims.append(claim)
        for chunk, score in matches:
            prev = all_retrieved_chunks.get(chunk.doc_id)
            if prev is None or score > prev[1]:
                all_retrieved_chunks[chunk.doc_id] = (chunk, score)

    # Évaluation des seules affirmations techniques disposant d'au moins un passage pertinent
    llm_evaluations_map: Optional[Dict[str, Dict[str, Any]]] = None
    if llm_verifier is not None and document_claims:
        llm_evaluations_map, llm_error = _invoke_and_parse_llm_verifier(
            llm_verifier=llm_verifier,
            alert=alert,
            evidence_context=evidence_context,
            claims=document_claims,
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

        # Garde-fou 0 : métadonnée courte de contexte (ex. "severity: LOW")
        if claim.get("is_short_context_metadata"):
            meta_eval = {
                "claim_id": cid,
                "claim": claim_text,
                "axis": claim.get("axis"),
                "verdict": VERDICT_INCONCLUSIVE,
                "is_context_metadata": True,
                "explanation": (
                    "Métadonnée scalaire courte du contexte d'événement (non vérifiable par documentation générale)."
                ),
                "supporting_doc_ids": [],
            }
            claim_evaluations.append(meta_eval)
            if not has_substantive_claims:
                unverifiable_claims.append(meta_eval)
            continue

        # Garde-fou 0-bis : méta-constat de mauvaise interprétation non décomposable
        if claim.get("is_unresolvable_meta_mismatch"):
            eval_item = {
                "claim_id": cid,
                "claim": claim_text,
                "axis": claim.get("axis"),
                "verdict": VERDICT_INCONCLUSIVE,
                "explanation": (
                    "Constat méta de mauvaise interprétation sans proposition LLM isolable : "
                    "maintenu en INCONCLUSIVE pour empêcher une confirmation inversée."
                ),
                "supporting_doc_ids": [],
            }
            unverifiable_claims.append(eval_item)
            claim_evaluations.append(eval_item)
            continue

        # Garde-fou 1 (déjà filtré avant recherche/LLM) : restitution en ordre d'origine
        if claim["requires_live_aws_state"]:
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

        # Obtention de l'évaluation brute (LLM validé ou heuristique documentaire déterministe conservatrice)
        if llm_evaluations_map is not None:
            raw_eval = llm_evaluations_map[cid]
            verdict = raw_eval["verdict"]
            explanation = raw_eval["explanation"]
            raw_cited_ids = raw_eval["doc_ids"]
            invalid_doc_ids = [d for d in raw_cited_ids if d not in valid_chunk_map]
            if invalid_doc_ids:
                _append_unique(
                    verification_limits,
                    (
                        f"Référence(s) documentaire(s) non pertinente(s) ou inventée(s) écartée(s) "
                        f"pour '{cid}' : {', '.join(invalid_doc_ids)}."
                    ),
                )
            cited_ids = list(dict.fromkeys(d for d in raw_cited_ids if d in valid_chunk_map))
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
                    f"Sources documentaires contradictoires ou nuancées détectées pour l'affirmation : '{claim_text}'.",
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

        # Garde-fou 5 : distinguer autorité technique AWS, définition Prowler et recommandation CIS.
        # Ni CIS_BENCHMARK (BEST_PRACTICE) ni PROWLER_CONTROL (CONTROL_DEFINITION) — même combinés —
        # ne peuvent confirmer ou réfuter seuls une prétendue obligation/contrainte technique AWS.
        if verdict in (VERDICT_CONFIRMED, VERDICT_REFUTED) and claim["claims_aws_technical_mandate"]:
            cited_authorities = {
                valid_chunk_map[d][0].authority_level
                or SOURCE_AUTHORITY_LEVELS.get(valid_chunk_map[d][0].source_type)
                for d in cited_ids
            }
            if AUTHORITY_TECHNICAL_BEHAVIOR not in cited_authorities:
                _append_unique(
                    verification_limits,
                    "Une recommandation CIS Benchmark ou une définition de contrôle Prowler "
                    "ne constitue pas une obligation ou contrainte technique du moteur AWS : "
                    "verdict refusé sans source AWS_OFFICIAL (TECHNICAL_BEHAVIOR).",
                )
                verdict = VERDICT_INCONCLUSIVE
                explanation = (
                    "Les sources citées relèvent uniquement de bonnes pratiques CIS Benchmark "
                    "et/ou de définitions Prowler, sans source technique officielle AWS."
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
                # Une alerte réfutée par la documentation n'est pas résolue :
                # elle reste en attente de revue humaine / réévaluation Agent 3.
                alert["alert_status"] = ALERT_STATUS_RAG_REFUTED
                alert["verification_required"] = True
                alert["human_review_required"] = True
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

    if has_pending_automated:
        assessment["assessment_status"] = ASSESSMENT_STATUS_PENDING_VERIFICATION
        if reasons:
            assessment["inconclusive_reason"] = " ; ".join(reasons)
        else:
            assessment.pop("inconclusive_reason", None)
    elif has_inconclusive_blocker or has_refuted:
        assessment["assessment_status"] = ASSESSMENT_STATUS_INCONCLUSIVE
        if reasons:
            assessment["inconclusive_reason"] = " ; ".join(reasons)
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
    seen_claim_ids: Set[str] = set()
    duplicate_claim_ids: Set[str] = set()
    partial_warnings: List[str] = []

    for entry in raw_evals:
        if not isinstance(entry, Mapping):
            _append_unique(
                partial_warnings,
                "Certaines entrées de 'claim_evaluations' du LLM étaient malformées.",
            )
            continue

        cid = _optional_clean_str(entry.get("claim_id"))
        verdict = (_optional_clean_str(entry.get("verdict")) or "").upper()
        explanation = _optional_clean_str(entry.get("explanation") or entry.get("justification"))
        raw_docs = entry.get("supporting_doc_ids")
        if raw_docs is None and "doc_ids" in entry:
            raw_docs = entry.get("doc_ids")

        if not cid or verdict not in VALID_VERDICTS or not explanation:
            _append_unique(
                partial_warnings,
                "Entrée LLM incomplète (claim_id, verdict valide ou explication manquants).",
            )
            continue

        if cid in seen_claim_ids:
            duplicate_claim_ids.add(cid)
            parsed_map.pop(cid, None)
            _append_unique(
                partial_warnings,
                f"Réponse LLM ambiguë : 'claim_id' dupliqué ('{cid}') -> repli en INCONCLUSIVE.",
            )
            continue
        seen_claim_ids.add(cid)

        # Validation stricte de conflicting_sources (éviter bool("false") == True)
        conflicting_flag = False
        if "conflicting_sources" in entry and entry.get("conflicting_sources") is not None:
            raw_conflict = entry.get("conflicting_sources")
            if not isinstance(raw_conflict, bool):
                _append_unique(
                    partial_warnings,
                    f"Champ 'conflicting_sources' invalide pour '{cid}' (booléen attendu) -> repli en INCONCLUSIVE.",
                )
                continue
            conflicting_flag = raw_conflict

        # Validation stricte de supporting_doc_ids / doc_ids
        doc_ids: List[str] = []
        if raw_docs is not None:
            if not isinstance(raw_docs, list):
                _append_unique(
                    partial_warnings,
                    f"Champ 'supporting_doc_ids' invalide pour '{cid}' (liste attendue) ; références ignorées.",
                )
            else:
                for item in raw_docs:
                    if isinstance(item, str) and item.strip():
                        doc_ids.append(item.strip())
                    else:
                        _append_unique(
                            partial_warnings,
                            f"Entrée non textuelle ou vide dans 'supporting_doc_ids' pour '{cid}' ignorée.",
                        )

        parsed_map[cid] = {
            "verdict": verdict,
            "explanation": explanation,
            "doc_ids": doc_ids,
            "conflicting_sources": conflicting_flag,
        }

    if duplicate_claim_ids:
        for dup_id in duplicate_claim_ids:
            parsed_map.pop(dup_id, None)

    combined_warning = " ; ".join(partial_warnings) if partial_warnings else None
    if not parsed_map:
        msg = (
            combined_warning
            or "Aucune évaluation d'affirmation valide dans la réponse LLM : repli en INCONCLUSIVE."
        )
        return None, msg

    return parsed_map, combined_warning


_NEGATION_TOKENS: Set[str] = {
    "ne", "pas", "non", "jamais", "aucun", "aucune", "sans", "interdit",
    "impossible", "desactive", "disabled", "not", "never", "no", "cannot",
    "false", "faux", "unencrypted", "inactive",
}


_NUANCE_OR_CLAUSE_NEGATION_PATTERN = re.compile(
    r"\b(?:sans|without|sauf|except|unless|seulement\s+si|uniquement(?:\s+si)?|"
    r"only(?:\s+(?:if|when))?|mais|however|contrairement|myth|faux|incorrect|errone)\b",
    re.IGNORECASE,
)


def _has_negation_polarity(text: str) -> bool:
    """Détecte la polarité négative principale d'un énoncé court sans faux positif ('n'importe')."""
    lowered = _strip_accents(text.lower())
    # Évite le faux positif courant sur "n'importe"
    lowered = re.sub(r"\bn'importe\b", "", lowered)
    if re.search(
        r"\b(?:n'(?!est\s+autre)[a-z]+\s+pas|ne\s+(?:\w+\s+){1,2}(?:pas|plus|jamais|aucune?)|"
        r"n'est\s+pas|ne\s+sont\s+pas|non\s+(?:autorise|active|chiffre|supporte|requis|configure)|"
        r"is\s+not|are\s+not|does\s+not|do\s+not|not\s+(?:enabled|allowed|required|supported|encrypted)|"
        r"cannot|can't|never|jamais|aucune?)\b",
        lowered,
    ):
        return True
    tokens = set(re.findall(r"[a-z0-9_]+", lowered))
    return bool(tokens & {"disabled", "desactive", "interdit", "impossible", "false", "faux", "unencrypted"})


def _claim_is_stated(claim_text: str, sentence: str) -> bool:
    """Vrai si la phrase contient l'affirmation mot pour mot, à la ponctuation près."""
    def flat(text: str) -> str:
        return " " + " ".join(re.findall(r"[a-z0-9_]+", _strip_accents(text.lower()))) + " "

    return flat(claim_text) in flat(sentence)


def _deterministic_compare_claim_with_chunks(
    claim_text: str,
    matches: Sequence[Tuple[DocumentChunk, float]],
) -> Dict[str, Any]:
    """Compare de manière STRICTEMENT CONSERVATRICE une affirmation aux passages retenus.

    Utilisé lorsque aucun callback LLM externe n'est injecté (mode hors-ligne).
    Règles de prudence :
    - Une simple similarité lexicale ou une différence de polarité sur une phrase
      complexe/nuancée ne produit jamais ``CONFIRMED`` ni ``REFUTED``.
    - Toute nuance ou contradiction intra-document ou inter-documents produit
      ``INCONCLUSIVE`` avec ``conflicting_sources=True``.
    - Sans correspondance très forte et non ambiguë, retourne ``INCONCLUSIVE``.
    """
    claim_tokens = _tokenize(claim_text) - _NEGATION_TOKENS
    if len(claim_tokens) < 3:
        return {
            "verdict": VERDICT_INCONCLUSIVE,
            "explanation": "Affirmation trop courte ou générique pour conclure sans vérificateur sémantique.",
            "doc_ids": [],
            "conflicting_sources": False,
        }

    claim_norm = _strip_accents(claim_text.lower())
    claim_has_complex_clause = bool(_NUANCE_OR_CLAUSE_NEGATION_PATTERN.search(claim_norm))
    claim_neg = _has_negation_polarity(claim_text)

    supporting_ids: List[str] = []
    refuting_ids: List[str] = []
    ambiguous_ids: List[str] = []

    for chunk, _ in matches:
        sentences = [
            s.strip()
            for s in re.split(r"(?<=[.!?])\s+|\n+", chunk.content)
            if s and s.strip()
        ] or [chunk.content]

        chunk_supports = False
        chunk_refutes = False

        chunk_context_tokens = _tokenize(
            " ".join(
                part
                for part in (
                    chunk.title,
                    chunk.rule_id or "",
                    "prowler" if chunk.source_type == SOURCE_PROWLER_CONTROL else "",
                )
                if part
            )
        ) - _NEGATION_TOKENS

        for sentence in sentences:
            raw_sent_tokens = _tokenize(sentence) - _NEGATION_TOKENS
            if not raw_sent_tokens:
                continue
            # Exige au moins 3 termes propres dans la phrase elle-même avant d'y associer
            # le titre/rule_id du document (résout l'anaphore "Ce contrôle..." sans bruit).
            if len(claim_tokens & raw_sent_tokens) >= 3:
                sent_tokens = raw_sent_tokens | chunk_context_tokens
            else:
                sent_tokens = raw_sent_tokens
            overlap = claim_tokens & sent_tokens
            coverage = len(overlap) / len(claim_tokens)

            # Seuil élevé pour écarter tout passage seulement vaguement apparenté
            if coverage < 0.70 or len(overlap) < 4:
                continue

            sent_norm = _strip_accents(sentence.lower())
            sent_neg = _has_negation_polarity(sentence)
            sent_has_nuance = bool(_NUANCE_OR_CLAUSE_NEGATION_PATTERN.search(sent_norm))

            # Phrase complexe ou nuancée -> trop risqué pour un comparateur lexical
            if claim_has_complex_clause or sent_has_nuance:
                chunk_supports = True
                chunk_refutes = True
                continue

            if claim_neg != sent_neg:
                # Une négation directe avec très fort recouvrement constitue une réfutation candidate
                if coverage >= 0.75 and len(overlap) >= 5:
                    chunk_refutes = True
                else:
                    chunk_supports = True
                    chunk_refutes = True
            else:
                # Confirmation uniquement si la quasi-totalité des termes clés est retrouvée
                # La similarité lexicale ne suffit pas : l'affirmation doit figurer telle
                # quelle dans la phrase (mêmes nombres, conditions et négations).
                if coverage >= 0.80 and len(overlap) >= 5:
                    if _claim_is_stated(claim_text, sentence):
                        chunk_supports = True
                    elif set(re.findall(r"\d+", claim_text)) - set(re.findall(r"\d+", sentence)):
                        chunk_supports = chunk_refutes = True

        # Ne jamais laisser une réfutation écraser silencieusement un support dans le même chunk
        if chunk_supports and chunk_refutes:
            ambiguous_ids.append(chunk.doc_id)
        elif chunk_refutes:
            refuting_ids.append(chunk.doc_id)
        elif chunk_supports:
            supporting_ids.append(chunk.doc_id)

    if ambiguous_ids or (supporting_ids and refuting_ids):
        conflict_docs = list(dict.fromkeys(supporting_ids + refuting_ids + ambiguous_ids))
        has_inter_conflict = bool(supporting_ids and refuting_ids)
        return {
            "verdict": VERDICT_INCONCLUSIVE,
            "explanation": (
                "Les passages récupérés présentent des formulations contradictoires ou nuancées ; "
                "l'analyse déterministe conservatrice maintient le verdict à INCONCLUSIVE."
            ),
            "doc_ids": conflict_docs,
            "conflicting_sources": has_inter_conflict,
        }

    if refuting_ids:
        return {
            "verdict": VERDICT_REFUTED,
            "explanation": "L'affirmation est directement contredite par la documentation technique de référence.",
            "doc_ids": list(dict.fromkeys(refuting_ids)),
            "conflicting_sources": False,
        }

    if supporting_ids:
        return {
            "verdict": VERDICT_CONFIRMED,
            "explanation": "L'affirmation est directement soutenue par la documentation technique de référence.",
            "doc_ids": list(dict.fromkeys(supporting_ids)),
            "conflicting_sources": False,
        }

    return {
        "verdict": VERDICT_INCONCLUSIVE,
        "explanation": (
            "Les passages récupérés ne présentent pas de correspondance suffisamment forte et "
            "non ambiguë pour confirmer ou réfuter l'affirmation."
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
    """Agrège les conclusions par affirmation en un verdict global strictement prudent.

    Règles :
    - Sources contradictoires -> ``INCONCLUSIVE``.
    - Toutes les affirmations ``CONFIRMED`` -> ``CONFIRMED``.
    - Toutes les affirmations ``REFUTED`` -> ``REFUTED``.
    - Tout mélange de verdicts ou présence d'au moins une affirmation ``INCONCLUSIVE``
      -> ``INCONCLUSIVE`` (les verdicts individuels sont intégralement conservés).
    """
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
            f"Les {total} affirmation(s) examinée(s) sont contredites par la documentation pertinente.",
        )

    if (confirmed_claims and refuted_claims) or (unverifiable_claims and (confirmed_claims or refuted_claims)):
        return (
            VERDICT_INCONCLUSIVE,
            (
                f"Conclusions mixtes ou partielles : le verdict global reste INCONCLUSIVE "
                f"({len(confirmed_claims)} confirmée(s), {len(refuted_claims)} réfutée(s), "
                f"{len(unverifiable_claims)} non vérifiable(s))."
            ),
        )

    return (
        VERDICT_INCONCLUSIVE,
        "Les sources documentaires disponibles ne permettent pas de conclure sur les affirmations examinées.",
    )



# ---------------------------------------------------------------------------
# Adaptateur LLM OpenAI injectable (optionnel, zéro appel réseau en test)
# ---------------------------------------------------------------------------

_OPENAI_RAG_SYSTEM_PROMPT = (
    "Tu es le vérificateur documentaire RAG d'un auditeur de sécurité AWS. "
    "Tu dois évaluer chaque affirmation technique fournie UNIQUEMENT à partir des passages "
    "documentaires fournis dans 'passages'. "
    "Règles strictes : "
    "1) Ne cite que des 'doc_id' présents dans 'passages'. "
    "2) Ne conclus jamais sur l'état réel d'un compte AWS privé. "
    "3) Ne confonds jamais une recommandation CIS_BENCHMARK ou un contrôle PROWLER_CONTROL "
    "avec une obligation technique imposée par AWS (AWS_OFFICIAL). "
    "4) En cas de doute, de sources contradictoires ou d'absence de preuve claire, réponds INCONCLUSIVE. "
    "Réponds UNIQUEMENT avec un objet JSON valide au format : "
    '{"claim_evaluations": [{"claim_id": "claim_1", "verdict": "CONFIRMED|REFUTED|INCONCLUSIVE", '
    '"explanation": "...", "supporting_doc_ids": ["doc_id"], "conflicting_sources": false}]}'
)


# Un texte court pourrait être un nom isolé : il n'est pas considéré comme un extrait public.
_MIN_PUBLIC_EXTRACT_LENGTH = 30
_WITHHELD_EXPLANATION = (
    "Affirmation en texte libre non transmise au LLM externe (confidentialité) : à vérifier localement."
)


def _is_public_extract(claim_text: str, passages: Sequence[Mapping[str, Any]]) -> bool:
    """Vrai si l'affirmation figure mot pour mot dans un passage de la base documentaire."""
    def normalize(text: Any) -> str:
        return " ".join(str(text).split()).casefold()

    claim = normalize(claim_text).rstrip(" .;:!?")
    if len(claim) < _MIN_PUBLIC_EXTRACT_LENGTH:
        return False
    pattern = rf"(?<!\w){re.escape(claim)}(?!\w)"
    return any(
        re.search(pattern, normalize(value))
        for passage in passages
        for value in passage.values()
        if isinstance(value, str)
    )


def _build_external_payload(payload: Mapping[str, Any]) -> Tuple[Dict[str, Any], List[str], str]:
    """
    Reconstruit l'envoi au LLM externe à partir de champs autorisés uniquement.

    Retourne l'envoi, les claim_id retenus localement et le resource_id réel.
    """
    def only(pattern: str, value: Any) -> Optional[str]:
        return value if isinstance(value, str) and re.fullmatch(pattern, value) else None

    context = payload.get("evidence_context")
    context = context if isinstance(context, Mapping) else {}
    claims: List[Dict[str, Any]] = []
    withheld: List[str] = []
    for claim in payload.get("claims") or []:
        if _is_public_extract(claim["claim_text"], claim["passages"]):
            claims.append({key: claim[key] for key in ("claim_id", "claim_text", "passages")})
        else:
            withheld.append(claim["claim_id"])

    external = {
        "target_ref": only(r"(?:finding|drift):\d+", payload.get("target_ref")),
        "resource_id": "resource-1" if payload.get("resource_id") else None,
        "rule_id": only(r"[A-Za-z0-9_.-]{1,128}", payload.get("rule_id")),
        "alert_type": only(r"[A-Z_]{1,64}", payload.get("alert_type")),
        "evidence_context": {
            "axes_concerned": [a for a in context.get("axes_concerned") or [] if a in ("G", "E", "I")],
            "treat_as_unverified_not_false": bool(context.get("treat_as_unverified_not_false")),
        },
        "claims": claims,
    }
    return external, withheld, str(payload.get("resource_id") or "")


def build_openai_rag_verifier(
    *,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    api_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    timeout: float = 30.0,
    load_env: bool = True,
    http_post: Optional[Callable[..., Any]] = None,
) -> Optional[LLMVerifierCallback]:
    """Construit un callback ``llm_verifier`` compatible Gemini (``GEMINI_API_KEY``).

    Retourne ``None`` si aucune clé API n'est disponible, ce qui permet à
    ``verify_alert_with_rag()`` / ``verify_agent4_alerts()`` de basculer
    automatiquement en mode déterministe hors-ligne.

    Le paramètre ``http_post`` permet d'injecter un mock en tests unitaires
    sans effectuer aucun appel réseau.
    """
    if load_env and api_key is None:
        try:
            from dotenv import load_dotenv  # type: ignore[import-not-found]

            load_dotenv(
                dotenv_path=Path(__file__).resolve().parents[1] / ".env",
                override=False,
            )
        except Exception:
            pass

    if api_key is not None:
        resolved_key = api_key.strip()
    else:
        resolved_key = (os.getenv("GEMINI_API_KEY") or "").strip().strip('"').strip("'")
    if not resolved_key:
        return None

    resolved_model = (
        model
        or os.getenv("GEMINI_MODEL")
        or os.getenv("MODEL")
        or "gemini-3.5-flash-lite"
    ).strip().strip('"').strip("'")

    def _verifier(prompt_payload: Dict[str, Any]) -> str:
        external, withheld, resource_id = _build_external_payload(prompt_payload)
        local_evaluations = [
            {"claim_id": cid, "verdict": VERDICT_INCONCLUSIVE, "explanation": _WITHHELD_EXPLANATION,
             "supporting_doc_ids": []}
            for cid in withheld
        ]
        if not external["claims"]:
            return json.dumps({"claim_evaluations": local_evaluations}, ensure_ascii=False)

        post_fn = http_post
        if post_fn is None:
            import requests  # type: ignore[import-untyped]

            post_fn = requests.post

        headers = {
            "Authorization": f"Bearer {resolved_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": resolved_model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": _OPENAI_RAG_SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(external, ensure_ascii=False),
                },
            ],
        }
        response = post_fn(api_url, headers=headers, json=body, timeout=timeout)
        if hasattr(response, "raise_for_status"):
            response.raise_for_status()
        data = response.json()
        choices = data.get("choices") if isinstance(data, Mapping) else None
        if not isinstance(choices, list) or not choices:
            raise ValueError("Réponse Gemini sans champ 'choices'.")
        message = choices[0].get("message") if isinstance(choices[0], Mapping) else None
        content = message.get("content") if isinstance(message, Mapping) else None
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Réponse Gemini sans contenu textuel.")
        if resource_id:  # rétabli en local, avec l'échappement JSON
            real = json.dumps(resource_id, ensure_ascii=False)[1:-1]
            content = re.sub(r"(?<![A-Za-z0-9])resource-1(?!\d)", lambda _: real, content, flags=re.IGNORECASE)
        if not withheld:
            return content
        try:
            parsed = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", content.strip()))
            received = [e for e in parsed["claim_evaluations"] if e.get("claim_id") not in withheld]
        except Exception:
            return content  # réponse malformée : traitée par l'appelant
        return json.dumps({"claim_evaluations": received + local_evaluations}, ensure_ascii=False)

    return _verifier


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
    """Indique si l'énoncé porte sur l'état concret d'une ressource AWS privée d'un compte."""
    if any(pat.search(text) is not None for pat in _HARD_LIVE_STATE_PATTERNS):
        return True
    if any(pat.search(text) is not None for pat in _CONTROL_DEFINITION_CONTEXT_PATTERNS):
        return False
    if _AWS_PUBLIC_MANAGED_ARN_PATTERN.search(text) is not None or _AWS_PUBLIC_POLICY_NAMES_PATTERN.search(text) is not None:
        if not re.search(r"\b(?:notre|mon|nos|mes|our|my)\b", text, flags=re.IGNORECASE):
            return False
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


def _tokenize_list(text: str) -> List[str]:
    """Découpe un texte en liste ordonnée de lemmes simplifiés FR/EN (préserve les fréquences TF pour BM25)."""
    normalized = _strip_accents(text.lower())
    raw_tokens = re.findall(r"[a-z0-9_]{2,}", normalized)
    tokens: List[str] = []
    for tok in raw_tokens:
        if tok in _STOPWORDS:
            continue
        # Normalisation légère des pluriels simples pour améliorer l'appariement FR/EN
        stem = tok.rstrip("s") if len(tok) > 4 and tok.endswith("s") else tok
        if stem and stem not in _STOPWORDS:
            tokens.append(stem)
    return tokens


def _tokenize(text: str) -> Set[str]:
    """Découpe un texte en ensemble de lemmes simplifiés FR/EN."""
    return set(_tokenize_list(text))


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