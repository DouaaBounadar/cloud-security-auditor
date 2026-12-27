"""Orchestrateur unifié de l'Agent 4 (Détection -> RAG -> Collecte ciblée Agent 1 -> Réévaluation).

Fournit un point d'entrée unique ``run_agent4_verification()`` qui coordonne :
1. ``detect_alerts()`` sur la sortie d'Agent 3 ;
2. ``verify_agent4_alerts()`` sur la Knowledge Base locale (BM25) avec vérificateur
   OpenAI optionnel ou mode déterministe hors-ligne ;
3. Exécution contrôlée (1 passe maximum par défaut, garde-fou anti-boucle) des
   collectes ciblées Agent 1 si des alertes ``PENDING_COLLECTION`` sont présentes,
   suivie d'une réévaluation Agent 3 puis d'une vérification finale Agent 4.

Aucune dépendance réseau ou AWS obligatoire : tous les exécuteurs externes
(``llm_verifier``, ``collection_runner``, ``reevaluation_runner``) sont injectables.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from agents.agent4_alert_detector import (
    ALERT_STATUS_PENDING_COLLECTION,
    ASSESSMENT_STATUS_INCONCLUSIVE,
    ASSESSMENT_STATUS_PENDING_VERIFICATION,
    ASSESSMENT_STATUS_VALIDATED,
    ROUTE_AGENT1_COLLECTION,
    detect_alerts,
)
from agents.agent4_rag_verifier import (
    KnowledgeBase,
    LLMVerifierCallback,
    build_openai_rag_verifier,
    verify_agent4_alerts,
)

# Callback exécutant une collecte ciblée Agent 1 à partir de run_cartography_args
CollectionRunnerCallback = Callable[[Dict[str, Any]], Dict[str, Any]]

# Callback relançant Agent 3 à partir de l'état courant et des résultats de collecte Agent 1
ReevaluationRunnerCallback = Callable[
    [Mapping[str, Any], List[Dict[str, Any]]], Mapping[str, Any]
]

DEFAULT_KB_DIRECTORY = Path(__file__).resolve().parents[1] / "data" / "knowledge_base"


def _extract_pending_collection_requests(
    assessments: Sequence[Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Extrait et déduplique les requêtes de collecte Agent 1 en attente."""
    requests: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()

    for assessment in assessments:
        if not isinstance(assessment, Mapping):
            continue
        for alert in assessment.get("alerts", []):
            if not isinstance(alert, Mapping):
                continue
            if (
                alert.get("alert_status") != ALERT_STATUS_PENDING_COLLECTION
                or alert.get("verification_route") != ROUTE_AGENT1_COLLECTION
            ):
                continue
            col_req = alert.get("collection_request")
            if not isinstance(col_req, Mapping):
                continue
            args = col_req.get("run_cartography_args")
            if not isinstance(args, Mapping):
                continue

            dedup_key = json.dumps(args, sort_keys=True, ensure_ascii=False)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            requests.append(
                {
                    "target_ref": assessment.get("target_ref"),
                    "alert_id": alert.get("alert_id"),
                    "run_cartography_args": dict(args),
                }
            )
    return requests


def _build_summary(
    *,
    assessments: Sequence[Mapping[str, Any]],
    collection_passes_executed: int,
    max_collection_passes: int,
    rag_mode: str,
    kb_chunks_count: int,
    stopped_reason: Optional[str],
) -> Dict[str, Any]:
    """Construit un résumé agrégé déterministe de l'exécution d'Agent 4."""
    status_counts = {
        ASSESSMENT_STATUS_VALIDATED: 0,
        ASSESSMENT_STATUS_INCONCLUSIVE: 0,
        ASSESSMENT_STATUS_PENDING_VERIFICATION: 0,
    }
    route_counts: Dict[str, int] = {}
    total_alerts = 0
    requires_human_review_count = 0

    for item in assessments:
        if not isinstance(item, Mapping):
            continue
        st = str(item.get("assessment_status", ""))
        if st in status_counts:
            status_counts[st] += 1
        if item.get("requires_human_review"):
            requires_human_review_count += 1
        for alert in item.get("alerts", []):
            if not isinstance(alert, Mapping):
                continue
            total_alerts += 1
            route = str(alert.get("verification_route", "UNKNOWN"))
            route_counts[route] = route_counts.get(route, 0) + 1

    return {
        "total_assessments": len(assessments),
        "status_counts": status_counts,
        "total_alerts": total_alerts,
        "alerts_by_route": route_counts,
        "requires_human_review_count": requires_human_review_count,
        "collection_passes_executed": collection_passes_executed,
        "max_collection_passes": max_collection_passes,
        "collection_stopped_reason": stopped_reason,
        "rag_mode": rag_mode,
        "kb_chunks_count": kb_chunks_count,
    }


def run_agent4_verification(
    agent3_result: Mapping[str, Any],
    *,
    knowledge_base: Optional[KnowledgeBase] = None,
    kb_directory: Union[str, Path] = DEFAULT_KB_DIRECTORY,
    llm_verifier: Optional[LLMVerifierCallback] = None,
    use_openai: bool = False,
    collection_runner: Optional[CollectionRunnerCallback] = None,
    reevaluation_runner: Optional[ReevaluationRunnerCallback] = None,
    max_collection_passes: int = 1,
    top_k_per_claim: int = 4,
) -> Dict[str, Any]:
    """Exécute le pipeline complet d'Agent 4 avec garde-fou anti-boucle."""
    safe_max_passes = max(0, int(max_collection_passes))
    kb = (
        knowledge_base
        if knowledge_base is not None
        else KnowledgeBase.from_directory(kb_directory)
    )

    resolved_llm = llm_verifier
    if resolved_llm is None and use_openai:
        resolved_llm = build_openai_rag_verifier()
    rag_mode = "llm" if resolved_llm is not None else "deterministic"

    current_agent3: Mapping[str, Any] = agent3_result
    detected = detect_alerts(current_agent3)
    verified = verify_agent4_alerts(
        detected,
        kb,
        llm_verifier=resolved_llm,
        top_k_per_claim=top_k_per_claim,
    )

    collection_history: List[Dict[str, Any]] = []
    passes_executed = 0
    stopped_reason: Optional[str] = None

    while True:
        pending_requests = _extract_pending_collection_requests(verified)
        if not pending_requests:
            break

        if collection_runner is None or reevaluation_runner is None:
            stopped_reason = "runners_not_configured"
            break

        if passes_executed >= safe_max_passes:
            stopped_reason = "max_collection_passes_reached"
            break

        pass_results: List[Dict[str, Any]] = []
        for req in pending_requests:
            args = req["run_cartography_args"]
            try:
                col_out = collection_runner(args)
                pass_results.append(
                    {
                        "target_ref": req["target_ref"],
                        "alert_id": req["alert_id"],
                        "run_cartography_args": args,
                        "status": "OK",
                        "result": col_out,
                    }
                )
            except Exception as exc:
                pass_results.append(
                    {
                        "target_ref": req["target_ref"],
                        "alert_id": req["alert_id"],
                        "run_cartography_args": args,
                        "status": "ERROR",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )

        passes_executed += 1
        collection_history.append(
            {
                "pass_number": passes_executed,
                "requests_count": len(pending_requests),
                "results": pass_results,
            }
        )

        # Réévaluation Agent 3 puis nouvelle passe Agent 4 (détection + RAG).
        # En cas d'échec, le résultat initial est conservé tel quel.
        try:
            reevaluated = reevaluation_runner(current_agent3, pass_results)
            verified = verify_agent4_alerts(
                detect_alerts(reevaluated),
                kb,
                llm_verifier=resolved_llm,
                top_k_per_claim=top_k_per_claim,
            )
            current_agent3 = reevaluated
        except Exception as exc:
            stopped_reason = f"reevaluation_failed: {type(exc).__name__}"
            break

    summary = _build_summary(
        assessments=verified,
        collection_passes_executed=passes_executed,
        max_collection_passes=safe_max_passes,
        rag_mode=rag_mode,
        kb_chunks_count=len(kb.chunks),
        stopped_reason=stopped_reason,
    )

    return {
        "run_id": current_agent3.get("run_id") if isinstance(current_agent3, Mapping) else None,
        "assessments": verified,
        "collection_history": collection_history,
        "summary": summary,
    }