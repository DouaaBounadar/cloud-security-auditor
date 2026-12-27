"""Orchestrateur global du pipeline d'audit multi-agents (Agent 1 -> Agent 2 -> Agent 3 -> Agent 4).

Relie proprement les 4 agents et la persistance SQLite (``database.py``) :
1. Agent 1 (``run_cartography``) + persistance (``save_cartography_result``) ;
2. Agent 2 (``run_analysis``) : détection de drift + import des findings Prowler OCSF ;
3. Agent 3 (``evaluate_run_risks``) : calcul des scores G/E/I (déterministe + LLM optionnel) ;
4. Agent 4 (``run_agent4_verification``) : détection d'alertes, vérification RAG (BM25 +
   OpenAI optionnel) et collecte ciblée Agent 1 bornée (anti-boucle).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

from agents.agent1_cartographe import run_cartography
from agents.agent2_analyste import detect_drift, run_analysis
from agents.agent3_evaluateur import evaluate_run_risks
from agents.agent4_orchestrator import DEFAULT_KB_DIRECTORY, run_agent4_verification
from agents.agent4_rag_verifier import KnowledgeBase, LLMVerifierCallback
from database import (
    get_connection,
    init_db,
    save_agent2_status,
    merge_targeted_cartography_into_run,
    save_agent4_result,
    save_cartography_result,
)


def _build_global_summary(
    *,
    run_id: Optional[int],
    snapshot_id: Optional[int],
    agent1_result: Optional[Mapping[str, Any]],
    agent2_result: Optional[Mapping[str, Any]],
    agent3_result: Optional[Mapping[str, Any]],
    agent4_result: Mapping[str, Any],
) -> Dict[str, Any]:
    """Construit une synthèse globale prête pour le CLI ou l'interface Streamlit."""
    a4_summary = agent4_result.get("summary", {}) if isinstance(agent4_result, Mapping) else {}
    resources_count = (
        len(agent1_result.get("resources", []))
        if isinstance(agent1_result, Mapping) and isinstance(agent1_result.get("resources"), list)
        else None
    )
    findings_count = (
        agent2_result.get("security_analysis", {}).get("summary", {}).get("total")
        if isinstance(agent2_result, Mapping)
        else None
    )
    assessments_count = (
        len(agent3_result.get("assessments", []))
        if isinstance(agent3_result, Mapping) and isinstance(agent3_result.get("assessments"), list)
        else a4_summary.get("total_assessments", 0)
    )

    return {
        "run_id": run_id,
        "snapshot_id": snapshot_id,
        "agent1_status": (
            agent1_result.get("scan_metadata", {}).get("status")
            if isinstance(agent1_result, Mapping)
            else "SKIPPED"
        ),
        "resources_collected": resources_count,
        "findings_imported": findings_count,
        "assessments_evaluated": assessments_count,
        "agent4": a4_summary,
    }


def _refresh_drifts(
    run_id: int, snapshot_id: int, baseline_name: str, db_path: Union[str, Path, None]
) -> Dict[str, Any]:
    """Recalcule les dérives non approuvées ; les anciennes ne sont retirées qu'après succès."""
    with get_connection(db_path) as conn:
        old = [row[0] for row in conn.execute(
            "SELECT id FROM drifts WHERE run_id = ? AND is_approved = 0", (run_id,))]
    result = detect_drift(
        run_id=run_id, snapshot_id=snapshot_id, baseline_name=baseline_name,
        save_to_db=True, db_path=db_path,
    )
    with get_connection(db_path) as conn:
        conn.executemany("DELETE FROM drifts WHERE id = ?", [(i,) for i in old])
    return result


def run_full_audit(
    *,
    session: Any | None = None,
    services: Sequence[str] | None = None,
    regions: Sequence[str] | None = None,
    prowler_file: Union[str, Path, None] = None,
    baseline_name: str = "default",
    is_simulated: bool = False,
    use_llm_agent3: bool = True,
    use_openai_agent4: bool = False,
    max_items_agent3: Optional[int] = None,
    enable_targeted_collection: bool = False,
    max_collection_passes: int = 1,
    save_to_db: bool = True,
    db_path: Union[str, Path, None] = None,
    knowledge_base: Optional[KnowledgeBase] = None,
    kb_directory: Union[str, Path] = DEFAULT_KB_DIRECTORY,
    llm_verifier: Optional[LLMVerifierCallback] = None,
    # Hooks injectables pour les tests unitaires hors-ligne
    cartography_fn: Callable[..., Dict[str, Any]] = run_cartography,
    save_cartography_fn: Callable[..., Dict[str, int]] = save_cartography_result,
    analysis_fn: Callable[..., Dict[str, Any]] = run_analysis,
    evaluation_fn: Callable[..., Dict[str, Any]] = evaluate_run_risks,
    merge_targeted_fn: Callable[..., Dict[str, Any]] = merge_targeted_cartography_into_run,
) -> Dict[str, Any]:
    """Exécute le pipeline complet Agent 1 -> Agent 2 -> Agent 3 -> Agent 4."""
    if save_to_db:
        init_db(db_path)

    # 1. Agent 1 : Cartographie AWS + persistance SQLite
    agent1_result = cartography_fn(session=session, services=services, regions=regions)
    persisted = save_cartography_fn(
        agent1_result,
        is_simulated=is_simulated,
        db_path=db_path,
    )
    run_id = persisted["run_id"]
    snapshot_id = persisted["snapshot_id"]

    # 2. Agent 2 : Drift vs baseline + import Prowler OCSF
    agent2_result = analysis_fn(
        run_id=run_id,
        snapshot_id=snapshot_id,
        prowler_file=prowler_file,
        baseline_name=baseline_name,
        save_to_db=save_to_db,
        db_path=db_path,
    )
    if save_to_db:
        save_agent2_status(run_id, agent2_result, db_path=db_path)

    # 3. Agent 3 : Évaluation des risques G/E/I
    agent3_result = evaluation_fn(
        run_id=run_id,
        use_llm=use_llm_agent3,
        max_items=max_items_agent3,
        save_to_db=save_to_db,
        replace_existing=True,
        db_path=db_path,
    )

    # 4. Agent 4 : Détection d'alertes, RAG et collecte ciblée bornée (optionnelle)
    collection_runner = None
    reevaluation_runner = None
    if enable_targeted_collection:
        def _targeted_collection(args: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal agent1_result
            targeted_scan = cartography_fn(
                session=session,
                services=args.get("services"),
                regions=args.get("regions"),
            )
            # Fusion dans le run courant : c'est lui qu'Agent 3 réévalue ensuite.
            merged = dict(merge_targeted_fn(run_id, snapshot_id, targeted_scan, db_path=db_path))
            agent1_result = merged.pop("payload", agent1_result)
            # Les dérives calculées avant la collecte ne décrivent plus le run fusionné.
            if save_to_db and merge_targeted_fn is merge_targeted_cartography_into_run:
                agent2_result["drift_analysis"] = _refresh_drifts(
                    run_id, snapshot_id, baseline_name, db_path)
                save_agent2_status(run_id, agent2_result, db_path=db_path)
            return {
                "status": targeted_scan.get("scan_metadata", {}).get("status", "ERROR"),
                "persisted": merged,
            }

        def _reevaluate_agent3(
            _prev_agent3: Mapping[str, Any], _col_results: List[Dict[str, Any]]
        ) -> Mapping[str, Any]:
            nonlocal agent3_result
            agent3_result = evaluation_fn(
                run_id=run_id,
                use_llm=use_llm_agent3,
                max_items=max_items_agent3,
                save_to_db=save_to_db,
                replace_existing=True,
                db_path=db_path,
            )
            return agent3_result

        collection_runner = _targeted_collection
        reevaluation_runner = _reevaluate_agent3

    agent4_result = run_agent4_verification(
        agent3_result,
        knowledge_base=knowledge_base,
        kb_directory=kb_directory,
        llm_verifier=llm_verifier,
        use_openai=use_openai_agent4,
        collection_runner=collection_runner,
        reevaluation_runner=reevaluation_runner,
        max_collection_passes=max_collection_passes,
    )
    if save_to_db:
        save_agent4_result(run_id, agent4_result, db_path=db_path)

    summary = _build_global_summary(
        run_id=run_id,
        snapshot_id=snapshot_id,
        agent1_result=agent1_result,
        agent2_result=agent2_result,
        agent3_result=agent3_result,
        agent4_result=agent4_result,
    )

    return {
        "run_id": run_id,
        "snapshot_id": snapshot_id,
        "agent1": agent1_result,
        "agent2": agent2_result,
        "agent3": agent3_result,
        "agent4": agent4_result,
        "summary": summary,
    }


def run_verification_for_existing_run(
    run_id: int,
    *,
    use_llm_agent3: bool = False,
    use_openai_agent4: bool = False,
    max_items_agent3: Optional[int] = None,
    save_to_db: bool = True,
    db_path: Union[str, Path, None] = None,
    knowledge_base: Optional[KnowledgeBase] = None,
    kb_directory: Union[str, Path] = DEFAULT_KB_DIRECTORY,
    llm_verifier: Optional[LLMVerifierCallback] = None,
    evaluation_fn: Callable[..., Dict[str, Any]] = evaluate_run_risks,
) -> Dict[str, Any]:
    """Relance Agent 3 + Agent 4 sur un ``run_id`` déjà persisté en base SQLite."""
    agent3_result = evaluation_fn(
        run_id=run_id,
        use_llm=use_llm_agent3,
        max_items=max_items_agent3,
        save_to_db=save_to_db,
        replace_existing=True,
        db_path=db_path,
    )
    agent4_result = run_agent4_verification(
        agent3_result,
        knowledge_base=knowledge_base,
        kb_directory=kb_directory,
        llm_verifier=llm_verifier,
        use_openai=use_openai_agent4,
    )
    if save_to_db:
        save_agent4_result(run_id, agent4_result, db_path=db_path)
    summary = _build_global_summary(
        run_id=run_id,
        snapshot_id=None,
        agent1_result=None,
        agent2_result=None,
        agent3_result=agent3_result,
        agent4_result=agent4_result,
    )
    return {
        "run_id": run_id,
        "agent3": agent3_result,
        "agent4": agent4_result,
        "summary": summary,
    }