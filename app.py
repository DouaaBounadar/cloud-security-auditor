"""Console SOC Multi-Agents — Interface Streamlit moderne pour Cloud Security Auditor."""

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import streamlit as st

from agents.agent4_orchestrator import DEFAULT_KB_DIRECTORY, run_agent4_verification
from agents.agent4_rag_verifier import KnowledgeBase
from database import init_db, list_recent_runs
from orchestrator import run_full_audit, run_verification_for_existing_run

st.set_page_config(
    page_title="Cloud Security Auditor — SOC Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PROJECT_ROOT = Path(__file__).resolve().parent
SAMPLE_RUN1_PATH = PROJECT_ROOT / "data" / "agent3_result_run1_sample.json"
DEFAULT_SERVICES = ["iam", "s3", "ec2", "kms", "logs", "lambda", "cloudtrail"]


# ---------------------------------------------------------------------------
# Design System & CSS (Thème Cyber / SOC Moderne)
# ---------------------------------------------------------------------------

CUSTOM_CSS = """
<style>
    /* Espacement principal */
    .block-container {
        padding-top: 1.6rem !important;
        padding-bottom: 3rem !important;
        max-width: 1440px;
    }

    /* Bannière Hero */
    .hero-card {
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 60%, #0f2942 100%);
        border: 1px solid rgba(56, 189, 248, 0.25);
        border-radius: 16px;
        padding: 1.5rem 1.8rem;
        margin-bottom: 1.25rem;
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.35);
    }
    .hero-eyebrow {
        color: #38bdf8;
        font-size: 0.76rem;
        font-weight: 700;
        letter-spacing: 0.1em;
        text-transform: uppercase;
        margin-bottom: 0.35rem;
    }
    .hero-title {
        color: #f8fafc;
        font-size: 1.85rem;
        font-weight: 800;
        margin: 0 0 0.35rem 0;
        line-height: 1.2;
    }
    .hero-sub {
        color: #94a3b8;
        font-size: 0.95rem;
        margin: 0;
    }

    /* Grille Pipeline 4 Agents */
    .pipeline-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 0.85rem;
        margin-bottom: 1.35rem;
    }
    @media (max-width: 992px) {
        .pipeline-grid { grid-template-columns: repeat(2, 1fr); }
    }
    .agent-step {
        background: rgba(30, 41, 59, 0.65);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 12px;
        padding: 0.9rem 1.05rem;
        transition: border-color 0.2s ease;
    }
    .agent-step.active {
        border-color: rgba(56, 189, 248, 0.55);
        background: linear-gradient(180deg, rgba(14, 116, 144, 0.18) 0%, rgba(30, 41, 59, 0.75) 100%);
    }
    .agent-num {
        font-size: 0.72rem;
        font-weight: 700;
        color: #38bdf8;
        text-transform: uppercase;
        letter-spacing: 0.08em;
    }
    .agent-name {
        font-size: 0.98rem;
        font-weight: 700;
        color: #f1f5f9;
        margin: 0.15rem 0;
    }
    .agent-desc {
        font-size: 0.8rem;
        color: #94a3b8;
        margin: 0;
        line-height: 1.35;
    }

    /* Cartes KPI */
    .kpi-grid {
        display: grid;
        grid-template-columns: repeat(5, 1fr);
        gap: 0.85rem;
        margin: 0.5rem 0 1.4rem 0;
    }
    @media (max-width: 1100px) {
        .kpi-grid { grid-template-columns: repeat(2, 1fr); }
    }
    .kpi-card {
        background: #131c2e;
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-left: 4px solid #38bdf8;
        border-radius: 12px;
        padding: 0.95rem 1.1rem;
    }
    .kpi-card.green { border-left-color: #10b981; }
    .kpi-card.amber { border-left-color: #f59e0b; }
    .kpi-card.red { border-left-color: #ef4444; }
    .kpi-card.purple { border-left-color: #a855f7; }
    .kpi-label {
        color: #94a3b8;
        font-size: 0.76rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    .kpi-value {
        color: #f8fafc;
        font-size: 1.75rem;
        font-weight: 800;
        margin-top: 0.2rem;
        line-height: 1.1;
    }
    .kpi-sub {
        color: #64748b;
        font-size: 0.75rem;
        margin-top: 0.25rem;
    }

    /* Badges Pilules */
    .pill {
        display: inline-block;
        padding: 0.2rem 0.62rem;
        border-radius: 999px;
        font-size: 0.73rem;
        font-weight: 700;
        letter-spacing: 0.03em;
        margin-right: 0.35rem;
        vertical-align: middle;
    }
    .pill-green { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.35); }
    .pill-amber { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); }
    .pill-red { background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.35); }
    .pill-blue { background: rgba(56, 189, 248, 0.16); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.35); }
    .pill-purple { background: rgba(168, 85, 247, 0.16); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.35); }
    .pill-slate { background: rgba(148, 163, 184, 0.14); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.28); }

    /* Cartes d'alerte & Sources RAG */
    .alert-box {
        background: rgba(15, 23, 42, 0.75);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 12px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.85rem;
    }
    .source-card {
        background: rgba(30, 41, 59, 0.55);
        border-left: 3px solid #38bdf8;
        border-radius: 8px;
        padding: 0.65rem 0.9rem;
        margin-top: 0.5rem;
        font-size: 0.85rem;
    }
    .source-excerpt {
        color: #cbd5e1;
        font-size: 0.82rem;
        margin-top: 0.35rem;
        line-height: 1.45;
    }
    .context-bar {
        background: rgba(30, 41, 59, 0.55);
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 12px;
        padding: 0.85rem 1.1rem;
        margin-bottom: 1rem;
        display: flex;
        flex-wrap: wrap;
        gap: 1.2rem;
        align-items: center;
        justify-content: space-between;
    }
    .mono {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.82rem;
        color: #e2e8f0;
        background: rgba(15, 23, 42, 0.8);
        padding: 0.15rem 0.45rem;
        border-radius: 6px;
        border: 1px solid rgba(148, 163, 184, 0.2);
    }
</style>
"""


# ---------------------------------------------------------------------------
# Utilitaires d'affichage
# ---------------------------------------------------------------------------


@st.cache_resource(show_spinner=False)
def _load_local_kb_stats() -> Dict[str, Any]:
    """Charge la Knowledge Base locale pour afficher ses statistiques réelles."""
    kb = KnowledgeBase.from_directory(DEFAULT_KB_DIRECTORY)
    counts = Counter(c.source_type for c in kb.chunks)
    return {
        "total": len(kb.chunks),
        "by_source": dict(counts),
        "chunks": [c.to_trace_dict() for c in kb.chunks],
    }


def _pill_html(label: str, variant: str = "slate") -> str:
    safe = html.escape(str(label))
    return f'<span class="pill pill-{variant}">{safe}</span>'


def _status_pill(status: str) -> str:
    mapping = {
        "VALIDATED": "green",
        "RAG_CONFIRMED": "green",
        "CONFIRMED": "green",
        "INCONCLUSIVE": "amber",
        "RAG_INCONCLUSIVE": "amber",
        "HUMAN_REVIEW_REQUIRED": "purple",
        "RAG_REFUTED": "red",
        "REFUTED": "red",
        "PENDING_VERIFICATION": "blue",
        "PENDING_COLLECTION": "blue",
        "UNVERIFIABLE_TECHNICAL": "slate",
    }
    return _pill_html(status, mapping.get(status, "slate"))


def _route_pill(route: str) -> str:
    mapping = {
        "RAG": "blue",
        "HUMAN_REVIEW": "purple",
        "AGENT1_COLLECTION": "amber",
        "NONE": "green",
    }
    return _pill_html(f"Route : {route}", mapping.get(route, "slate"))


def _relative_path(path: Path) -> str:
    try:
        return path.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return path.name


def _extract_meta(item: Dict[str, Any]) -> Dict[str, str]:
    """Extrait proprement resource_id et rule_id d'une évaluation Agent 4."""
    factors = item.get("factors") if isinstance(item.get("factors"), dict) else {}
    resource_id = item.get("resource_id") or factors.get("resource_id") or "—"
    rule_id = item.get("rule_id") or factors.get("rule_id") or "—"
    if (resource_id == "—" or rule_id == "—") and item.get("alerts"):
        first = item["alerts"][0]
        if resource_id == "—":
            resource_id = first.get("resource_id") or "—"
        if rule_id == "—":
            rule_id = first.get("rule_id") or "—"
    return {
        "target_ref": str(item.get("target_ref", "N/A")),
        "resource_id": str(resource_id),
        "rule_id": str(rule_id),
    }


# ---------------------------------------------------------------------------
# Composants visuels
# ---------------------------------------------------------------------------


def _render_header(mode: str, use_openai: bool, kb_stats: Dict[str, Any]) -> None:
    engine_badge = (
        _pill_html("RAG : BM25 + OpenAI gpt-4o", "green")
        if use_openai
        else _pill_html("RAG : BM25 Déterministe (Offline)", "blue")
    )
    kb_badge = _pill_html(f"Knowledge Base : {kb_stats['total']} fiches actives", "slate")
    mode_badge = _pill_html(mode, "purple")

    st.markdown(
        f"""
        <div class="hero-card">
            <div class="hero-eyebrow">Architecture Multi-Agents • Sécurité Cloud AWS</div>
            <div class="hero-title">🛡️ Cloud Security Auditor — Console SOC</div>
            <p class="hero-sub">
                Audit automatisé, détection de dérives, évaluation des risques G/E/I et vérification anti-hallucination par RAG documentaire.
            </p>
            <div style="margin-top: 0.9rem;">
                {mode_badge} {engine_badge} {kb_badge}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    a1_active = "active" if mode == "Audit complet AWS" else ""
    a2_active = "active" if mode == "Audit complet AWS" else ""
    a3_active = "active" if mode in ("Audit complet AWS", "Run existant (SQLite)") else ""
    a4_active = "active"

    st.markdown(
        f"""
        <div class="pipeline-grid">
            <div class="agent-step {a1_active}">
                <div class="agent-num">Agent 01</div>
                <div class="agent-name">Cartographe AWS</div>
                <p class="agent-desc">Collecte Boto3 normalisée (IAM, S3, EC2, KMS, Logs, Lambda, CloudTrail).</p>
            </div>
            <div class="agent-step {a2_active}">
                <div class="agent-num">Agent 02</div>
                <div class="agent-name">Analyste Drift & OCSF</div>
                <p class="agent-desc">Comparaison avec la baseline approuvée et ingestion des findings Prowler.</p>
            </div>
            <div class="agent-step {a3_active}">
                <div class="agent-num">Agent 03</div>
                <div class="agent-name">Évaluateur G / E / I</div>
                <p class="agent-desc">Calcul de Gravité, Exposition et Impact avec réconciliation de contexte.</p>
            </div>
            <div class="agent-step {a4_active}">
                <div class="agent-num">Agent 04</div>
                <div class="agent-name">Vérificateur & RAG</div>
                <p class="agent-desc">Détection de contradictions, vérification BM25/LLM et routage intelligent.</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_kpi_cards(summary: Dict[str, Any]) -> None:
    status_counts = summary.get("status_counts", {})
    total = summary.get("total_assessments", 0)
    validated = status_counts.get("VALIDATED", 0)
    inconclusive = status_counts.get("INCONCLUSIVE", 0)
    pending = status_counts.get("PENDING_VERIFICATION", 0)
    human = summary.get("requires_human_review_count", 0)
    total_alerts = summary.get("total_alerts", 0)
    rag_mode = "OpenAI gpt-4o" if summary.get("rag_mode") == "llm" else "Déterministe"

    st.markdown(
        f"""
        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Évaluations auditées</div>
                <div class="kpi-value">{total}</div>
                <div class="kpi-sub">{total_alerts} alerte(s) inspectée(s)</div>
            </div>
            <div class="kpi-card green">
                <div class="kpi-label">Validées (Validated)</div>
                <div class="kpi-value">{validated}</div>
                <div class="kpi-sub">Conformes & sans blocage</div>
            </div>
            <div class="kpi-card amber">
                <div class="kpi-label">Inconclusive / Pending</div>
                <div class="kpi-value">{inconclusive + pending}</div>
                <div class="kpi-sub">{inconclusive} inconclusive • {pending} en attente</div>
            </div>
            <div class="kpi-card purple">
                <div class="kpi-label">Revue Humaine</div>
                <div class="kpi-value">{human}</div>
                <div class="kpi-sub">Escalade prudente auditeur</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Moteur RAG actif</div>
                <div class="kpi-value" style="font-size: 1.25rem; margin-top: 0.45rem;">{rag_mode}</div>
                <div class="kpi-sub">{summary.get('kb_chunks_count', 0)} sources indexées BM25</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_alert_card(idx: int, alert: Dict[str, Any]) -> None:
    alert_type = str(alert.get("alert_type", "ALERT"))
    route = str(alert.get("verification_route", "UNKNOWN"))
    a_status = str(alert.get("alert_status", "UNKNOWN"))
    desc = html.escape(str(alert.get("description", "")))

    st.markdown(
        f"""
        <div class="alert-box">
            <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.5rem; margin-bottom:0.55rem;">
                <div>
                    {_pill_html(f"#{idx} • {alert_type}", "slate")}
                    {_route_pill(route)}
                </div>
                <div>{_status_pill(a_status)}</div>
            </div>
            <div style="color:#e2e8f0; font-size:0.9rem; line-height:1.45;">{desc}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if "rag_verification" in alert and isinstance(alert["rag_verification"], dict):
        rv = alert["rag_verification"]
        verdict = str(rv.get("verdict", "INCONCLUSIVE"))
        justif = html.escape(str(rv.get("justification", "")))

        st.markdown(
            f"**Verdict documentaire RAG :** {_status_pill(verdict)} "
            f"<span style='color:#cbd5e1; font-size:0.88rem;'>{justif}</span>",
            unsafe_allow_html=True,
        )

        sources = rv.get("sources_used", [])
        if sources:
            for src in sources:
                doc_id = html.escape(str(src.get("doc_id", "")))
                s_type = html.escape(str(src.get("source_type", "")))
                title = html.escape(str(src.get("title", "")))
                score = src.get("relevance_score", "—")
                excerpt = html.escape(str(src.get("excerpt", "")))
                ref = html.escape(str(src.get("reference", "")))
                st.markdown(
                    f"""
                    <div class="source-card">
                        <div style="display:flex; justify-content:space-between; flex-wrap:wrap;">
                            <span><span class="mono">{doc_id}</span> &nbsp; {_pill_html(s_type, "blue")} <strong>{title}</strong></span>
                            <span style="color:#38bdf8; font-weight:700;">Score BM25 : {score}</span>
                        </div>
                        <div class="source-excerpt">« {excerpt} »</div>
                        <div style="color:#64748b; font-size:0.75rem; margin-top:0.25rem;">Réf : {ref}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        claim_evals = rv.get("claim_evaluations", [])
        limits = rv.get("verification_limits", [])
        cols = st.columns(2)
        if claim_evals:
            with cols[0].popover(f"🔎 Affirmations analysées ({len(claim_evals)})"):
                for ce in claim_evals:
                    st.markdown(
                        f"- **`{ce.get('claim_id')}`** [{ce.get('verdict')}] : {ce.get('claim')}\n"
                        f"  *{ce.get('explanation', '')}*"
                    )
        if limits:
            with cols[1].popover(f"🛡️ Garde-fous & limites ({len(limits)})"):
                for lim in limits:
                    st.caption(f"• {lim}")

    if alert.get("collection_request"):
        with st.popover("📡 Requête de collecte ciblée pour Agent 1"):
            st.json(alert["collection_request"])


def _render_results_workspace(agent4_result: Dict[str, Any], run_label: str) -> None:
    summary = agent4_result.get("summary", {})
    assessments: List[Dict[str, Any]] = agent4_result.get("assessments", [])

    _render_kpi_cards(summary)

    tab_overview, tab_details, tab_human, tab_kb = st.tabs(
        [
            "📊 Vue Synthétique",
            "🔍 Inspection Détaillée & RAG",
            f"👤 File de Revue Humaine ({summary.get('requires_human_review_count', 0)})",
            "📚 Base Documentaire & Export",
        ]
    )

    # --- Onglet 1 : Vue synthétique tabulaire ---
    with tab_overview:
        rows: List[Dict[str, Any]] = []
        for item in assessments:
            meta = _extract_meta(item)
            alerts = item.get("alerts", [])
            rag_verdicts = [
                a["rag_verification"]["verdict"]
                for a in alerts
                if isinstance(a, dict) and isinstance(a.get("rag_verification"), dict)
            ]
            rows.append(
                {
                    "Cible": meta["target_ref"],
                    "Statut Final": item.get("assessment_status", "UNKNOWN"),
                    "Revue Humaine": "Oui" if item.get("requires_human_review") else "Non",
                    "Nb Alertes": len(alerts),
                    "Verdicts RAG": ", ".join(rag_verdicts) if rag_verdicts else "—",
                    "Contrôle / Règle": meta["rule_id"],
                    "Ressource AWS": meta["resource_id"],
                }
            )
        if rows:
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.info("Aucune évaluation disponible dans ce run.")

        routes = summary.get("alerts_by_route", {})
        if routes:
            st.markdown("##### Répartition des alertes par route de vérification")
            r_cols = st.columns(max(len(routes), 1))
            for idx, (r_name, r_count) in enumerate(routes.items()):
                r_cols[idx].metric(f"Route {r_name}", r_count)

    # --- Onglet 2 : Inspection détaillée avec filtres ---
    with tab_details:
        f_col1, f_col2 = st.columns([2, 2])
        with f_col1:
            selected_statuses = st.multiselect(
                "Filtrer par statut",
                options=["VALIDATED", "INCONCLUSIVE", "PENDING_VERIFICATION"],
                default=["VALIDATED", "INCONCLUSIVE", "PENDING_VERIFICATION"],
            )
        with f_col2:
            search_query = st.text_input(
                "Rechercher une cible, ressource ou règle",
                placeholder="Ex: finding:4, AdministratorAccess, lowercase, s3...",
            ).strip().lower()

        filtered = []
        for item in assessments:
            if item.get("assessment_status") not in selected_statuses:
                continue
            if search_query:
                blob = json.dumps(item, ensure_ascii=False).lower()
                if search_query not in blob:
                    continue
            filtered.append(item)

        st.caption(f"{len(filtered)} évaluation(s) affichée(s) sur {len(assessments)}.")

        for item in filtered:
            meta = _extract_meta(item)
            st_status = str(item.get("assessment_status", "UNKNOWN"))
            alerts = item.get("alerts", [])
            human_tag = " • 👤 Revue humaine" if item.get("requires_human_review") else ""
            title = f"{meta['target_ref']}  |  {meta['rule_id']}  —  [{st_status}]{human_tag}"

            with st.expander(title, expanded=(st_status != "VALIDATED")):
                st.markdown(
                    f"**Statut :** {_status_pill(st_status)} &nbsp; "
                    f"**Ressource :** <span class='mono'>{html.escape(meta['resource_id'])}</span> &nbsp; "
                    f"**Règle :** <span class='mono'>{html.escape(meta['rule_id'])}</span>",
                    unsafe_allow_html=True,
                )
                if item.get("inconclusive_reason"):
                    st.warning(f"**Synthèse de blocage / prudence :** {item['inconclusive_reason']}")

                if not alerts:
                    st.success("Aucune anomalie détectée sur cette évaluation.")
                else:
                    st.markdown("##### Alertes & Vérifications")
                    for idx, al in enumerate(alerts, start=1):
                        _render_alert_card(idx, al)

    # --- Onglet 3 : File dédiée à l'auditeur humain ---
    with tab_human:
        human_items = [a for a in assessments if a.get("requires_human_review")]
        if not human_items:
            st.success("Aucune évaluation ne requiert d'intervention humaine sur ce run.")
        else:
            st.info(
                f"{len(human_items)} évaluation(s) nécessitent une décision d'auditeur "
                "(donnée AWS hors périmètre, permission refusée ou contradiction réfutée par la documentation)."
            )
            for item in human_items:
                meta = _extract_meta(item)
                st.markdown(
                    f"""
                    <div class="alert-box" style="border-left: 4px solid #a855f7;">
                        <div style="display:flex; justify-content:space-between; align-items:center;">
                            <div>
                                <strong style="color:#f8fafc; font-size:1rem;">{html.escape(meta['target_ref'])}</strong>
                                &nbsp; <span class="mono">{html.escape(meta['rule_id'])}</span>
                            </div>
                            <div>{_status_pill(str(item.get('assessment_status', '')))} {_pill_html("Action Auditeur", "purple")}</div>
                        </div>
                        <div style="color:#cbd5e1; font-size:0.86rem; margin-top:0.45rem;">
                            <strong>Ressource :</strong> {html.escape(meta['resource_id'])}<br/>
                            <strong>Motif :</strong> {html.escape(str(item.get('inconclusive_reason', 'Vérification manuelle requise.')))}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # --- Onglet 4 : Explorateur Knowledge Base & Export JSON ---
    with tab_kb:
        kb_stats = _load_local_kb_stats()
        col_exp, col_kb = st.columns([1, 2])
        with col_exp:
            st.markdown("##### Exporter le rapport d'audit")
            st.caption(f"Source du rapport : `{run_label}`")
            json_bytes = json.dumps(agent4_result, indent=2, ensure_ascii=False).encode("utf-8")
            st.download_button(
                label="⬇️ Télécharger le rapport JSON (Agent 4)",
                data=json_bytes,
                file_name=f"agent4_audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
                use_container_width=True,
            )
            with st.expander("Aperçu JSON brut"):
                st.json(agent4_result)

        with col_kb:
            st.markdown(f"##### Corpus local BM25 (`{_relative_path(DEFAULT_KB_DIRECTORY)}/`)")
            kb_rows = [
                {
                    "Doc ID": c["doc_id"],
                    "Famille": c["source_type"],
                    "Service": c.get("service") or "—",
                    "Titre": c["title"],
                }
                for c in kb_stats["chunks"]
            ]
            st.dataframe(kb_rows, use_container_width=True, hide_index=True, height=280)


# ---------------------------------------------------------------------------
# Point d'entrée principal
# ---------------------------------------------------------------------------


def main() -> None:
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)
    kb_stats = _load_local_kb_stats()

    # --- Barre latérale structurée ---
    with st.sidebar:
        st.markdown("### ⚙️ Centre de Contrôle")
        mode = st.radio(
            "Source de l'audit",
            options=[
                "Échantillon local (run1)",
                "Run existant (SQLite)",
                "Audit complet AWS",
            ],
        )

        st.divider()
        st.markdown("### 🧠 Moteur RAG (Agent 4)")
        use_openai_a4 = st.toggle(
            "Vérification sémantique OpenAI (gpt-4o)",
            value=False,
            help="Utilise OPEN_IA_KEY depuis .env. Désactivé = comparateur déterministe 100% hors-ligne.",
        )

        st.divider()
        st.markdown("### 📚 Knowledge Base BM25")
        st.caption(f"Dossier : `{_relative_path(DEFAULT_KB_DIRECTORY)}/`")
        by_src = kb_stats["by_source"]
        s1, s2 = st.columns(2)
        s1.metric("AWS Official", by_src.get("AWS_OFFICIAL", 0))
        s2.metric("Prowler", by_src.get("PROWLER_CONTROL", 0))
        s3, s4 = st.columns(2)
        s3.metric("CIS Bench.", by_src.get("CIS_BENCHMARK", 0))
        s4.metric("NIST NVD", by_src.get("NIST_NVD", 0))

        if "last_agent4_result" in st.session_state:
            st.divider()
            if st.button("🗑️ Réinitialiser l'affichage", use_container_width=True):
                st.session_state.pop("last_agent4_result", None)
                st.session_state.pop("last_run_label", None)
                st.rerun()

    # --- En-tête & Pipeline ---
    _render_header(mode, use_openai_a4, kb_stats)

    # --- Panneau d'exécution selon le mode choisi ---
    if mode == "Échantillon local (run1)":
        rel_sample = _relative_path(SAMPLE_RUN1_PATH)
        c_info, c_btn = st.columns([3, 1])
        with c_info:
            st.markdown(
                f"""
                <div class="context-bar">
                    <div>
                        <strong style="color:#f8fafc;">Jeu d'essai prêt à l'emploi :</strong>
                        &nbsp;<span class="mono">{html.escape(rel_sample)}</span>
                        <div style="color:#94a3b8; font-size:0.8rem; margin-top:0.2rem;">
                            Exécution locale instantanée sans appel AWS Boto3 — idéal pour démontrer la détection de contradictions et le RAG BM25.
                        </div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c_btn:
            run_clicked = st.button(
                "▶ Lancer la vérification Agent 4",
                type="primary",
                use_container_width=True,
            )

        if run_clicked:
            if not SAMPLE_RUN1_PATH.exists():
                st.error(f"Fichier d'échantillon introuvable : `{rel_sample}`")
            else:
                with st.spinner("Analyse des évaluations et recherche documentaire BM25..."):
                    payload = json.loads(SAMPLE_RUN1_PATH.read_text(encoding="utf-8"))
                    result = run_agent4_verification(payload, use_openai=use_openai_a4)
                st.session_state["last_agent4_result"] = result
                st.session_state["last_run_label"] = rel_sample

    elif mode == "Run existant (SQLite)":
        init_db()
        recent_runs = list_recent_runs(limit=20)
        if not recent_runs:
            st.warning("Aucun run n'est encore enregistré dans la base SQLite locale.")
        else:
            col_sel, col_opt, col_act = st.columns([2.2, 1.2, 1])
            run_options = {
                f"Run #{r['id']} • {r.get('status', 'N/A')} ({r.get('started_at', '')})": r["id"]
                for r in recent_runs
            }
            with col_sel:
                selected_label = st.selectbox("Sélectionner un run SQLite", options=list(run_options.keys()))
            with col_opt:
                use_llm_a3 = st.checkbox("Activer LLM sur Agent 3", value=False)
            with col_act:
                st.write("")
                re_clicked = st.button("▶ Relancer Agent 3 + 4", type="primary", use_container_width=True)

            if re_clicked:
                chosen_id = run_options[selected_label]
                with st.spinner(f"Réévaluation du Run #{chosen_id} (Agent 3 → Agent 4)..."):
                    out = run_verification_for_existing_run(
                        chosen_id,
                        use_llm_agent3=use_llm_a3,
                        use_openai_agent4=use_openai_a4,
                    )
                st.session_state["last_agent4_result"] = out["agent4"]
                st.session_state["last_run_label"] = f"SQLite Run #{chosen_id}"

    else:  # Audit complet AWS
        with st.container(border=True):
            st.markdown("##### 🚀 Configuration de l'audit AWS complet (Agents 1 → 4)")
            col1, col2, col3 = st.columns([1.6, 1.4, 1.2])
            with col1:
                services = st.multiselect(
                    "Services AWS à auditer",
                    options=DEFAULT_SERVICES,
                    default=["iam", "s3"],
                )
                prowler_path = st.text_input(
                    "Fichier Prowler OCSF (optionnel)",
                    placeholder="data/prowler_output.ocsf.json",
                )
            with col2:
                regions_raw = st.text_input("Régions AWS", value="eu-west-1")
                use_llm_a3 = st.checkbox("Activer LLM pour Agent 3 (G/E/I)", value=True)
                enable_targeted = st.checkbox("Collecte ciblée Agent 1 (anti-boucle 1 passe)", value=False)
            with col3:
                st.write("")
                st.write("")
                full_clicked = st.button(
                    "▶ Lancer l'audit complet",
                    type="primary",
                    use_container_width=True,
                )

            if full_clicked:
                regions = [r.strip() for r in regions_raw.split(",") if r.strip()] or None
                with st.spinner("Exécution du pipeline complet (Agent 1 → Agent 2 → Agent 3 → Agent 4)..."):
                    out = run_full_audit(
                        services=services or None,
                        regions=regions,
                        prowler_file=prowler_path.strip() or None,
                        use_llm_agent3=use_llm_a3,
                        use_openai_agent4=use_openai_a4,
                        enable_targeted_collection=enable_targeted,
                    )
                st.success(f"Audit terminé avec succès — Run #{out['run_id']} (Snapshot #{out['snapshot_id']})")
                st.session_state["last_agent4_result"] = out["agent4"]
                st.session_state["last_run_label"] = f"Audit AWS Run #{out['run_id']}"

    # --- Zone de résultats ou état d'accueil guidé ---
    if "last_agent4_result" in st.session_state:
        _render_results_workspace(
            st.session_state["last_agent4_result"],
            st.session_state.get("last_run_label", mode),
        )
    else:
        st.markdown(
            """
            <div style="text-align:center; padding: 2.6rem 1.5rem; background: rgba(19, 28, 46, 0.55);
                        border: 1px dashed rgba(148, 163, 184, 0.25); border-radius: 14px; margin-top: 0.75rem;">
                <div style="font-size: 2rem; margin-bottom: 0.4rem;">🔍</div>
                <div style="color: #f1f5f9; font-size: 1.08rem; font-weight: 700;">
                    Prêt pour l'inspection de sécurité
                </div>
                <div style="color: #94a3b8; font-size: 0.88rem; max-width: 560px; margin: 0.35rem auto 0 auto;">
                    Cliquez sur <strong>Lancer la vérification Agent 4</strong> ci-dessus pour inspecter les évaluations,
                    visualiser les preuves documentaires BM25 et consulter la file de revue humaine.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


if __name__ == "__main__":
    main()