"""Rendu Streamlit structuré en 3 onglets principaux.

La sidebar d'export et l'identité visuelle générale sont intégralement conservées.
Toute la logique d'interprétation vit dans ``ui.presentation`` (pure Python).
"""

import json
from collections import Counter
from html import escape

import streamlit as st

from agents.agent3_evaluateur import _score_to_level
from ui.presentation import build_audit_overview
from ui.service import read_rows

MARK = """<svg viewBox="0 0 210 125" fill="none" stroke="#69dbc9" stroke-width="2">
<g opacity=".45"><circle cx="105" cy="63" r="61"/><circle cx="105" cy="63" r="50"/>
<path d="M0 30H40L70 60M210 85H170L141 56M14 104H49L76 77M191 13H167L145 35"/>
<circle cx="14" cy="104" r="4"/><circle cx="191" cy="13" r="4"/></g>
<path d="M81 83H62a22 22 0 0 1 -2 -44a38 38 0 0 1 73 -1a25 25 0 0 1 6 49h-10" stroke="white" stroke-width="3"/>
<path d="M105 45L131 56V74Q131 96 105 108Q79 96 79 74V56Z" fill="#12374b" stroke-width="3"/>
<path d="M92 74l10 10 17-20" stroke-width="4"/></svg>"""

COLORS = ["#d74a58", "#e79033", "#5183d7", "#0b9985", "#94a3b8", "#5f6caf", "#2f8f9d"]


def chart(title, pairs):
    total = sum(n for _, n in pairs)
    if not pairs or total == 0:
        st.html(
            f'<div class="plot"><strong>{escape(title)}</strong>'
            f'<p class="plot-empty">Aucune donnée disponible pour ce graphique.</p></div>'
        )
        return
    rows = ""
    for idx, (name, value) in enumerate(pairs):
        color = COLORS[idx % len(COLORS)]
        pct = 100 * value / max(total, 1)
        rows += (
            f'<div class="bar">{escape(str(name))}'
            f'<div><i style="width:{pct:.1f}%;background:{color}"></i></div>'
            f'<b>{value}</b></div>'
        )
    st.html(f'<div class="plot"><strong>{escape(title)}</strong>{rows}</div>')


# ---------------------------------------------------------------------------
# Onglet 1 — Vue d'ensemble / Rapport d'audit
# ---------------------------------------------------------------------------


def _render_overview_tab(overview_data, source, data, items, checks):
    summary = overview_data["summary"]
    rc = summary["risk_counts"]
    vc = summary["verification_counts"]
    charts = overview_data["charts"]
    synth = overview_data["synthesis"]
    priorities = overview_data["priority_problems"]

    # A. Résumé chiffré de l'audit
    st.subheader("Résumé de l’audit")
    res_count = summary["resources_analyzed"]
    row1 = [
        ("Ressources analysées", res_count if res_count is not None else "—", "#5183d7"),
        ("Problèmes détectés", summary["total_problems"], "#0d243f"),
        ("Critiques", rc["CRITICAL"], "#d74a58"),
        ("Élevés", rc["HIGH"], "#e79033"),
    ]
    row2 = [
        ("Moyens", rc["MEDIUM"], "#5183d7"),
        ("Faibles", rc["LOW"], "#0b9985"),
        ("Sans anomalie détectée", vc["confirmed"], "#0b9985"),
        ("À vérifier / non concluants", vc["needs_verification"] + vc["inconclusive"], "#e79033"),
    ]
    for kpi_row in (row1, row2):
        cards = "".join(
            f'<div class="stat"><span><i style="--c:{color}"></i>{escape(name)}</span><b>{value}</b></div>'
            for name, value, color in kpi_row
        )
        st.html(f'<div class="kpis kpis-spaced">{cards}</div>')

    if not items:
        st.info("Aucun problème ou résultat d’évaluation disponible dans ce rapport.")
    else:
        # B. Statistiques visuelles
        st.subheader("Statistiques visuelles")
        c1, c2 = st.columns(2)
        with c1:
            chart("Répartition par niveau de risque", charts["by_risk"])
        with c2:
            chart("Répartition par état de vérification", charts["by_verification"])

        c3, c4 = st.columns(2)
        with c3:
            chart("Répartition par service AWS", charts["by_service"])
        with c4:
            chart("Disponibilité des solutions du LLM", charts["by_llm"])

        # C. Synthèse générale
        st.subheader("Synthèse générale")
        bullets_html = "".join(f"<li>{escape(b)}</li>" for b in synth["bullets"])
        limits_html = ""
        if synth["limits"]:
            lim_items = "".join(f"<li>{escape(l)}</li>" for l in synth["limits"])
            limits_html = (
                f'<div class="missing-box">'
                f'<strong>Limites de la collecte ou de la vérification</strong>'
                f'<ul>{lim_items}</ul>'
                f'</div>'
            )
        st.html(
            f'<div class="exec-summary">'
            f'<p class="exec-headline">{escape(synth["headline"])}</p>'
            f'<ul>{bullets_html}</ul>'
            f'{limits_html}'
            f'</div>'
        )

        # D. Problèmes prioritaires
        st.subheader("Problèmes prioritaires")
        for view in priorities:
            ident = view["identification"]
            risk = ident["risk"]
            concl = view["interpretation"]["conclusion"]
            llm_ok = view["llm_recommendations"]["status"] == "AVAILABLE"
            llm_badge = (
                '<span class="proposal-pill">Solution LLM disponible</span>'
                if llm_ok
                else f'<span class="verdict-badge verdict-pending">{escape(view["llm_recommendations"]["status_label"])}</span>'
            )
            st.html(
                f'<div class="priority-row">'
                f'<div class="priority-main">'
                f'<strong>{escape(ident["title"])}</strong>'
                f'<div class="priority-meta">'
                f'<span class="service-pill">{escape(ident["service"])}</span>'
                f'<span>Ressource : <code>{escape(ident["resource_short"])}</code></span>'
                f'</div>'
                f'</div>'
                f'<div class="priority-badges">'
                f'<span class="risk-badge {escape(risk["css_class"])}">{escape(risk["label"])}</span>'
                f'<span class="verdict-badge {escape(concl["badge_class"])}">{escape("Sans anomalie" if concl["is_confirmed"] else "À vérifier")}</span>'
                f'{llm_badge}'
                f'</div>'
                f'</div>'
            )

        st.caption(
            "La validation porte sur la cohérence de l’évaluation et ne garantit pas l’état en direct de la ressource. "
            "Consultez l’onglet « Problèmes détectés » pour l’analyse détaillée et « Recommandations IA » pour les solutions proposées."
        )

    # Annexes techniques repliables (préserve 100 % des fonctionnalités existantes)
    with st.expander("Annexes techniques du rapport (inventaire AWS, dérives, contrôles Prowler et journal)", expanded=False):
        annex_tabs = st.tabs(["Infrastructure (Agent 1)", "Dérives et contrôles (Agent 2)", "Journal et données brutes"])
        with annex_tabs[0]:
            collection(data.get("agent1"))
        with annex_tabs[1]:
            analysis(data)
        with annex_tabs[2]:
            _render_journal(source, data, items, checks)


# ---------------------------------------------------------------------------
# Onglet 2 — Problèmes détectés et analyse
# ---------------------------------------------------------------------------


def _render_problems_tab(overview_data):
    views = overview_data["views"]
    if not views:
        st.info("Aucun problème détecté dans cet audit.")
        return

    st.html(
        '<div class="flow-strip">'
        '<span><b>1</b> Identification</span><i>→</i>'
        '<span><b>2</b> Compréhension</span><i>→</i>'
        '<span><b>3</b> Vérification</span><i>→</i>'
        '<span><b>4</b> Éléments justificatifs</span><i>→</i>'
        '<span><b>5</b> Détails techniques</span>'
        '</div>'
    )

    all_risks = sorted({v["identification"]["risk"]["label"] for v in views})
    all_services = sorted({v["identification"]["service"] for v in views})
    all_states = sorted({v["interpretation"]["conclusion"]["label"] for v in views})
    all_types = sorted({v["identification"]["problem_type_label"] for v in views})

    query = st.text_input("Rechercher par nom de ressource, titre ou mot-clé", key="problems_search").casefold()
    f1, f2, f3, f4 = st.columns(4)
    sel_risks = f1.multiselect("Niveau de risque", all_risks, key="problems_risk")
    sel_services = f2.multiselect("Service AWS", all_services, key="problems_service")
    sel_states = f3.multiselect("État de vérification", all_states, key="problems_state")
    sel_types = f4.multiselect("Type de problème", all_types, key="problems_type")

    count = 0
    for view in views:
        ident = view["identification"]
        interp = view["interpretation"]
        concl = interp["conclusion"]
        tech = view["technical"]
        risk = ident["risk"]
        llm_status = view["llm_recommendations"]["status"]

        searchable = " ".join([
            ident["target_ref"],
            ident["title"],
            ident["description"],
            ident["service"],
            ident["resource_id"],
            tech["rule_id"],
        ]).casefold()

        if (
            (sel_risks and risk["label"] not in sel_risks)
            or (sel_services and ident["service"] not in sel_services)
            or (sel_states and concl["label"] not in sel_states)
            or (sel_types and ident["problem_type_label"] not in sel_types)
            or (query and query not in searchable)
        ):
            continue

        count += 1
        status_short = "Sans anomalie" if concl["is_confirmed"] else "Non confirmée"
        llm_short = "Solution LLM disponible" if llm_status == "AVAILABLE" else view["llm_recommendations"]["status_label"]
        with st.expander(
            f"{ident['title']}  ·  {ident['service']}  ·  {risk['label']}  ·  {status_short}",
            expanded=(count == 1),
        ):
            # 1. Identification
            st.html(
                f'<div class="section-card">'
                f'<div class="section-head">'
                f'<span class="step-pill">1</span>'
                f'<strong>Identification</strong>'
                f'<span class="service-pill">{escape(ident["service"])}</span>'
                f'<span class="risk-badge {escape(risk["css_class"])}">{escape(risk["label"])}</span>'
                f'</div>'
                f'<h3 class="problem-title">{escape(ident["title"])}</h3>'
                f'<div class="meta-grid">'
                f'<div><span class="meta-label">Ressource concernée</span><code>{escape(ident["resource_short"])}</code></div>'
                f'<div><span class="meta-label">Type de problème</span><span>{escape(ident["problem_type_label"])}</span></div>'
                f'</div>'
                f'<p class="section-note" style="margin-top:8px"><strong>Signification du risque :</strong> {escape(risk["meaning"])}</p>'
                f'</div>'
            )

            # 2. Compréhension du problème
            st.html(
                f'<div class="section-card">'
                f'<div class="section-head">'
                f'<span class="step-pill">2</span>'
                f'<strong>Compréhension du problème</strong>'
                f'</div>'
                f'<div class="interp-grid-3">'
                f'<div><span class="meta-label">Que s’est-il passé ?</span><p>{escape(interp["what_happened"])}</p></div>'
                f'<div><span class="meta-label">Pourquoi est-ce problématique ?</span><p>{escape(interp["why_important"])}</p></div>'
                f'<div><span class="meta-label">Conséquences potentielles</span><p>{escape(interp["potential_consequences"])}</p></div>'
                f'</div>'
                f'<p class="section-note" style="margin-top:8px">Origine de l’analyse : {escape(interp["why_origin"])} · Impact : {escape(interp["consequences_origin"])}</p>'
                f'</div>'
            )

            # 3. Résultat de la vérification
            st.html(
                f'<div class="section-card">'
                f'<div class="section-head">'
                f'<span class="step-pill">3</span>'
                f'<strong>Résultat de la vérification</strong>'
                f'<span class="verdict-badge {escape(concl["badge_class"])}">{escape(concl["label"])}</span>'
                f'</div>'
                f'<div class="verdict-box {escape(concl["badge_class"])}" style="margin-top:0">'
                f'<p>{escape(concl["summary"])}</p>'
                f'</div>'
                f'<p class="section-note" style="margin-top:8px">Recommandations IA : <strong>{escape(llm_short)}</strong> (consultables dans l’onglet « Recommandations IA »).</p>'
                f'</div>'
            )

            # 4. Éléments justificatifs
            available_evidences = []
            for axis in ("G", "E", "I"):
                for ev in tech["evidences_by_axis"].get(axis) or []:
                    available_evidences.append(f"[{axis}] {ev}")
            ev_html = (
                "<ul>" + "".join(f"<li>{escape(e)}</li>" for e in available_evidences[:6]) + "</ul>"
                if available_evidences
                else '<p class="plot-empty">Aucune preuve littérale structurée disponible.</p>'
            )
            missing_html = (
                '<div class="missing-box"><strong>Informations manquantes ou limites</strong><ul>'
                + "".join(f"<li>{escape(m)}</li>" for m in interp["missing_information"][:6])
                + "</ul></div>"
                if interp["missing_information"]
                else '<p class="plot-empty">Aucune information manquante signalée.</p>'
            )
            st.html(
                f'<div class="section-card">'
                f'<div class="section-head">'
                f'<span class="step-pill">4</span>'
                f'<strong>Éléments justificatifs</strong>'
                f'</div>'
                f'<div class="meta-label">Preuves disponibles</div>{ev_html}'
                f'{missing_html}'
                f'</div>'
            )

            # 5. Informations techniques (section secondaire repliable)
            _render_technical_section(view)

    st.caption(f"{count} problème(s) affiché(s) sur {len(views)}")


def _render_technical_section(view):
    tech = view["technical"]
    with st.expander("5 · Informations techniques (ARN, règle Prowler, scores G/E/I, JSON)", expanded=False):
        st.text(f"Cible : {view['identification']['target_ref']}")
        if tech["rule_id"]:
            st.text(f"Identifiant de règle Prowler : {tech['rule_id']}")
        st.text(f"ARN / identifiant complet : {tech['resource_id'] or 'Non fourni'}")
        st.text(f"Mode d’évaluation : {tech['mode']}")
        for col, name, value in zip(
            st.columns(4),
            ["Score / 100", "Gravité / 5", "Exposition / 5", "Impact / 5"],
            [tech["score"], *tech["axes"]],
        ):
            col.metric(name, value if value is not None else "—")
        if tech["justification"]:
            st.caption("Justification technique brute (Agent 3)")
            st.text(tech["justification"])

        if tech["validation_notes"]:
            st.caption("Notes de validation (Agent 3)")
            for note in tech["validation_notes"]:
                st.text(f"– {note}")
        if tech["contradictions"]:
            st.caption("Contradictions signalées")
            for c_text in tech["contradictions"]:
                st.text(f"– {c_text}")

        if tech["alerts"]:
            st.markdown("**Alertes et vérifications de l’Agent 4**")
            for alert in tech["alerts"]:
                st.divider()
                st.text(f'{alert.get("alert_type")} · {alert.get("alert_status")} · {alert.get("verification_route")}')
                if alert.get("description"):
                    st.text(alert["description"])
                if alert.get("recommended_action"):
                    st.text(f"Action recommandée : {alert['recommended_action']}")
                result = alert.get("rag_verification") or {}
                if result.get("justification"):
                    st.text(f"Verdict RAG ({result.get('verdict')}) : {result['justification']}")
                for doc in result.get("sources_used") or []:
                    if isinstance(doc, dict):
                        auth = doc.get("authority_level") or doc.get("source_type") or ""
                        st.text(f"Source [{auth}] · {doc.get('title') or doc.get('doc_id')} ({doc.get('reference') or ''})")
                for lim in result.get("verification_limits") or []:
                    st.caption(f"Limite RAG : {lim}")

        st.caption("Données brutes originales conservées (Agent 3 & Agent 4)")
        st.json({"agent3_factors": tech["raw_factors"], "agent4_check": tech["raw_check"]}, expanded=False)


# ---------------------------------------------------------------------------
# Onglet 3 — Recommandations de l'intelligence artificielle
# ---------------------------------------------------------------------------


def _render_recommendations_tab(overview_data):
    views = overview_data["views"]
    if not views:
        st.info("Aucune évaluation disponible pour afficher des recommandations.")
        return

    summary = overview_data["summary"]
    st.html(
        f'<div class="flow-strip">'
        f'<span><b>IA</b> {summary["llm_available"]} problème(s) avec solution(s) LLM</span>'
        f'<i>·</i>'
        f'<span>{summary["llm_unavailable"]} sans recommandation LLM</span>'
        f'<i>·</i>'
        f'<span>Propositions distinctes des conclusions vérifiées, jamais exécutées automatiquement</span>'
        f'</div>'
    )

    all_risks = sorted({v["identification"]["risk"]["label"] for v in views})
    all_services = sorted({v["identification"]["service"] for v in views})
    problem_options = ["Tous"] + [
        f"{v['identification']['target_ref']} — {v['identification']['title']}"
        for v in views
    ]

    r1, r2, r3, r4 = st.columns(4)
    sel_risks = r1.multiselect("Niveau de risque", all_risks, key="recs_risk")
    sel_services = r2.multiselect("Service AWS", all_services, key="recs_service")
    sel_problem = r3.selectbox("Problème concerné", problem_options, key="recs_problem")
    sel_avail = r4.selectbox(
        "Disponibilité",
        ["Toutes", "Disponibles", "Indisponibles"],
        key="recs_avail",
    )

    shown = 0
    for view in views:
        ident = view["identification"]
        risk = ident["risk"]
        concl = view["interpretation"]["conclusion"]
        recs = view["llm_recommendations"]
        is_available = recs["status"] == "AVAILABLE"
        opt_label = f"{ident['target_ref']} — {ident['title']}"

        if (
            (sel_risks and risk["label"] not in sel_risks)
            or (sel_services and ident["service"] not in sel_services)
            or (sel_problem != "Tous" and sel_problem != opt_label)
            or (sel_avail == "Disponibles" and not is_available)
            or (sel_avail == "Indisponibles" and is_available)
        ):
            continue

        shown += 1
        if is_available:
            cards_html = ""
            for rec in recs["items"]:
                steps_html = ""
                if rec.get("steps"):
                    items_li = "".join(f"<li>{escape(s)}</li>" for s in rec["steps"])
                    steps_html = f'<div class="rec-block"><span class="meta-label">Étapes de mise en œuvre</span><ol>{items_li}</ol></div>'
                why_html = (
                    f'<div class="rec-block"><span class="meta-label">Justification de la recommandation</span><p>{escape(rec["why"])}</p></div>'
                    if rec.get("why")
                    else ""
                )
                prec_html = (
                    f'<div class="rec-block"><span class="meta-label">Précautions à prendre</span><p>{escape(rec["precautions"])}</p></div>'
                    if rec.get("precautions")
                    else ""
                )
                cons_html = (
                    f'<div class="rec-block"><span class="meta-label">Conséquences éventuelles de la remédiation</span><p>{escape(rec["consequences"])}</p></div>'
                    if rec.get("consequences")
                    else ""
                )
                sol_html = f'<p class="rec-solution">{escape(rec["solution"])}</p>' if rec.get("solution") else ""
                cards_html += (
                    f'<div class="llm-card">'
                    f'<div class="llm-card-head">'
                    f'<strong>{escape(rec["title"])}</strong>'
                    f'<span class="proposal-pill">Proposition du LLM · non exécutée</span>'
                    f'</div>'
                    f'{sol_html}{why_html}{steps_html}{prec_html}{cons_html}'
                    f'<div class="rec-meta">Origine : {escape(rec["source"])} · Statut : {escape(rec["approval_status"])}</div>'
                    f'</div>'
                )
            status_badge = '<span class="proposal-pill">Recommandation disponible</span>'
        else:
            cards_html = (
                f'<div class="llm-unavailable">'
                f'<strong>Motif : {escape(recs["status_label"])}</strong>'
                f'<p>{escape(recs["unavailable_message"])}</p>'
                f'</div>'
            )
            status_badge = f'<span class="verdict-badge verdict-pending">{escape(recs["status_label"])}</span>'

        prowler_ref = recs.get("prowler_reference") or {}
        prowler_html = ""
        if prowler_ref.get("text"):
            refs_li = "".join(f"<li><code>{escape(u)}</code></li>" for u in prowler_ref.get("references") or [])
            refs_block = f"<ul>{refs_li}</ul>" if refs_li else ""
            prowler_html = (
                f'<div class="prowler-ref">'
                f'<span class="meta-label">Référence Prowler officielle (distincte des propositions du LLM)</span>'
                f'<p>{escape(prowler_ref["text"])}</p>'
                f'{refs_block}'
                f'</div>'
            )

        concl_note = (
            ""
            if concl["is_confirmed"]
            else f'<p class="section-note" style="margin-top:6px"><strong>Attention :</strong> ce problème n’est pas confirmé ({escape(concl["label"])}). Vérifiez les données avant d’appliquer une solution.</p>'
        )

        st.html(
            f'<div class="section-card">'
            f'<div class="section-head">'
            f'<span class="service-pill">{escape(ident["service"])}</span>'
            f'<strong>{escape(ident["title"])}</strong>'
            f'<span class="risk-badge {escape(risk["css_class"])}">{escape(risk["label"])}</span>'
            f'{status_badge}'
            f'</div>'
            f'<div class="rec-header-strip">Cible : <code>{escape(ident["target_ref"])}</code> · Ressource : <code>{escape(ident["resource_short"])}</code> · Vérification : {escape(concl["label"])}</div>'
            f'{concl_note}'
            f'{cards_html}'
            f'{prowler_html}'
            f'</div>'
        )

    st.caption(f"{shown} élément(s) affiché(s) sur {len(views)}")


# ---------------------------------------------------------------------------
# Annexes réutilisées (Agent 1, Agent 2, Journal)
# ---------------------------------------------------------------------------


def collection(a1):
    if not a1:
        st.info("La démonstration ne contient aucun inventaire AWS. Les indications simulées figurent dans le journal.")
        return
    meta = a1["scan_metadata"]
    st.text(f'{meta["status"]}  ·  Compte {meta.get("account_id") or "inconnu"}  ·  {meta.get("started_at")}')
    services = a1.get("service_statuses", {})
    resources = a1.get("resources", [])
    counts = Counter(x["service"] for x in resources)
    st.dataframe(
        [
            {
                "Service": name,
                "Statut": v.get("status"),
                "Ressources": counts[name],
                "Opérations": len(v.get("operations", [])),
            }
            for name, v in services.items()
        ],
        hide_index=True,
    )
    st.subheader("Erreurs et refus")
    if a1.get("errors"):
        st.dataframe(a1["errors"], hide_index=True)
    else:
        st.caption("Aucune erreur enregistrée.")
    st.subheader(f"Inventaire · {len(resources)}")
    service = st.multiselect("Filtrer les services", list(counts), key="annex_inv_svc")
    visible = [x for x in resources if not service or x["service"] in service]
    if visible:
        st.dataframe(
            [{k: x.get(k) for k in ("service", "region", "resource_type", "resource_id", "arn")} for x in visible],
            hide_index=True,
        )
        index = st.selectbox(
            "Propriétés",
            range(len(visible)),
            format_func=lambda i: str(visible[i]["resource_id"]),
            key="annex_inv_prop",
        )
        st.json(visible[index])
    st.caption("Couverture détaillée et opérations")
    st.json(services, expanded=False)


def analysis(data):
    if "agent2" not in data:
        st.info("Aucune analyse de dérive ou import OCSF dans ce jeu de démonstration.")
        return
    for title, section, field in [
        ("Comparaison avec la référence", "drift_analysis", "drifts"),
        ("Contrôles Prowler", "security_analysis", "findings"),
    ]:
        result = data["agent2"][section]
        rows = result[field]
        st.subheader(f"{title} · {len(rows)}")
        st.text(result["status"])
        if isinstance(result, dict):
            if result.get("message"):
                st.write(result["message"])
        elif result is not None:
            st.caption(f"Détail de collecte : {result}")
        if field == "drifts":
            st.caption(
                f'Instantané de référence au lancement · {result.get("baseline_snapshot_id") or "non disponible"}   /   Actuel · {data.get("snapshot_id")}'
            )
            st.caption("Vérifiez les périmètres et les refus avant d’interpréter un retrait.")
            refs = read_rows("SELECT name,snapshot_id,approved_at,approved_by FROM baselines")
            if refs:
                st.caption("Références actuellement enregistrées")
                st.dataframe(refs, hide_index=True)
        if rows:
            key = "change_type" if field == "drifts" else "status_code"
            chosen = st.multiselect(
                "Type de dérive" if field == "drifts" else "Statut du contrôle",
                sorted({r[key] for r in rows}),
                key=f"annex_filter_{field}",
            )
            current = [r for r in rows if not chosen or r[key] in chosen]
            st.dataframe(
                [{k: v for k, v in r.items() if k not in ("details", "diff")} for r in current],
                hide_index=True,
            )
            if current:
                idx = st.selectbox(
                    "Avant et après" if field == "drifts" else "Preuves et remédiation Prowler",
                    range(len(current)),
                    format_func=lambda i: f'{i + 1} · {current[i].get("resource_id")}',
                    key=f"annex_sel_{field}",
                )
                st.json(current[idx])


def _render_journal(source, data, items, checks):
    if st.toggle("Afficher les étapes", value=True, key="annex_steps"):
        st.text(source)
        if "agent1" in data:
            st.text(f"1   Cartographie   ·   {len(data['agent1']['resources'])} ressources")
            a2 = data["agent2"]
            st.text(
                f"2   Analyse   ·   {len(a2['drift_analysis']['drifts'])} dérives, "
                f"{len(a2['security_analysis']['findings'])} contrôles"
            )
        st.text(f"3   Évaluation   ·   {len(items)} résultats fournis")
        if "agent4" in data:
            st.text(f"4   Vérification   ·   {len(checks)} évaluations examinées")
        st.json(data.get("agent4", {}).get("summary", {}))
        st.json(data.get("agent4", {}).get("collection_history", []))
    st.caption("Sorties intégrales, y compris les statuts des services et les motifs d’arrêt")
    st.json(data, expanded=False)


def details(items, checks, agent2=None, recommendations=None):
    """Point d'entrée rétrocompatible vers la vue Problèmes détectés."""
    overview_data = build_audit_overview(
        {"agent3": {"assessments": items}},
        items,
        checks,
        agent2=agent2,
        recommendations=recommendations,
    )
    _render_problems_tab(overview_data)


def render(source, data, timestamp, elapsed):
    items = data["agent3"]["assessments"]
    checks = data.get("agent4", {}).get("assessments", [])
    overview_data = build_audit_overview(
        data,
        items,
        checks,
        agent2=data.get("agent2"),
        recommendations=data.get("recommendations"),
    )

    st.html(
        f'<div class="hero"><div><small>Cloud Security Auditor &nbsp; / &nbsp; AWS</small>'
        f'<h1>Rapport d’audit de sécurité</h1>'
        f'<div class="sub">{escape(source)} &nbsp; · &nbsp; {timestamp} &nbsp; · &nbsp; {elapsed:.2f} s</div>'
        f'</div>{MARK}</div>'
    )

    if data.get("is_demo"):
        st.warning(
            "DÉMONSTRATION : données d’exemple et cas fictifs. "
            "Aucun compte AWS n’est audité et ces résultats ne décrivent aucun environnement réel."
        )

    outdated = sum(
        1 for item in items
        if item.get("level") and item.get("score") is not None
        and item["level"] != _score_to_level(item["score"])
    )
    if outdated:
        st.warning(
            f"{outdated} évaluation(s) enregistrée(s) avec les anciens seuils : le niveau affiché est "
            "celui d’origine. Lancez un nouveau scan pour appliquer les seuils actuels."
        )

    status = data.get("agent1", {}).get("scan_metadata", {}).get("status")
    if status and status != "COMPLETED":
        st.warning(
            f"Collecte {status}. Certaines ressources peuvent être invisibles. "
            "Consultez les limites dans la synthèse ou les annexes techniques."
        )
    if "agent1" not in data:
        st.caption("Jeu sans inventaire AWS complet. Aucun compte AWS interrogé lors de cet affichage.")
    elif "archive" not in data:
        for result in data["agent2"].values():
            if isinstance(result, dict) and result.get("message"):
                st.write(result["message"])

    tabs = st.tabs([
        "Vue d’ensemble",
        "Problèmes détectés",
        "Recommandations IA",
    ])
    with tabs[0]:
        _render_overview_tab(overview_data, source, data, items, checks)
    with tabs[1]:
        _render_problems_tab(overview_data)
    with tabs[2]:
        _render_recommendations_tab(overview_data)

    # Sidebar intégralement conservée (exports JSON)
    with st.sidebar:
        st.divider()
        st.caption("Export du rapport affiché · données potentiellement sensibles")
        for label, obj, name in [
            ("Rapport complet", {"source": source, "date": timestamp, "data": data}, "audit"),
            ("Agent 4", data.get("agent4"), "verification"),
        ]:
            if obj is not None:
                st.download_button(
                    label,
                    json.dumps(obj, ensure_ascii=False, indent=2).encode(),
                    name + ".json",
                    "application/json",
                    width="stretch",
                )
