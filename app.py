
"""Point d’entrée Streamlit. Audit AWS uniquement."""

from datetime import datetime
import os
from pathlib import Path
from time import perf_counter

import streamlit as st
from dotenv import load_dotenv

from agents.agent1_cartographe import SERVICE_NAMES
from database import approve_baseline
from ui import home, service
from ui.simplified import render_simplified
from ui.views import render


# Charger les variables du fichier .env
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)


MENU = ("Accueil", "Résultats", "Historique", "Mode expert")

# Réglages à conserver quand on change de page. Les cases d'autorisation d'audit
# n'en font pas partie : elles doivent être recochées.
KEPT_SETTINGS = ("opt_a3", "opt_a4", "opt_services", "opt_regions", "opt_file",
                 "opt_baseline", "opt_targeted", "home_regions", "home_services",
                 "home_prowler", "home_baseline", "home_targeted", "home_gemini")


def execute(name, action, **kwargs):
    start = perf_counter()

    with st.spinner("Traitement en cours…"):
        report = action(**kwargs)

    if "run_id" in report:
        name += f' · Scan #{report["run_id"]}'

    if report.get("archive", {}).get("is_simulated"):
        name += " · Simulation"

    st.session_state.report = (
        name,
        report,
        datetime.now().strftime("%d/%m/%Y %H:%M"),
        perf_counter() - start,
    )


def options():
    # Vérifier la présence de la clé Gemini
    key = bool((os.getenv("GEMINI_API_KEY") or "").strip())

    st.html('<div class="brand">Cloud<span> Auditor</span></div>')
    st.caption("Espace de travail : Audit AWS")
    st.divider()

    a3 = st.toggle(
        "Proposer les notes avec Gemini",
        disabled=not key,
        key="opt_a3"
    )

    a4 = st.toggle(
        "Vérifier avec Gemini",
        disabled=not key,
        key="opt_a4"
    )

    st.caption(
        "Clé Gemini détectée · disponibilité non vérifiée"
        if key
        else "Sans clé Gemini · fonctionnalités LLM désactivées"
    )

    if a3 or a4:
        st.warning(
            "Des éléments d’audit seront transmis à Gemini. "
            "Des limites d'utilisation peuvent s'appliquer."
        )

    services = st.multiselect(
        "Services AWS",
        SERVICE_NAMES,
        key="opt_services"
    )

    regions = st.text_input(
        "Régions séparées par des virgules",
        key="opt_regions"
    )

    file = st.text_input(
        "Export Prowler local (facultatif)",
        placeholder="data/prowler.ocsf.json",
        key="opt_file",
    ).strip()

    baseline = st.text_input(
        "Référence approuvée",
        key="opt_baseline"
    ).strip()

    targeted = st.checkbox(
        "Autoriser une collecte complémentaire ciblée (lecture seule)",
        key="opt_targeted",
        help="Si l’Agent 4 signale des données manquantes, une seule nouvelle "
             "lecture AWS est lancée sur les services concernés.",
    )

    confirm = st.checkbox(
        "Autoriser les lectures AWS et l’enregistrement local de ce scan"
    )

    if st.button(
        "Lancer l’audit AWS",
        disabled=not (confirm and services and baseline),
        type="primary",
        width="stretch",
    ):
        if file and not Path(file).is_file():
            st.error(
                "Export introuvable. Corrigez le chemin avant de lancer le scan."
            )
            return baseline

        execute(
            "Audit AWS",
            service.scan,
            services=services,
            regions=[r.strip() for r in regions.split(",") if r.strip()] or None,
            prowler_file=file or None,
            baseline_name=baseline,
            enable_targeted_collection=targeted,
            use_llm_agent3=a3,
            use_openai_agent4=a4,
        )

    return baseline


def saved_reports():
    with st.expander("Scans enregistrés et démonstration"):
        rows = service.runs()
        if rows:
            row = st.selectbox(
                "Scan enregistré",
                rows,
                format_func=lambda r: f'#{r["id"]} · {r["started_at"]} · {r["status"]}',
            )
            if st.button("Charger ce scan", width="stretch"):
                execute("Historique", service.history, row=row)
        else:
            st.caption("Aucun scan enregistré.")

        if st.button("Lancer la démonstration hors ligne", width="stretch"):
            execute("Démonstration", service.demo)


def baseline_approval(name):
    snapshot_id = st.session_state.report[1].get("snapshot_id")
    if not (snapshot_id and name):
        return

    st.divider()
    st.caption(f"Rapport affiché : instantané #{snapshot_id}")
    warnings = service.baseline_warnings(snapshot_id)
    accepted = True
    if warnings:
        st.warning("Référence peu fiable : " + " ".join(warnings))
        accepted = st.checkbox(
            "Approuver malgré tout cet instantané", key=f"accept_baseline_{snapshot_id}")
    if st.button(f"Approuver comme référence « {name} »", width="stretch", disabled=not accepted):
        approve_baseline(snapshot_id, approved_by="streamlit_user", name=name)
        st.success(f"Instantané #{snapshot_id} approuvé comme référence « {name} ».")

    current = service.read_rows("SELECT snapshot_id FROM baselines WHERE name=?", (name,))
    st.caption(
        f'Référence « {name} » actuelle : instantané #{current[0]["snapshot_id"]}. '
        "Une nouvelle approbation la remplace."
        if current
        else f"Aucune référence « {name} » approuvée."
    )


def main():
    st.set_page_config(
        page_title="Cloud Auditor · AWS",
        page_icon="☁",
        layout="wide"
    )

    st.html(Path(__file__).parent / "ui/style.css")

    st.session_state.setdefault("opt_services", list(SERVICE_NAMES))
    st.session_state.setdefault("opt_regions", "eu-west-3")
    st.session_state.setdefault("opt_baseline", "default")
    for name in KEPT_SETTINGS:
        if name in st.session_state:
            st.session_state[name] = st.session_state[name]

    page = st.sidebar.radio("Menu", MENU, key="menu")
    if page != MENU[3]:
        try:
            if page == MENU[0]:
                home.home()
            elif page == MENU[2]:
                home.history()
            else:
                opened = st.session_state.get("report")
                render_simplified(opened[1] if opened else None)
        except Exception as exc:
            st.error("Cette page ne peut pas être affichée. Essayez le mode expert.")
            st.caption(type(exc).__name__)
        return

    try:
        with st.sidebar:
            baseline = options()
            saved_reports()
            if "report" in st.session_state:
                baseline_approval(baseline)

    except Exception as exc:
        st.error(
            "Traitement interrompu. "
            "Le rapport précédent reste affiché si disponible."
        )
        st.text(f"{type(exc).__name__} · {exc}")

    if "report" in st.session_state:
        render(*st.session_state.report)


if __name__ == "__main__":
    main()
