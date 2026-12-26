
"""Point d’entrée Streamlit. Audit AWS uniquement."""

from datetime import datetime
import os
from pathlib import Path
from time import perf_counter

import streamlit as st
from dotenv import load_dotenv

from agents.agent1_cartographe import SERVICE_NAMES
from ui import service
from ui.views import render


# Charger les variables du fichier .env
load_dotenv(override=True)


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
        disabled=not key
    )

    a4 = st.toggle(
        "Vérifier avec Gemini",
        disabled=not key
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
        default=list(SERVICE_NAMES)
    )

    regions = st.text_input(
        "Régions séparées par des virgules",
        "eu-west-3"
    )

    file = st.text_input(
        "Export Prowler local (facultatif)",
        placeholder="data/prowler.ocsf.json",
    ).strip()

    baseline = st.text_input(
        "Référence approuvée",
        "default"
    ).strip()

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
            return

        execute(
            "Audit AWS",
            service.scan,
            services=services,
            regions=[r.strip() for r in regions.split(",") if r.strip()] or None,
            prowler_file=file or None,
            baseline_name=baseline,
            enable_targeted_collection=False,
            use_llm_agent3=a3,
            use_openai_agent4=a4,
        )


def main():
    st.set_page_config(
        page_title="Cloud Auditor · AWS",
        page_icon="☁",
        layout="wide"
    )

    st.html(Path(__file__).parent / "ui/style.css")

    try:
        with st.sidebar:
            options()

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
