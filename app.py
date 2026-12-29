
"""Point d’entrée Streamlit. Audit AWS uniquement."""

from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

from ui import home
from ui.simplified import render_simplified


# Charger les variables du fichier .env
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)


MENU = ("Accueil", "Résultats", "Historique")

# Réglages de l'accueil à conserver quand on change de page. La case d'autorisation
# d'audit n'en fait pas partie : elle doit être recochée.
KEPT_SETTINGS = ("home_regions", "home_services", "home_prowler", "home_baseline",
                 "home_targeted", "home_gemini")


def main():
    st.set_page_config(
        page_title="Cloud Auditor · AWS",
        page_icon="☁",
        layout="wide"
    )

    st.html(Path(__file__).parent / "ui/style.css")

    for name in KEPT_SETTINGS:
        if name in st.session_state:
            st.session_state[name] = st.session_state[name]

    page = st.sidebar.radio("Menu", MENU, key="menu")
    try:
        if page == MENU[0]:
            home.home()
        elif page == MENU[2]:
            home.history()
        else:
            opened = st.session_state.get("report")
            render_simplified(opened[1] if opened else None)
    except Exception as exc:
        st.error("Cette page ne peut pas être affichée.")
        st.caption(type(exc).__name__)


if __name__ == "__main__":
    main()
