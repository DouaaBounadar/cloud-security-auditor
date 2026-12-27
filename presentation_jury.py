"""Raccourci vers la vue simplifiée de app.py (lecture seule).

Lancement : streamlit run presentation_jury.py
"""

import os
from pathlib import Path

import streamlit as st
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parent
if not os.getenv("DATABASE_PATH"):
    # Seul le chemin de la base est repris de .env : aucune clé n'est chargée.
    configured = dotenv_values(ROOT / ".env").get("DATABASE_PATH") or "data/audit_history.db"
    os.environ["DATABASE_PATH"] = str(ROOT / configured)

from ui.simplified import render_simplified  # noqa: E402

st.set_page_config(page_title="Sécurité de l'espace en ligne", page_icon="🛡️", layout="wide")
render_simplified()
