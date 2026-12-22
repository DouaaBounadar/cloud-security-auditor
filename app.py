"""Point d’entrée Streamlit. Aucune collecte automatique."""
from datetime import datetime
import os
from pathlib import Path
from time import perf_counter

import streamlit as st

from agents.agent1_cartographe import SERVICE_NAMES
from ui import service
from ui.views import render


def execute(name, action, **kwargs):
    start = perf_counter()
    with st.spinner("Traitement en cours…"):
        report = action(**kwargs)
    if "run_id" in report:
        name += f' · Scan #{report["run_id"]}'
    if report.get("archive", {}).get("is_simulated"):
        name += " · Simulation"
    st.session_state.report = (name, report, datetime.now().strftime("%d/%m/%Y %H:%M"),
                               perf_counter() - start)


def options():
    key = bool((os.getenv("OPENAI_API_KEY") or os.getenv("OPEN_IA_KEY") or "").strip())
    st.html('<div class="brand">Cloud<span> Auditor</span></div>')
    mode = st.radio("Espace de travail", ["Démonstration", "Historique", "Audit AWS"])
    st.divider()
    if mode == "Historique":
        rows = service.runs()
        if not rows:
            st.info("Aucun scan enregistré.")
            return
        row = st.selectbox("Exécution",rows,format_func=lambda x:
                           f'#{x["id"]} · {x["started_at"][:16]} · {x["status"]}' +
                           (" · Simulation" if x["is_simulated"] else ""))
        if st.button("Consulter en lecture seule",type="primary",width="stretch"):
            execute("Archive",service.history,row=row)
        st.caption("Le recalcul relit les événements. Il peut initialiser le schéma SQLite.")
    if mode == "Démonstration":
        extended = st.selectbox("Jeu de données",["5 cas · IAM, S3 et KMS","3 cas · IAM"]).startswith("5")
    else:
        a3 = st.toggle("Proposer les notes avec OpenAI",disabled=not key)
    a4 = st.toggle("Vérifier avec OpenAI",disabled=not key)
    st.caption("Clé détectée · disponibilité non vérifiée" if key else "Sans clé OpenAI · vérification locale")
    if a4 or (mode != "Démonstration" and a3):
        st.warning("Des éléments d’audit seront transmis à OpenAI. Des frais peuvent s’appliquer.")
    if mode == "Démonstration":
        if st.button("Générer le rapport",type="primary",width="stretch"):
            execute("Démonstration · " + ("5 cas" if extended else "3 cas IAM"),
                    service.demo,extended=extended,external=a4)
        return
    opts = dict(use_llm_agent3=a3,use_openai_agent4=a4)
    if mode == "Historique":
        limit = st.number_input("Limite de cibles · 0 pour toutes",0,value=15)
        persist = st.checkbox("Remplacer les scores recalculés dans SQLite")
        if st.button("Recalculer et vérifier",width="stretch"):
            execute("Recalcul",service.replay,row=row,persist=persist,max_items_agent3=limit or None,**opts)
        return
    services = st.multiselect("Services AWS",SERVICE_NAMES,default=["iam","s3"])
    regions = st.text_input("Régions séparées par des virgules","eu-west-1")
    file = st.text_input("Export Prowler local (facultatif)",placeholder="data/prowler.ocsf.json").strip()
    baseline = st.text_input("Référence approuvée","default").strip()
    targeted = st.checkbox("Autoriser une passe de collecte ciblée")
    if targeted:
        st.warning("Le complément crée un autre scan. Sa prise en compte dans le score initial reste incertaine.")
    confirm = st.checkbox("Autoriser les lectures AWS et l’enregistrement local de ce scan")
    if st.button("Lancer l’audit AWS",disabled=not (confirm and services and baseline),type="primary",width="stretch"):
        if file and not Path(file).is_file():
            st.error("Export introuvable. Corrigez le chemin avant de lancer le scan.")
            return
        execute("Audit AWS",service.scan,services=services,
                regions=[r.strip() for r in regions.split(",") if r.strip()] or None,
                prowler_file=file or None,baseline_name=baseline,enable_targeted_collection=targeted,**opts)


def main():
    st.set_page_config(page_title="Cloud Auditor · AWS", page_icon="☁", layout="wide")
    st.html(Path(__file__).parent / "ui/style.css")
    try:
        with st.sidebar:
            options()
        if "report" not in st.session_state:
            execute("Démonstration locale · 5 cas",service.demo)
    except Exception as exc:
        st.error("Traitement interrompu. Le rapport précédent reste affiché si disponible.")
        st.text(f"{type(exc).__name__} · {exc}")
    if "report" in st.session_state:
        render(*st.session_state.report)


if __name__ == "__main__":
    main()
