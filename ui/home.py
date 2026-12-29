"""Accueil, lancement d'un audit réel et historique.

Les quatre agents sont appelés par l'orchestrateur existant. La progression est
relevée en entourant les fonctions qu'il permet déjà d'injecter : une étape n'est
déclarée terminée qu'au retour réel de la fonction correspondante.
Rien n'est lancé sans un clic.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from time import perf_counter

import boto3
import requests
import streamlit as st

from agents.agent1_cartographe import SERVICE_NAMES, run_cartography
from agents.agent2_analyste import run_analysis
from agents.agent3_evaluateur import DEFAULT_GEMINI_MODEL, GEMINI_API_URL, evaluate_run_risks
from agents.agent4_rag_verifier import build_openai_rag_verifier
from ui import service
from ui.simplified import failure_reason, french_date, mask

ROOT = Path(__file__).resolve().parents[1]

SERVICE_PLAIN = {
    "iam": "Utilisateurs et accès",
    "s3": "Stockage de fichiers",
    "ec2": "Serveurs et réseau",
    "kms": "Clés de chiffrement",
    "logs": "Journaux techniques",
    "lambda": "Programmes automatiques",
    "cloudtrail": "Journal des activités",
}
REGIONS = {
    "eu-north-1": "Stockholm", "eu-west-3": "Paris", "eu-west-1": "Irlande", "eu-central-1": "Francfort",
    "eu-south-2": "Espagne", "eu-west-2": "Londres", "us-east-1": "Virginie (États-Unis)",
    "us-west-2": "Oregon (États-Unis)", "ca-central-1": "Canada", "ap-southeast-1": "Singapour",
}
STEPS = (
    "Vérification de la clé Gemini",
    "Connexion à l'infrastructure",
    "Collecte des informations",
    "Recherche des changements et des problèmes",
    "Évaluation des risques",
    "Rédaction des conseils",
    "Vérification",
    "Préparation du rapport final",
)
ICONS = {"wait": "⚪", "run": "⏳", "done": "✅", "warn": "⚠️", "fail": "❌", "skip": "➖"}


class Progress:
    """Liste des étapes, mise à jour au fil des retours réels des agents."""

    def __init__(self):
        self.states = ["wait"] * len(STEPS)
        self.notes = [""] * len(STEPS)
        self.box = st.empty()
        self.draw()

    def set(self, index, state, note=""):
        self.states[index], self.notes[index] = state, note
        self.draw()

    def fail(self):
        for index, state in enumerate(self.states):
            if state == "run":
                self.states[index] = "fail"
        self.draw()

    def draw(self):
        self.box.markdown("\n\n".join(
            f"{ICONS[state]} **{number}. {label}**" + (f" — {note}" if note else "")
            for number, (label, state, note) in enumerate(zip(STEPS, self.states, self.notes), 1)))


def check_aws():
    """Demande à AWS qui est connecté (lecture seule). Renvoie (réussite, message sans secret)."""
    try:
        boto3.Session().client("sts").get_caller_identity()
    except Exception as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__
        if code == "NoCredentialsError":
            return False, "Aucun identifiant AWS n'a été trouvé. Vérifiez le fichier .env."
        if code in ("InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken"):
            return False, f"Les identifiants AWS sont refusés ou expirés ({code})."
        if "Connect" in code or "Timeout" in code:
            return False, f"AWS est injoignable : vérifiez la connexion internet ({code})."
        return False, f"La connexion à AWS a échoué ({code})."
    return True, "Connexion à AWS réussie."


def aws_configured():
    """Présence locale d'identifiants, sans contacter AWS."""
    try:
        return boto3.Session().get_credentials() is not None
    except Exception:
        return False


def gemini_configured():
    return bool((os.getenv("GEMINI_API_KEY") or "").strip())


def check_gemini():
    """Envoie une demande minimale à Gemini, sans donnée d'audit. Renvoie (réussite, message sans secret)."""
    key = (os.getenv("GEMINI_API_KEY") or "").strip().strip('"').strip("'")
    model = (os.getenv("GEMINI_MODEL") or os.getenv("MODEL") or DEFAULT_GEMINI_MODEL).strip().strip('"').strip("'")
    try:
        response = requests.post(GEMINI_API_URL, headers={"Authorization": f"Bearer {key}"},
                                 json={"model": model, "messages": [{"role": "user", "content": "Réponds OK"}]},
                                 timeout=20)
        response.raise_for_status()
    except Exception as exc:
        reason = "modèle introuvable" if "404" in str(exc) else failure_reason(f"{type(exc).__name__} {exc}")
        return False, f"Le test Gemini a échoué ({model}) : {reason}."
    return True, f"La clé Gemini fonctionne ({model})."


def prowler_files():
    return sorted((ROOT / "data").glob("*.ocsf.json"), key=lambda p: p.stat().st_mtime, reverse=True)


def failed_checks(path):
    """Nombre de contrôles en échec dans le fichier, ou None s'il est illisible."""
    try:
        records = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        return sum(str(r.get("status_code", "")).upper() == "FAIL" for r in records)
    except Exception:
        return None


def file_label(path):
    if path is None:
        return "Aucun : chercher seulement les changements"
    moment = datetime.fromtimestamp(Path(path).stat().st_mtime)
    return f"Contrôles de sécurité du {moment:%d/%m/%Y à %H:%M}"


def run_audit(*, services, regions, prowler_file, baseline, targeted, use_gemini):
    """Exécute le pipeline réel en affichant les étapes."""
    progress = Progress()
    started = perf_counter()
    gemini_calls = []

    # La clé Gemini d'abord : un échec est signalé, mais n'arrête pas l'audit.
    if use_gemini:
        progress.set(0, "run")
        working, message = check_gemini()
        progress.set(0, "done" if working else "warn",
                     message if working else f"{message} L'audit continue.")
    else:
        progress.set(0, "skip", "Gemini non utilisé pour cet audit")

    progress.set(1, "run")
    connected, message = check_aws()
    if not connected:
        progress.set(1, "fail", message)
        st.error(f"L'audit n'a pas démarré et rien n'a été enregistré. {message}")
        return None
    progress.set(1, "done")

    def cartography(**kwargs):
        first = progress.states[2] == "wait"
        if first:
            progress.set(2, "run")
        else:
            progress.set(6, "run", "collecte complémentaire en cours")
        result = run_cartography(**kwargs)
        if first:
            status = result.get("scan_metadata", {}).get("status")
            count = len(result.get("resources") or [])
            progress.set(2, "done" if status == "COMPLETED" else "warn",
                         f"{count} élément(s) lus" + ("" if status == "COMPLETED"
                                                      else ", certaines lectures ont été refusées"))
        return result

    def analysis(**kwargs):
        progress.set(3, "run")
        result = run_analysis(**kwargs)
        progress.set(3, "done")
        return result

    def evaluation(**kwargs):
        first = progress.states[4] == "wait"
        if first:
            progress.set(4, "run", "réalisée en même temps que l'étape 6")
            progress.set(5, "run")
        result = evaluate_run_risks(**kwargs)
        if first:
            items = result.get("assessments") or []
            advised = sum(bool((a["factors"].get("llm_proposal") or {}).get("recommendations")) for a in items)
            fallback = sum(a["factors"].get("mode") == "deterministic_fallback" for a in items)
            progress.set(4, "warn" if use_gemini and fallback else "done",
                         f"{len(items)} problème(s) notés")
            progress.set(5, "done" if advised == len(items) else "warn",
                         f"{advised} conseil(s) rédigés sur {len(items)} problème(s)")
            progress.set(6, "run")
        return result

    def counted_post(*args, **kwargs):
        try:
            response = requests.post(*args, **kwargs)
        except Exception as exc:
            gemini_calls.append(type(exc).__name__)
            raise
        gemini_calls.append(getattr(response, "status_code", 200))
        return response

    try:
        report = service.scan(
            services=services, regions=regions, prowler_file=prowler_file, baseline_name=baseline,
            enable_targeted_collection=targeted, use_llm_agent3=use_gemini, use_openai_agent4=use_gemini,
            llm_verifier=build_openai_rag_verifier(http_post=counted_post) if use_gemini else None,
            cartography_fn=cartography, analysis_fn=analysis, evaluation_fn=evaluation)
    except Exception as exc:
        progress.fail()
        st.error(f"L'audit s'est interrompu ({type(exc).__name__}). Les éléments déjà collectés "
                 "peuvent figurer dans l'historique sans rapport complet.")
        with st.expander("Détail technique"):
            st.text(mask(str(exc))[:600])
        return None

    failed = sum(code != 200 for code in gemini_calls)
    progress.set(6, "warn" if failed else "done",
                 f"{failed} demande(s) à Gemini en échec" if failed else "")
    progress.set(7, "run")
    name = f"Audit AWS · Scan #{report['run_id']}"
    st.session_state.report = (name, report, datetime.now().strftime("%d/%m/%Y %H:%M"),
                               perf_counter() - started)
    st.session_state.last_audit = {"run_id": report["run_id"], "calls": len(gemini_calls),
                                   "failed": failed, "quota": gemini_calls.count(429)}
    progress.set(7, "done")
    return report


def go_to_results():
    st.session_state.menu = "Résultats"


def home():
    st.title("🛡️ Cloud Security Auditor")
    left, right = st.columns(2)
    aws, gemini = aws_configured(), gemini_configured()
    with left:
        if aws:
            st.success("Accès AWS configuré (connexion non encore testée)")
        else:
            st.error("Accès AWS non configuré")
    with right:
        if gemini:
            st.success("Intelligence artificielle Gemini configurée (disponibilité non testée)")
        else:
            st.warning("Gemini non configuré : les notes seront calculées sans conseils rédigés")

    st.subheader("Que faut-il analyser ?")
    default_region = os.getenv("AWS_DEFAULT_REGION") or "eu-north-1"
    region_choices = list(REGIONS) if default_region in REGIONS else [default_region, *REGIONS]
    regions = st.multiselect("Région", region_choices, default=[default_region], key="home_regions",
                             format_func=lambda r: f"{REGIONS.get(r, r)} ({r})")
    services = st.multiselect("Parties à analyser", SERVICE_NAMES, default=list(SERVICE_NAMES),
                              key="home_services", format_func=lambda s: SERVICE_PLAIN.get(s, s))

    prowler_file = st.selectbox(
        "Résultats des contrôles de sécurité (outil Prowler)", [*prowler_files(), None],
        key="home_prowler", format_func=file_label)
    checks = failed_checks(prowler_file) if prowler_file else None
    if prowler_file is None:
        st.warning("Sans ce fichier, seuls les changements par rapport à la situation de référence "
                   "seront signalés : un audit peut alors n'afficher aucun problème.")
    else:
        found = f"{checks} contrôle(s) en échec. " if checks is not None else ""
        st.caption(f"{found}Ces contrôles ont été faits à la date indiquée : ce bouton ne les refait pas. "
                   "La liste des éléments du compte, elle, est relue maintenant.")

    with st.expander("Réglages avancés"):
        baseline = st.text_input("Situation de référence", "default", key="home_baseline").strip()
        targeted = st.checkbox("Relire une fois les informations manquantes après vérification",
                               key="home_targeted")

    use_gemini = st.toggle("Utiliser Gemini pour les notes, les conseils et la vérification",
                           value=gemini, disabled=not gemini, key="home_gemini")
    confirmed = st.checkbox("J'autorise la lecture de mon compte AWS, l'enregistrement des résultats "
                            "sur cet ordinateur" + (" et l'envoi à Gemini" if use_gemini else ""),
                            key="home_confirm")
    if st.button("Lancer un audit de sécurité", type="primary", width="stretch",
                 disabled=not (confirmed and services and regions and baseline)):
        if run_audit(services=services, regions=regions, prowler_file=prowler_file,
                     baseline=baseline, targeted=targeted, use_gemini=use_gemini):
            st.success("Audit terminé et enregistré.")
    if st.session_state.get("last_audit"):
        st.button(f"Voir les résultats de l'audit n° {st.session_state.last_audit['run_id']}",
                  on_click=go_to_results, width="stretch")


def open_saved(row):
    st.session_state.report = (f"Historique · Scan #{row['id']}", service.history(row),
                               datetime.now().strftime("%d/%m/%Y %H:%M"), 0.0)
    go_to_results()


def open_demo():
    st.session_state.report = ("Démonstration", service.demo(),
                               datetime.now().strftime("%d/%m/%Y %H:%M"), 0.0)
    go_to_results()


def history():
    st.title("Historique des audits")
    rows = service.runs()
    if not rows:
        st.info("Aucun audit n'est encore enregistré.")
    else:
        st.caption("Chaque audit garde les niveaux calculés à sa date : les règles ayant évolué, "
                   "les audits anciens ne sont pas directement comparables aux récents.")
    counts = {r["run_id"]: r for r in service.read_rows(
        "SELECT run_id, COUNT(*) AS total, SUM(level IN ('CRITICAL','HIGH')) AS urgent "
        "FROM risk_assessments GROUP BY run_id")} if rows else {}
    status = {"COMPLETED": "lecture complète", "PARTIAL": "lecture partielle", "ERROR": "lecture en échec"}
    for row in rows:
        kind = "🧪 Démonstration (simulé)" if row["is_simulated"] else "✅ Audit réel"
        found = counts.get(row["id"])
        summary = (f"{found['total']} problème(s), dont {found['urgent']} prioritaire(s)"
                   if found else "aucun problème noté")
        with st.container(border=True):
            text, action = st.columns([4, 1])
            text.markdown(f"**Audit n° {row['id']}** · {french_date(row['started_at'])}  \n"
                          f"{kind} · {status.get(row['status'], row['status'])} · {summary}")
            action.button("Ouvrir", key=f"open_{row['id']}", on_click=open_saved, args=(row,),
                          width="stretch")
    st.divider()
    st.caption("La démonstration utilise des données fictives et n'est pas enregistrée.")
    st.button("Voir une démonstration (données fictives)", on_click=open_demo)
