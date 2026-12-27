"""Vue simplifiée, pour un public sans connaissances techniques.

Lecture seule : aucun scan AWS, aucun appel à Gemini, aucune écriture.
"""

import json
import re
from datetime import datetime, timezone
from html import escape

import streamlit as st

from ui import service
from ui.presentation import build_audit_overview

LEVELS = {
    "CRITICAL": ("Critique", "#b42318", "80 à 100", "À corriger immédiatement."),
    "HIGH": ("Élevé", "#e8630a", "60 à 79", "À corriger rapidement."),
    "MEDIUM": ("Moyen", "#c99a06", "40 à 59", "À prévoir prochainement."),
    "LOW": ("Faible", "#2e7d5b", "20 à 39", "Amélioration conseillée."),
    "UNKNOWN": ("Non évalué", "#6b7a8d", "", "Aucune note disponible."),
}

VERDICTS = {
    "VALIDATED": ("Analyse jugée cohérente", "#2e7d5b"),
    "PENDING_VERIFICATION": ("Vérification en attente", "#c99a06"),
    "INCONCLUSIVE": ("À vérifier par une personne", "#7a4fbf"),
    "REFUTED_NEEDS_REVIEW": ("Contredit, à revoir par une personne", "#b42318"),
}
NOT_CHECKED = ("Pas encore contrôlé", "#6b7a8d")
OUTCOMES = {
    "VALIDATED": "réussie pour l'analyse du problème.",
    "PENDING_VERIFICATION": "incomplète, des informations manquent.",
    "INCONCLUSIVE": "une personne doit intervenir.",
    "REFUTED_NEEDS_REVIEW": "échouée, une affirmation est contredite.",
}

ACCESS = "Gestion des utilisateurs et de leurs accès"
DOMAINS = {
    "IAM": ACCESS,
    "S3": "Stockage de fichiers",
    "EC2": "Serveurs",
    "EC2 / Réseau": "Réseau",
    "KMS": "Clés de chiffrement",
    "CloudTrail": "Journal des activités",
    "Lambda": "Programmes automatiques",
    "CloudWatch Logs": "Journaux techniques",
}

PASSWORD_RISK = "Un mot de passe trop simple se devine plus facilement, ce qui ouvre la porte à un intrus."

# Explications rédigées pour cette page à partir du contrôle effectué (aucune n'est calculée).
PLAIN = {
    "iam_aws_attached_policy_no_administrative_privileges": (
        "Un droit « tout faire » est utilisé",
        "Une autorisation donnant tous les pouvoirs sur le compte est attribuée.",
        "Si la personne ou le programme qui la détient est piraté, tout le compte peut l'être."),
    "iam_root_credentials_management_enabled": (
        "Le compte principal n'est pas protégé de façon centralisée",
        "La gestion centralisée des accès du compte propriétaire n'est pas activée.",
        "Le compte propriétaire peut tout faire : sa perte serait très grave."),
    "iam_role_cross_service_confused_deputy_prevention": (
        "Un service automatique pourrait être détourné",
        "Une autorisation accordée à un service ne précise pas pour le compte de qui il agit.",
        "Un tiers pourrait faire agir ce service à sa place."),
    "iam_user_hardware_mfa_enabled": (
        "Pas de clé physique de sécurité à la connexion",
        "Un utilisateur n'a pas de boîtier physique pour confirmer son identité.",
        "Un mot de passe volé peut suffire, ou la seconde protection être moins solide."),
    "iam_user_with_temporary_credentials": (
        "Des codes d'accès permanents sont utilisés",
        "Un utilisateur se sert de codes qui n'expirent pas tout seuls.",
        "S'ils sont copiés, ils restent utilisables longtemps."),
    "iam_password_policy_expires_passwords_within_90_days_or_less": (
        "Les mots de passe n'expirent pas assez souvent",
        "Rien n'oblige à changer de mot de passe tous les 90 jours au plus.",
        "Un mot de passe volé reste valable longtemps."),
    "iam_password_policy_minimum_length_14": (
        "Les mots de passe peuvent être trop courts",
        "La règle n'impose pas au moins 14 caractères.", PASSWORD_RISK),
    "iam_password_policy_number": (
        "Les mots de passe peuvent ne contenir aucun chiffre",
        "La règle n'impose pas de chiffre.", PASSWORD_RISK),
    "iam_password_policy_symbol": (
        "Les mots de passe peuvent ne contenir aucun symbole",
        "La règle n'impose pas de caractère spécial.", PASSWORD_RISK),
    "iam_password_policy_uppercase": (
        "Les mots de passe peuvent ne contenir aucune majuscule",
        "La règle n'impose pas de lettre majuscule.", PASSWORD_RISK),
    "iam_password_policy_lowercase": (
        "Les mots de passe peuvent ne contenir aucune minuscule",
        "La règle n'impose pas de lettre minuscule.", PASSWORD_RISK),
    "iam_password_policy_reuse_24": (
        "D'anciens mots de passe peuvent être réutilisés",
        "La règle n'empêche pas de reprendre les 24 derniers mots de passe.",
        "Un ancien mot de passe déjà volé peut redevenir valable."),
    "iam_policy_attached_only_to_group_or_roles": (
        "Des droits sont donnés personne par personne",
        "Le contrôle porte sur des droits attribués directement à un utilisateur plutôt qu'à un groupe.",
        "Les droits deviennent difficiles à suivre et des accès inutiles peuvent rester."),
    "iam_role_access_not_stale_to_bedrock": (
        "Un accès à l'intelligence artificielle ne semble plus utilisé",
        "Un profil d'accès peut utiliser un service d'intelligence artificielle sans l'avoir fait récemment.",
        "Un accès inutile est une porte de plus qu'un intrus pourrait emprunter."),
    "iam_user_access_not_stale_to_bedrock": (
        "Un utilisateur garde un accès à l'intelligence artificielle inutilisé",
        "Un utilisateur peut utiliser ce service sans l'avoir fait récemment.",
        "Un accès inutile est une porte de plus qu'un intrus pourrait emprunter."),
    "iam_user_access_not_stale_to_sagemaker": (
        "Un utilisateur garde un accès à un outil d'apprentissage inutilisé",
        "Un utilisateur peut utiliser cet outil d'intelligence artificielle sans l'avoir fait récemment.",
        "Un accès inutile est une porte de plus qu'un intrus pourrait emprunter."),
    "iam_securityaudit_role_created": (
        "Aucun profil réservé au contrôle de sécurité",
        "Aucun profil d'accès n'est prévu pour les personnes chargées de vérifier la sécurité.",
        "Les contrôles sont plus difficiles ou se font avec des droits trop larges."),
    "iam_support_role_created": (
        "Aucun profil réservé à l'assistance",
        "Aucun profil d'accès n'est prévu pour contacter l'assistance d'Amazon.",
        "En cas d'incident, demander de l'aide peut prendre plus de temps."),
}

# Reformulation du vocabulaire spécialisé. Le texte d'origine reste consultable.
GLOSSARY = [
    (r"\(identifiant arn:[^\s)]+\)", ""),
    (r"\bà arn:aws:iam::aws:policy/AdministratorAccess", "au droit « tout faire »"),
    (r"arn:aws:iam::aws:policy/AdministratorAccess", "le droit « tout faire »"),
    (r"arn:aws:iam::\d*:(?:user|role)/(?:[\w.\-]+/)*([\w.\-]*[\w\-])", r"« \1 »"),
    (r"\b\d{12}\b", "(numéro masqué)"),
    (r",? (?:\((?:telles que|comme) aws:[^)]*\)|(?:telles que|comme) aws:\w+(?: ou aws:\w+)?)", ""),
    (r"\bd'authentification multifacteur(?: \(MFA\))?(?: matériel(?:le)?)?", "de double vérification"),
    (r"\b(?:l'|une )authentification multifacteur(?: \(MFA\))? matérielle", "la double vérification par boîtier"),
    (r"\bl'authentification multifacteur(?: \(MFA\))?", "la double vérification à la connexion"),
    (r"authentification multifacteur(?: \(MFA\))?", "double vérification à la connexion"),
    (r"(?:dispositif|appareil|équipement) MFA matériel ou virtuel", "boîtier (ou une application) de double vérification"),
    (r"(?:dispositif|appareil|équipement|matériel) MFA(?: matériel)?(?: compatible)?",
     "boîtier de double vérification"),
    (r"\b(?:le|la) MFA matériel(?:le)?\b", "la double vérification par boîtier"),
    (r"\bMFA matériel(?:le)?\b", "double vérification par boîtier"),
    (r"\bdu MFA\b", "de la double vérification"),
    (r"\b(?:le|la) MFA\b", "la double vérification"),
    (r"\bun MFA\b", "une double vérification"),
    (r"\bMFA\b", "double vérification"),
    (r"\bla console de gestion AWS\b", "l'interface d'administration Amazon"),
    (r"\b(?:la )?console (?:AWS IAM|IAM d'AWS|IAM)\b", "l'interface d'administration Amazon"),
    (r"\bservice IAM dans la console AWS\b", "menu des accès dans l'interface Amazon"),
    (r"\bBedrock\b", "« Bedrock » (intelligence artificielle d'Amazon)"),
    (r"\bSageMaker\b", "« SageMaker » (outil d'apprentissage d'Amazon)"),
    (r"député confus", "détournement d'un service"),
    (r"\s*\((?:Trust Policy|Account settings)\)", ""),
    (r"'Account settings'", "« Paramètres du compte »"),
    (r"'Password policy'", "« Règles des mots de passe »"),
    (r"politiques? de confiance", "règle de confiance"),
    (r"\bfinding(?: corrélé)?\b", "signalement"),
    (r"\bLa règle iam_\w+", "Ce contrôle"),
    (r"\b(?:inline|inlinées?)\b", "intégrées"),
    (r"\bAWS\b(?!:)", "Amazon"),
    (r"\s*\bIAM\b", ""),
    (r" +(?=[.,])", ""),
]

# Classes préfixées « vs- » : ui/style.css définit déjà d'autres « hero » pour l'application.
CSS = """<style>
.vs-hero{background:linear-gradient(120deg,#0d243f,#145b65);color:#fff;border-radius:18px;padding:24px 30px}
.vs-hero h2{color:#fff;margin:0;font-size:28px;padding:0}.vs-hero p{margin:8px 0 0;font-size:16px;color:#d8e8f0}
.vs-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:12px;margin:12px 0}
.vs-tile,.vs-card{background:#fff;border:1px solid #dce5ef;border-radius:14px;padding:16px 18px;color:#19314a}
.vs-tile{border-top:5px solid var(--c)}.vs-tile b{display:block;font-size:34px;line-height:1.2}
.vs-card{border-left:6px solid var(--c);margin:12px 0}.vs-card h4{margin:4px 0 8px;padding:0;font-size:18px}
.vs-card p{margin:6px 0;line-height:1.55}.vs-card ol{margin:6px 0}
.vs-pill{display:inline-block;border-radius:20px;padding:2px 11px;margin:0 6px 4px 0;font-size:12.5px;
font-weight:700;color:#fff;background:var(--c)}
.vs-muted{color:#5a6d82;font-size:13px}
.vs-flag{background:#fff4e5;border:1px solid #e8a33d;border-radius:10px;padding:8px 12px}
.vs-row{display:grid;grid-template-columns:minmax(150px,34%) 1fr 46px;gap:10px;align-items:center;margin:8px 0;font-size:14px}
.vs-row div{background:#edf2f7;border-radius:8px;height:12px;overflow:hidden}
.vs-row i{display:block;height:100%;background:var(--c)}
</style>"""

SHORT_LIST = 5

# Contrôle de pertinence propre à la page : mots attendus dans un conseil, par type de problème.
TOPICS = {
    "iam_aws_attached_policy_no_administrative_privileges": r"privil|administrat|politique|droit",
    "iam_root_credentials_management_enabled": r"racine|root",
    "iam_role_cross_service_confused_deputy_prevention": r"confus|confiance|source",
    "iam_user_hardware_mfa_enabled": r"mfa|multifacteur",
    "iam_user_with_temporary_credentials": r"temporaire|clés? d.accès|longue durée|permanent",
    "iam_policy_attached_only_to_group_or_roles": r"groupe|directement",
    "iam_role_access_not_stale_to_bedrock": r"bedrock",
    "iam_user_access_not_stale_to_bedrock": r"bedrock",
    "iam_user_access_not_stale_to_sagemaker": r"sagemaker",
    "iam_securityaudit_role_created": r"audit",
    "iam_support_role_created": r"support|assistance",
}


def doubtful(rule_id, item):
    """Explique pourquoi un conseil paraît hors sujet, ou renvoie une chaîne vide."""
    text = " ".join([item.get("title") or "", item.get("solution") or "",
                     *(item.get("steps") or [])]).lower()
    expected = "mot(s)? de passe" if "password_policy" in rule_id else TOPICS.get(rule_id)
    if not expected:
        return ""
    if not re.search(r"mfa|root", rule_id) and re.search(r"\bmfa\b|multifacteur", text):
        return "Il parle de la double vérification à la connexion, alors que le problème porte sur autre chose."
    if not re.search(expected, text):
        return "Il n'aborde pas le sujet du problème."
    return ""


def simple(text):
    """Remplace le vocabulaire spécialisé sans ajouter d'information."""
    text = str(text or "")
    for pattern, replacement in GLOSSARY:
        text = re.sub(pattern, replacement, text, flags=re.IGNORECASE)
    text = text.strip()
    return text[:1].upper() + text[1:]


def mask(text):
    return re.sub(r"\b\d{12}\b", "************", str(text or ""))


def french_date(value):
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    return moment.astimezone(timezone.utc).strftime("%d/%m/%Y à %H:%M (UTC)")


def level_of(view):
    code = view["identification"]["risk"]["code"]
    return code if code in LEVELS else "UNKNOWN"


def verdict_of(view):
    return view["interpretation"]["conclusion"]["status_code"]


def wording(view):
    ident = view["identification"]
    known = PLAIN.get(view["technical"]["rule_id"])
    if known:
        return known
    if ident["target_type"] == "DRIFT":
        return ("Un élément a changé depuis la situation approuvée",
                "Un ajout, un retrait ou une modification a été observé.",
                "Un changement non prévu peut affaiblir la protection.")
    return ("Point de sécurité signalé",
            "Aucune explication simple n'est disponible pour ce contrôle.",
            "Voir le texte d'origine ci-dessous.")


def pills(view):
    label, color, *_ = LEVELS[level_of(view)]
    verdict, verdict_color = VERDICTS.get(verdict_of(view), NOT_CHECKED)
    return (f'<span class="vs-pill" style="--c:{color}">Risque {label.lower()}</span>'
            f'<span class="vs-pill" style="--c:{verdict_color}">{verdict}</span>')


def card(color, inner):
    st.html(f'<div class="vs-card" style="--c:{color}">{inner}</div>')


def bar(label, value, maximum, color, shown):
    width = 0 if not maximum else min(100, 100 * value / maximum)
    return (f'<div class="vs-row" style="--c:{color}"><span>{escape(label)}</span>'
            f'<div><i style="width:{width:.0f}%"></i></div><b>{escape(str(shown))}</b></div>')


KNOWN_SUBJECTS = {
    "AdministratorAccess": "le droit « tout faire »",
    "password-policy": "les règles des mots de passe",
    "SecurityAudit": "le profil de contrôle de sécurité",
    "AWSSupportAccess": "le profil d'assistance",
}


def subject(view):
    short = view["identification"]["resource_short"].split("/")[-1]
    if short in KNOWN_SUBJECTS:
        return KNOWN_SUBJECTS[short]
    if re.fullmatch(r"\d{12}|root|<?root_account>?|Ressource non précisée", short):
        return "le compte dans son ensemble"
    return mask(short)


def severity_bars(views, summary):
    return "".join(bar(LEVELS[k][0], summary["risk_counts"][k], len(views), LEVELS[k][1],
                       summary["risk_counts"][k]) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))


def first_ones(views, key):
    """Limite la longueur de l'écran, avec un bouton pour tout voir."""
    if len(views) <= SHORT_LIST or st.toggle(f"Afficher les {len(views)} éléments", key=key):
        return views
    st.caption(f"Les {SHORT_LIST} plus graves sur {len(views)}.")
    return views[:SHORT_LIST]


def overview(views, summary, run):
    counts = summary["risk_counts"]
    total = len(views)
    scores = [v["identification"]["risk"]["score"] for v in views
              if isinstance(v["identification"]["risk"]["score"], (int, float))]
    if counts["CRITICAL"]:
        state, color = "Préoccupant", LEVELS["CRITICAL"][1]
    elif counts["HIGH"]:
        state, color = "À renforcer", LEVELS["HIGH"][1]
    elif counts["MEDIUM"]:
        state, color = "Des points à améliorer", LEVELS["MEDIUM"][1]
    else:
        state, color = "Satisfaisant sur les points examinés", LEVELS["LOW"][1]
    unsure = sum(verdict_of(v) != "VALIDATED" for v in views)

    st.subheader(f"État général : {state}")
    card(color, f"<p><b>{total} points à traiter</b> ont été signalés, dont "
                f"<b>{counts['CRITICAL'] + counts['HIGH']}</b> à corriger en priorité. "
                f"<b>{unsure}</b> d'entre eux doivent encore être vérifiés avant d'être considérés comme certains.</p>")
    average = f"{sum(scores) / len(scores):.0f}" if scores else "—"
    highest = f"{max(scores):.0f}" if scores else "—"
    tiles = [("Note moyenne de risque sur 100", average, color),
             ("Note la plus élevée", highest, color)]
    tiles += [(f"Risque {LEVELS[k][0].lower()}", counts[k], LEVELS[k][1])
              for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
    if counts["UNKNOWN"]:
        tiles.append(("Non évalués", counts["UNKNOWN"], LEVELS["UNKNOWN"][1]))
    st.html('<div class="vs-grid">' + "".join(
        f'<div class="vs-tile" style="--c:{c}"><b>{n}</b>{t}</div>' for t, n, c in tiles) + "</div>")
    st.caption("Plus la note est haute, plus le risque est important. La note moyenne est calculée par "
               "cette page : le système note chaque problème, mais ne donne pas de note globale officielle.")

    st.markdown("**Répartition par gravité**")
    st.html(severity_bars(views, summary))

    domains = {}
    for name, number in ((v["identification"]["service"], 1) for v in views):
        label = DOMAINS.get(name, "Autre domaine")
        domains[label] = domains.get(label, 0) + number
    st.markdown("**Domaines concernés**")
    st.html("".join(bar(k, n, total, "#08776d", n) for k, n in domains.items()))
    resources = {}
    for view in views:
        resources[subject(view)] = resources.get(subject(view), 0) + 1
    st.markdown("**Éléments du compte concernés**")
    ordered = sorted(resources.items(), key=lambda kv: -kv[1])
    st.html("".join(bar(name, count, total, "#5183d7", count) for name, count in ordered[:RESOURCE_LIMIT]))
    if len(ordered) > RESOURCE_LIMIT:
        st.caption(f"et {len(ordered) - RESOURCE_LIMIT} autre(s).")
    if run.get("status", "COMPLETED") != "COMPLETED":
        st.warning("L'analyse n'a pas pu tout lire : certains éléments ont été refusés ou ont échoué. "
                   "L'absence de problème ailleurs ne prouve pas que tout va bien.")


def problems(views):
    st.caption("Du plus grave au moins grave. « Signalé » ne veut pas dire « prouvé » : "
               "regardez l'étiquette de vérification.")
    chosen = st.radio("Afficher", ["Tous"] + [LEVELS[k][0] for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")],
                      horizontal=True, key="vs_level")
    shown = [v for v in views if chosen == "Tous" or LEVELS[level_of(v)][0] == chosen]
    if not shown:
        st.info("Aucun problème de ce niveau dans cette analyse.")
    for view in first_ones(shown, "vs_all_problems"):
        title, what, why = wording(view)
        score = view["identification"]["risk"]["score"]
        note = f"{score:.0f} sur 100" if isinstance(score, (int, float)) else "non disponible"
        card(LEVELS[level_of(view)][1],
             f"{pills(view)}<h4>{escape(title)}</h4>"
             f"<p><b>Ce qui est signalé :</b> {escape(what)}</p>"
             f"<p><b>Pourquoi c'est un risque :</b> {escape(why)}</p>"
             f'<p class="vs-muted">Note : {note} · Concerne : {escape(subject(view))}</p>')


def recommendations(views):
    st.caption("Conseils rédigés par le troisième assistant du système (intelligence artificielle), "
               "liés au problème pour lequel ils ont été écrits. "
               "Le quatrième vérifie l'analyse du problème, pas le texte du conseil. Rien n'a été exécuté. "
               "Les mots techniques sont simplifiés ; le texte exact reste consultable.")
    advised = [v for v in views if v["llm_recommendations"]["items"]]
    missing = len(views) - len(advised)
    flagged = sum(bool(doubtful(v["technical"]["rule_id"], item))
                  for v in advised for item in v["llm_recommendations"]["items"])
    if flagged:
        st.warning(f"{flagged} conseil(s) ne semblent pas répondre à leur problème. Ils sont signalés "
                   "ci-dessous par une comparaison de mots faite par cette page, à faire vérifier.")
    for view in first_ones(advised, "vs_all_advice"):
        items = view["llm_recommendations"]["items"]
        title = wording(view)[0]
        for item in items:
            action, _, reason = item["solution"].partition("\n\n")
            reason = item.get("why") or reason
            steps = "".join(f"<li>{escape(simple(s))}</li>" for s in item.get("steps") or [])
            caution = ("" if verdict_of(view) == "VALIDATED" else
                       "<p><b>⚠ À vérifier avant d'agir :</b> ce problème n'est pas confirmé.</p>")
            doubt = doubtful(view["technical"]["rule_id"], item)
            if doubt:
                caution = f'<p class="vs-flag"><b>Pertinence douteuse.</b> {doubt}</p>' + caution
            card(LEVELS[level_of(view)][1],
                 f'{pills(view)}<p class="vs-muted">Problème : {escape(title)} ({escape(subject(view))})</p>'
                 f"<h4>{escape(simple(item['title']))}</h4>"
                 f"<p><b>Ce qu'il faut faire :</b> {escape(simple(action))}</p>"
                 + (f"<p><b>Pourquoi :</b> {escape(simple(reason))}</p>" if reason else "")
                 + (f"<ol>{steps}</ol>" if steps else "")
                 + f"<p><b>Vérification :</b> {OUTCOMES.get(verdict_of(view), 'non réalisée.')}</p>" + caution)
            with st.expander("Texte exact produit par le système"):
                st.text(mask("\n\n".join([item["title"], item["solution"], item.get("why", ""),
                                          *(item.get("steps") or [])])))
    if missing:
        st.info(f"Le système n'a produit aucun conseil pour {missing} problème(s). "
                "Aucun conseil n'a été ajouté à sa place.")


def risks(views):
    st.markdown("**Ce que veulent dire les niveaux**")
    st.html('<div class="vs-grid">' + "".join(
        f'<div class="vs-tile" style="--c:{color}"><strong>{label} : {span}</strong><br>{meaning}</div>'
        for label, color, span, meaning in list(LEVELS.values())[:4]) + "</div>")

    st.subheader("Pourquoi ce niveau ?")
    st.write("Chaque problème reçoit trois notes de 1 à 5 : **la gravité de la faille**, "
             "**la facilité pour l'atteindre** et **l'étendue des dégâts possibles**. "
             "La gravité compte pour 40 %, les deux autres pour 30 % chacune.")
    if not views:
        return
    index = st.selectbox("Choisissez un problème", range(len(views)),
                         format_func=lambda i: f"{i + 1}. {wording(views[i])[0]} ({subject(views[i])})")
    view = views[index]
    label, color, *_ = LEVELS[level_of(view)]
    names = ("Gravité de la faille", "Facilité pour l'atteindre", "Dégâts possibles")
    axes = "".join(bar(name, value, 5, color, f"{value:.0f}/5")
                   for name, value in zip(names, view["technical"]["axes"])
                   if isinstance(value, (int, float)))
    score = view["identification"]["risk"]["score"]
    total = f"<h4>Résultat : {score:.0f} sur 100, risque {label.lower()}</h4>" if isinstance(
        score, (int, float)) else ""
    card(color, pills(view) + (axes or "<p>Détail des notes non disponible.</p>") + total)


def checks(views):
    pending = [v for v in views if verdict_of(v) != "VALIDATED"]
    person = sum(bool(v["human_review"]) for v in views)
    st.html('<div class="vs-grid">' + "".join(
        f'<div class="vs-tile" style="--c:{color}"><b>{number}</b>{label}</div>' for label, number, color in (
            ("Analyse jugée cohérente", len(views) - len(pending), "#2e7d5b"),
            ("Non confirmés", len(pending), "#c99a06"),
            ("Dont : une personne doit vérifier", person, "#7a4fbf"))) + "</div>")
    st.caption("« Cohérente » veut dire que le contrôle n'a pas trouvé d'erreur dans le raisonnement. "
               "Aucun problème n'a été prouvé directement sur le compte.")
    if pending:
        st.markdown("**Points non confirmés**")
    for view in first_ones(pending, "vs_all_checks"):
        alerts = view["technical"]["alerts"]
        kinds = {a.get("alert_type") for a in alerts} | {a.get("alert_status") for a in alerts}
        reasons = [text for key, text in (
            ("INSUFFICIENT_INFORMATION", "Il manque des informations pour conclure."),
            ("UNSUPPORTED_EVIDENCE", "Une justification proposée n'a pas pu être prouvée."),
            ("CONTRADICTION", "Deux informations se contredisent."),
            ("CONTROL_MISINTERPRETATION", "Le contrôle semble avoir été mal interprété."),
            ("RAG_INCONCLUSIVE", "La documentation consultée ne permet pas de trancher."),
            ("RAG_REFUTED", "La documentation consultée contredit une affirmation."),
            ("PENDING_COLLECTION", "Des informations supplémentaires doivent être récupérées."),
            ("UNVERIFIABLE_TECHNICAL", "L'accès nécessaire à la vérification a été refusé."),
        ) if key in kinds] or ["Le quatrième assistant n'a pas pu confirmer ce point."]
        card(VERDICTS.get(verdict_of(view), NOT_CHECKED)[1],
             f"{pills(view)}<h4>{escape(wording(view)[0])}</h4>"
             f'<p class="vs-muted">Concerne : {escape(subject(view))}</p>'
             "<ul>" + "".join(f"<li>{r}</li>" for r in reasons) + "</ul>")


def saved_analyses():
    runs = service.runs()
    if not runs:
        return [], 0
    checked = {r["run_id"] for r in service.read_rows("SELECT run_id FROM agent4_reports")} \
        if service.read_rows("SELECT 1 FROM sqlite_master WHERE name='agent4_reports'") else set()
    return runs, next((i for i, r in enumerate(runs) if r["id"] in checked), 0)


def failure_reason(text):
    """Traduit la cause d'un échec de Gemini sans reproduire le message d'origine."""
    text = str(text).lower()
    for pattern, reason in (
            (r"429|quota|too many", "quota ou limite de demandes atteint"),
            (r"401|403|unauthorized|forbidden", "clé refusée"),
            (r"clé api absente", "clé absente"),
            (r"timeout|timed out", "délai dépassé"),
            (r"50[0234]|unavailable", "service momentanément indisponible"),
            (r"connection|network|resolve", "connexion impossible")):
        if re.search(pattern, text):
            return reason
    return "réponse inexploitable"


def gemini_status(data):
    """Dit ce que Gemini a réellement produit, d'après les résultats enregistrés."""
    used, failures = 0, {}
    for item in data["agent3"]["assessments"]:
        factors = item.get("factors") or {}
        if factors.get("mode") == "hybrid_llm":
            used += 1
            continue
        notes = [str(n) for n in factors.get("uncertainties") or []]
        cause = next((n for n in notes if n.lower().startswith("raison du fallback")), "")
        if cause and "use_llm=false" not in cause.lower():
            reason = failure_reason(cause)
            failures[reason] = failures.get(reason, 0) + 1
    report = data.get("agent4") or {}
    text = json.dumps(report, ensure_ascii=False)
    check_errors = len(re.findall(r"Échec lors de l'appel au vérificateur LLM|Réponse LLM (?:malformée|incomplète)",
                                  text))
    return used, failures, (report.get("summary") or {}).get("rag_mode") == "llm", check_errors


def show_gemini(data):
    used, failures, checked_by_ai, check_errors = gemini_status(data)
    if failures:
        detail = " ; ".join(f"{count} ({reason})" for reason, count in failures.items())
        st.error(f"Gemini a échoué pour {sum(failures.values())} problème(s) : {detail}. Leurs notes ont été "
                 "calculées par la règle de secours, sans conseil rédigé.")
    if check_errors:
        st.error("La vérification par Gemini a échoué au moins une fois : les points concernés restent "
                 "non confirmés.")
    if used:
        st.caption(f"Gemini a proposé les notes de {used} problème(s)"
                   + (" et a participé à la vérification." if checked_by_ai
                      else " ; la vérification s'est faite sans lui."))
    elif not failures:
        st.caption("Gemini n'a pas été utilisé pour les notes de cette analyse.")


RESOURCE_LIMIT = 8


def render_simplified(opened=None):
    """Affiche la vue simplifiée. `opened` : rapport déjà ouvert dans l'application."""
    st.html(CSS)
    st.html('<div class="vs-hero"><h2>🛡️ Notre espace en ligne est-il bien protégé ?</h2>'
            "<p>Un système à quatre assistants inspecte un compte Amazon, note les risques, "
            "propose des actions et signale ce qu'une personne doit vérifier.</p></div>")

    choices, default = saved_analyses()
    opened = opened or {}
    if opened.get("is_demo"):
        choices, default = [{"id": None, "demo": True}, *choices], 0
    else:
        default = next((i for i, r in enumerate(choices) if r["id"] == opened.get("run_id")), default)
    if not choices:
        st.info("Aucune analyse notée n'est enregistrée. Cette vue n'en lance pas.")
        return
    run = st.selectbox(
        "Analyse présentée", choices, index=default, key=f"vs_run_{opened.get('run_id', opened.get('is_demo'))}",
        format_func=lambda r: "Exemple de démonstration (ouvert dans l'application)" if r.get("demo")
        else f"Analyse n° {r['id']} du {french_date(r['started_at'])}"
        + (" · DÉMONSTRATION" if r["is_simulated"] else ""))

    if run.get("demo"):
        data = opened
        st.error("DÉMONSTRATION : ces résultats viennent d'un exemple et ne décrivent aucun compte réel.")
    else:
        data = service.history(run)
        if run["is_simulated"]:
            st.error("DÉMONSTRATION : ces résultats sont simulés et ne décrivent aucun compte réel.")
        else:
            st.success("Résultats enregistrés d'une analyse réelle du compte. "
                       "Ils datent du jour de l'analyse : la situation a pu changer depuis.")
        if run["status"] == "ERROR":
            st.error("Cette analyse a échoué en grande partie : ses résultats ne sont pas fiables.")

    report = data.get("agent4") or {}
    if not report:
        st.warning("Le contrôle final n'a pas été enregistré pour cette analyse : "
                   "aucun problème ne doit être considéré comme confirmé.")
    checks_by_ref = {c.get("target_ref"): c for c in report.get("assessments") or []}
    result = build_audit_overview(
        data, data["agent3"]["assessments"], list(checks_by_ref.values()),
        agent2=data.get("agent2"), recommendations=data.get("recommendations"))
    order = list(LEVELS)
    views = sorted(result["views"], key=lambda v: (
        order.index(level_of(v)), -(v["identification"]["risk"]["score"] or 0)))
    for view in views:
        check = checks_by_ref.get(view["identification"]["target_ref"]) or {}
        view["human_review"] = check.get("requires_human_review")

    if not run.get("demo"):
        show_gemini(data)
    if not views:
        st.warning("Aucun problème n'a été noté dans cette analyse. Cela ne prouve pas que le compte est "
                   "sûr : sans fichier de contrôles de sécurité ni situation de référence, peu de choses "
                   "peuvent être détectées.")
        return

    tabs = st.tabs(["Vue générale", "Problèmes détectés", "Recommandations",
                    "Vérification", "Comprendre les notes"])
    with tabs[0]:
        overview(views, result["summary"], run)
    with tabs[1]:
        problems(views)
    with tabs[2]:
        recommendations(views)
    with tabs[3]:
        checks(views)
    with tabs[4]:
        risks(views)
