"""Génère « Rapport_Jury_Cloud_Security_Auditor.docx » à la racine du projet.

Dépendance (hors application) : pip install python-docx
Usage : python scripts/generer_rapport_jury.py

Les chiffres de l'étude de cas proviennent de l'audit enregistré n°9 (base locale) ;
ils sont figés ici pour que le document reste reproductible sans la base.
"""

from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

OUTPUT = Path(__file__).resolve().parents[1] / "Rapport_Jury_Cloud_Security_Auditor.docx"
NAVY = RGBColor(0x0D, 0x24, 0x3F)
TEAL = RGBColor(0x08, 0x5F, 0x57)
GREY = RGBColor(0x55, 0x65, 0x75)

doc = Document()


# --------------------------------------------------------------------------- outils

def shade(cell, color):
    props = cell._tc.get_or_add_tcPr()
    fill = OxmlElement("w:shd")
    fill.set(qn("w:val"), "clear")
    fill.set(qn("w:fill"), color)
    props.append(fill)


def borders(table, **edges):
    """edges : top/left/bottom/right/insideH/insideV -> (taille, couleur) ou None."""
    node = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        element = OxmlElement(f"w:{edge}")
        spec = edges.get(edge)
        element.set(qn("w:val"), "single" if spec else "nil")
        if spec:
            element.set(qn("w:sz"), str(spec[0]))
            element.set(qn("w:color"), spec[1])
        node.append(element)
    table._tbl.tblPr.append(node)


def keep_row(row, header=False):
    props = row._tr.get_or_add_trPr()
    props.append(OxmlElement("w:cantSplit"))
    if header:
        props.append(OxmlElement("w:tblHeader"))


def field(paragraph, instruction, placeholder=""):
    run = paragraph.add_run()
    for kind in ("begin", None, "separate"):
        if kind is None:
            text = OxmlElement("w:instrText")
            text.set(qn("xml:space"), "preserve")
            text.text = instruction
            run._r.append(text)
        else:
            char = OxmlElement("w:fldChar")
            char.set(qn("w:fldCharType"), kind)
            run._r.append(char)
    value = OxmlElement("w:t")
    value.text = placeholder
    run._r.append(value)
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    run._r.append(end)


def para(text="", *, bold=False, italic=False, size=None, color=None, align=None, after=None):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold, run.italic = bold, italic
    if size:
        run.font.size = Pt(size)
    if color:
        run.font.color.rgb = color
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY if align is None else align
    if after is not None:
        p.paragraph_format.space_after = Pt(after)
    return p


def rich(*parts, style=None):
    """Paragraphe alternant texte normal et gras : rich("a", ("gras",), "b")."""
    p = doc.add_paragraph(style=style)
    for part in parts:
        if isinstance(part, tuple):
            p.add_run(part[0]).bold = True
        else:
            p.add_run(part)
    if style is None:
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    return p


def bullets(items):
    for item in items:
        if isinstance(item, tuple):
            rich((item[0],), " " + item[1], style="List Bullet")
        else:
            doc.add_paragraph(item, style="List Bullet")


def h1(text):
    doc.add_heading(text, level=1)


def h2(text):
    doc.add_heading(text, level=2)


def h3(text):
    doc.add_heading(text, level=3)


table_count = 0


def table(caption, header, rows, widths):
    global table_count
    table_count += 1
    cap = para(f"Tableau {table_count} – {caption}", italic=True, size=9.5, color=GREY,
               align=WD_ALIGN_PARAGRAPH.LEFT, after=3)
    cap.paragraph_format.keep_with_next = True
    t = doc.add_table(rows=1, cols=len(header))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    line = (4, "B8C4D2")
    borders(t, top=(10, "0D243F"), bottom=(10, "0D243F"), insideH=line)
    for index, row in enumerate([header] + rows):
        cells = t.rows[0].cells if index == 0 else t.add_row().cells
        keep_row(t.rows[index], header=index == 0)
        for cell, value, width in zip(cells, row, widths):
            cell.width = Cm(width)
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.0
            if index < len(rows):
                p.paragraph_format.keep_with_next = True
            run = p.add_run(str(value))
            run.font.size = Pt(9.5)
            if index == 0:
                run.bold = True
                run.font.color.rgb = NAVY
                shade(cell, "E7EEF6")
    para(after=0)


def box(title, lines, color="08776D", fill="EEF7F5"):
    """Encadré méthodologique."""
    t = doc.add_table(rows=1, cols=1)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    borders(t, left=(30, color))
    keep_row(t.rows[0])
    cell = t.rows[0].cells[0]
    cell.width = Cm(16)
    shade(cell, fill)
    head = cell.paragraphs[0]
    head.paragraph_format.space_after = Pt(2)
    run = head.add_run(title)
    run.bold = True
    run.font.color.rgb = TEAL
    for line in lines:
        p = cell.add_paragraph(line)
        p.paragraph_format.space_after = Pt(2)
        for r in p.runs:
            r.font.size = Pt(10)
    para(after=0)


def flow(steps):
    """Schéma vertical : une boîte par étape, reliées par des flèches."""
    for index, (title, text) in enumerate(steps):
        t = doc.add_table(rows=1, cols=1)
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        line = (8, "0D243F")
        borders(t, top=line, bottom=line, left=line, right=line)
        keep_row(t.rows[0])
        cell = t.rows[0].cells[0]
        cell.width = Cm(12.5)
        shade(cell, "F3F6FA")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.keep_with_next = True
        r = p.add_run(title)
        r.bold = True
        r.font.size = Pt(10)
        r.font.color.rgb = NAVY
        p.add_run("\n" + text).font.size = Pt(9)
        if index < len(steps) - 1:
            arrow = para("▼", size=9, color=TEAL, align=WD_ALIGN_PARAGRAPH.CENTER, after=0)
            arrow.paragraph_format.keep_with_next = True
            arrow.paragraph_format.line_spacing = 1.0


# --------------------------------------------------------------------------- styles

section = doc.sections[0]
section.page_height, section.page_width = Cm(29.7), Cm(21)
section.top_margin = section.bottom_margin = Cm(2.3)
section.left_margin = section.right_margin = Cm(2.5)

normal = doc.styles["Normal"]
normal.font.name = "Calibri"
normal.font.size = Pt(11)
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.line_spacing = 1.15
for name, size, color, before in (("Heading 1", 17, NAVY, 0), ("Heading 2", 13, TEAL, 12),
                                  ("Heading 3", 11.5, NAVY, 8)):
    style = doc.styles[name]
    style.font.name = "Cambria"
    style.font.size = Pt(size)
    style.font.color.rgb = color
    style.font.bold = True
    fonts = style.element.rPr.rFonts
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        fonts.attrib.pop(qn(attr), None)
    style.paragraph_format.space_before = Pt(before)
    style.paragraph_format.space_after = Pt(6)
    style.paragraph_format.keep_with_next = True
doc.styles["Heading 1"].paragraph_format.page_break_before = True
language = OxmlElement("w:lang")
language.set(qn("w:val"), "fr-FR")
normal.element.get_or_add_rPr().append(language)

# --------------------------------------------------------------------------- page de garde

C = WD_ALIGN_PARAGRAPH.CENTER
para("[Université – Établissement]", size=12, color=GREY, align=C, after=0)
para("Master 2 – IA Agentique et Cybersécurité Cloud", bold=True, size=12, color=NAVY, align=C, after=0)
para("Année universitaire 2026-2027", size=11, color=GREY, align=C, after=70)
para("RAPPORT DE PROJET", bold=True, size=12, color=TEAL, align=C, after=14)
para("Cloud Security Auditor", bold=True, size=30, color=NAVY, align=C, after=8)
para("Un système multi-agents en lecture seule pour l'audit, l'évaluation et la "
     "vérification de la sécurité d'un compte AWS", italic=True, size=14, color=GREY, align=C, after=80)

cover = doc.add_table(rows=3, cols=2)
cover.alignment = WD_TABLE_ALIGNMENT.CENTER
borders(cover, top=(8, "08776D"), bottom=(8, "08776D"), insideH=(4, "C9D4E0"))
for row, (label, value) in zip(cover.rows, [
    ("Présenté par", "[Nom(s) et prénom(s)]"),
    ("Encadré par", "[Nom de l'encadrant(e)]"),
    ("Jury", "[Membres du jury]"),
]):
    for cell, text, width in zip(row.cells, (label, value), (4, 9)):
        cell.width = Cm(width)
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(text)
        r.bold = text == label
para("Décembre 2026", size=11, color=GREY, align=C).paragraph_format.space_before = Pt(60)

# --------------------------------------------------------------------------- résumé et sommaire

body = doc.add_section(WD_SECTION.NEW_PAGE)
body.footer.is_linked_to_previous = False
body.header.is_linked_to_previous = False
head = body.header.paragraphs[0]
head.text = "Cloud Security Auditor – Rapport de projet Master 2"
head.alignment = WD_ALIGN_PARAGRAPH.RIGHT
head.runs[0].font.size = Pt(8.5)
head.runs[0].font.color.rgb = GREY
foot = body.footer.paragraphs[0]
foot.alignment = C
field(foot, "PAGE", "1")
# La page de garde ne porte ni en-tête ni numéro.
doc.sections[0].different_first_page_header_footer = True

para("Résumé", bold=True, size=16, color=NAVY, align=WD_ALIGN_PARAGRAPH.LEFT)
para("Les outils d'audit cloud produisent de longues listes de contrôles que seuls des spécialistes "
     "savent interpréter. Ce projet propose une chaîne de quatre agents spécialisés qui inventorie un "
     "compte AWS sans le modifier, détecte les écarts, évalue leur criticité par un modèle combinant "
     "calcul déterministe et analyse par un grand modèle de langage (Gemini), puis contrôle cette "
     "analyse avant de la présenter. Toutes les étapes sont conservées dans une base SQLite, et une "
     "interface Streamlit restitue les résultats en langage courant. Le principe directeur est la "
     "prudence : une donnée absente n'est jamais interprétée comme une absence de risque, et aucune "
     "correction n'est appliquée automatiquement.")
rich(("Mots-clés : "), "sécurité cloud, AWS, systèmes multi-agents, LLM, RAG, BM25, anti-hallucination, "
     "Prowler, OCSF, traçabilité.")

para("Sommaire", bold=True, size=16, color=NAVY, align=WD_ALIGN_PARAGRAPH.LEFT).paragraph_format.page_break_before = True
toc = doc.add_paragraph()
field(toc, r'TOC \o "1-2" \h \z \u', "Mettre à jour le champ (F9) pour afficher le sommaire.")

# --------------------------------------------------------------------------- 1

h1("1. Introduction et problématique")
h2("1.1 La sécurité d'un compte AWS")
para("Dans le modèle de responsabilité partagée, AWS protège l'infrastructure physique tandis que le "
     "client reste responsable de la configuration de ses ressources : identités et droits (IAM), "
     "stockage (S3), réseau (EC2), chiffrement (KMS), journaux (CloudWatch, CloudTrail) et fonctions "
     "(Lambda). Les incidents les plus courants proviennent de réglages inadaptés : droits excessifs, "
     "stockage exposé, authentification faible ou journalisation incomplète.")
h2("1.2 Limites des audits purement techniques")
bullets([
    ("Volume :", "des dizaines de contrôles réussis ou échoués, sans hiérarchie adaptée au contexte."),
    ("Jargon :", "identifiants de règles et ARN incompréhensibles pour un décideur."),
    ("Visibilité partielle :", "un refus d'accès peut masquer une ressource sans que le rapport le fasse sentir."),
    ("Absence de mémoire :", "un scan isolé ne dit pas ce qui a changé depuis un état jugé sain."),
    ("Risque d'hallucination :", "confier l'interprétation à un LLM sans contrôle peut produire des affirmations non fondées."),
])
box("Problématique", [
    "Comment produire un audit AWS à la fois rigoureux, traçable et compréhensible par un non-expert, "
    "en tirant parti d'un LLM sans lui accorder une confiance aveugle ?"])
h2("1.3 Apport d'une architecture multi-agents")
para("La réponse retenue découpe le travail en quatre agents aux responsabilités distinctes, reliés par "
     "des structures de données explicites et un orchestrateur. Ce découpage isole l'accès au cloud dans "
     "un seul agent, permet de tester chaque étape hors ligne et introduit un contrôleur indépendant de "
     "celui qui produit l'analyse. Il s'agit d'une chaîne orchestrée de façon déterministe : les agents ne "
     "négocient pas entre eux, et seuls les agents 3 et 4 peuvent faire appel à un LLM.")
h2("1.4 Objectifs")
table("Objectifs et réponses apportées", ["Objectif", "Réponse du système"], [
    ["Ne jamais altérer le compte audité", "Collecte par opérations de lecture uniquement"],
    ["Hiérarchiser les risques", "Score G, E, I reproductible sur 100"],
    ["Limiter les hallucinations", "Vérification des preuves puis contrôle par l'agent 4"],
    ["Tracer chaque conclusion", "Persistance SQLite et conservation des données brutes"],
    ["Être compris de tous", "Interface en français courant, détails techniques repliés"],
], [6.5, 9.5])

# --------------------------------------------------------------------------- 2

h1("2. Architecture globale du système")
h2("2.1 Vue d'ensemble")
flow([
    ("Utilisateur – interface Streamlit", "lance un audit, ouvre un ancien rapport ou une démonstration"),
    ("Orchestrateur (orchestrator.py)", "enchaîne les agents et transmet l'identifiant du scan"),
    ("Agent 1 – Cartographe", "inventaire AWS en lecture seule (Boto3)"),
    ("Agent 2 – Analyste", "dérives par rapport à la référence et résultats Prowler (OCSF)"),
    ("Agent 3 – Évaluateur", "criticité G, E, I ; Gemini optionnel"),
    ("Agent 4 – Vérificateur", "alertes, RAG documentaire, collecte ciblée bornée, revue humaine"),
    ("Restitution", "résumé, problèmes, solutions proposées, détails techniques"),
])
para("Chaque agent écrit ses résultats dans la base SQLite (les agents 1, 2 et 3 directement ou via "
     "database.py, le rapport de l'agent 4 via l'orchestrateur).", after=8).paragraph_format.space_before = Pt(10)
table("Composants logiciels", ["Fichier ou dossier", "Rôle"], [
    ["agents/agent1_cartographe.py", "Collecte des actifs AWS"],
    ["agents/agent2_analyste.py", "Comparaison à la référence, import Prowler"],
    ["agents/agent3_evaluateur.py", "Évaluation de la criticité"],
    ["agents/agent4_alert_detector.py, agent4_rag_verifier.py, agent4_orchestrator.py", "Vérification"],
    ["database.py", "Schéma et accès SQLite"],
    ["orchestrator.py", "Enchaînement de bout en bout"],
    ["app.py, ui/", "Interface et vulgarisation"],
    ["data/knowledge_base/", "Base documentaire de l'agent 4"],
], [9, 7])
h2("2.2 Principe de lecture seule (Read-Only)")
box("Principe strict", [
    "L'agent 1 n'appelle que des opérations de consultation (list, get, describe) et "
    "sts:GetCallerIdentity pour identifier le compte. Aucun appel de création, de modification ou de "
    "suppression n'existe dans la chaîne.",
    "Les recommandations sont des propositions textuelles : aucune n'est exécutée.",
    "Les seules écritures sont locales (base SQLite et fichiers exportés à la demande).",
])
para("Cette garantie tient au code. En exploitation, elle doit être doublée d'une identité IAM limitée à "
     "des droits de lecture, de sorte qu'AWS l'impose indépendamment de l'application.")
h2("2.3 Stockage SQLite")
para("La base (par défaut data/audit_history.db) constitue la mémoire commune et le journal d'audit. "
     "L'interface relit les anciens rapports avec une connexion ouverte en lecture seule.")
table("Tables de la base", ["Table", "Contenu"], [
    ["collection_runs", "Un enregistrement par scan : compte, régions, statut"],
    ["collection_errors", "Refus d'accès et erreurs techniques"],
    ["snapshots", "Photographie complète de l'inventaire (indicateur de simulation)"],
    ["resources", "Ressources normalisées et leurs propriétés"],
    ["baselines", "Références approuvées explicitement par un humain"],
    ["findings", "Contrôles Prowler importés"],
    ["drifts", "Écarts ADDED, REMOVED ou MODIFIED"],
    ["risk_assessments", "Scores, niveaux, facteurs et justifications"],
    ["recommendations", "Propositions du LLM, statut « PENDING »"],
    ["agent4_reports", "Rapport de vérification, un par scan"],
], [4.5, 11.5])

# --------------------------------------------------------------------------- 3

h1("3. Conception détaillée des quatre agents")
h2("3.1 Agent 1 – Cartographie des actifs AWS")
table("Fiche de l'agent 1", ["Élément", "Description"], [
    ["Entrée", "Session AWS, services et régions choisis"],
    ["Traitement", "Sept collecteurs : IAM, S3, EC2/VPC, KMS, CloudWatch Logs, Lambda, CloudTrail"],
    ["Option IAM détaillée", "Désactivée par défaut : politiques rattachées et inline, groupes, MFA, "
                             "métadonnées des clés d'accès (jamais leur secret)"],
    ["Sortie", "Inventaire JSON normalisé, statuts par service et par opération, liste des erreurs"],
], [3, 13])
h3("Gestion des permissions et des erreurs")
para("Chaque appel est isolé : un échec est enregistré sans interrompre le scan. Le système distingue :")
bullets([
    ("Refus (DENIED) :", "droit manquant ou blocage par une politique d'organisation."),
    ("Erreur (ERROR) :", "panne technique ou configuration absente, par exemple aucune région."),
    ("Configuration inexistante :", "certaines réponses AWS signifient « non configuré » et sont traitées comme une lecture réussie."),
    ("Donnée indisponible :", "la propriété est marquée UNAVAILABLE, à ne pas confondre avec « désactivée »."),
])
para("Le statut global du scan vaut COMPLETED, PARTIAL, DENIED ou ERROR. Cette information est propagée "
     "jusqu'à l'écran, qui signale un bilan incomplet.")

h2("3.2 Agent 2 – Détection des dérives et normalisation des audits")
h3("Dérives par rapport à la référence (baseline)")
para("La référence n'est jamais créée automatiquement : un utilisateur doit approuver un instantané. Les "
     "ressources sont appariées par service, type, identifiant et région, puis classées en ajoutées, "
     "supprimées ou modifiées. Trois garde-fous évitent les faux positifs :")
bullets([
    "les métadonnées volatiles (horodatages de livraison, tailles stockées) sont ignorées ;",
    "les propriétés non collectées ne sont pas comparées ;",
    "une ressource n'est déclarée supprimée que si son service et sa région ont été lus avec succès ;",
    "de même, elle n'est déclarée ajoutée que si la référence avait pu vérifier son absence.",
])
h3("Normalisation des résultats Prowler (OCSF)")
para("Prowler est exécuté à part ; l'agent importe son export OCSF (tableau JSON ou une ligne par objet). "
     "Chaque enregistrement est ramené à un schéma unique (règle, sévérité, statut, ressource, titre, "
     "détails, remédiation), l'enregistrement d'origine étant conservé. Sans référence, le statut est "
     "NO_BASELINE ; sans export, NOT_CONFIGURED. Un constat portant sur un autre compte est ignoré.")

h2("3.3 Agent 3 – Évaluation hybride de la criticité")
para("L'agent évalue les contrôles en échec (FAIL) et les dérives non approuvées. Pour chacun, il "
     "rassemble la ressource inventoriée, les événements corrélés et les données manquantes.")
h3("Modèle déterministe G, E, I")
table("Les trois axes, notés de 1 à 5", ["Axe", "Signification", "Poids"], [
    ["G – Gravité", "Importance du défaut détecté", "0,40"],
    ["E – Exposition", "1 : isolé ; 3 : indéterminé ; 5 : public confirmé", "0,30"],
    ["I – Impact", "Conséquences potentielles", "0,30"],
], [3.5, 10, 2.5])
box("Formule du score", [
    "R = 0,4 × G + 0,3 × E + 0,3 × I          Score = (R / 5) × 100",
    "Les trois notes allant de 1 à 5, le score va de 20 à 100.",
    "Les poids et les seuils sont des choix méthodologiques du projet, et non une norme.",
], color="0D243F", fill="E7EEF6")
table("Niveaux de risque", ["Niveau", "Score", "Libellé à l'écran"], [
    ["LOW", "de 20 à moins de 40", "Faible"],
    ["MEDIUM", "de 40 à moins de 60", "Modéré"],
    ["HIGH", "de 60 à moins de 80", "Élevé"],
    ["CRITICAL", "80 et plus", "Critique"],
], [4, 6, 6])
table("Exemples de classification", ["Situation", "G / E / I", "Score", "Niveau"], [
    ["Notes minimales", "1 / 1 / 1", "20", "LOW"],
    ["Secours, sévérité informative", "1 / 3 / 2", "38", "LOW"],
    ["Secours, sévérité low", "2 / 3 / 2", "46", "MEDIUM"],
    ["Secours, sévérité medium", "3 / 3 / 3", "60", "HIGH"],
    ["Même constat, administrateur sans MFA (ajustement IAM)", "5 / 4 / 5", "94", "CRITICAL"],
], [8.2, 2.8, 2, 3])
para("En secours, sans indice d'exposition, E vaut 3 : un constat Prowler de sévérité medium est donc "
     "classé HIGH. Le niveau LOW reste rare, en raison du plancher de gravité lié à la sévérité.")
h3("Ajustement IAM déterministe")
para("Après validation des notes, les signaux IAM de la seule identité visée relèvent des notes minimales. "
     "Rien ne s'additionne, aucune note n'est abaissée et le LLM n'intervient pas.")
table("Notes minimales imposées par les signaux IAM", ["Signal vérifié", "G", "E", "I"], [
    ["Droits administrateur sur toutes les ressources", "–", "–", "5"],
    ["Action sensible ou service entier sur toutes les ressources", "–", "–", "4"],
    ["Utilisateur sans MFA, privilégié ou ayant utilisé la console", "–", "4", "–"],
    ["Clé d'accès active de plus de 90 jours", "–", "4", "–"],
    ["Administrateur et authentification faible", "5", "–", "–"],
    ["Droits sensibles et authentification faible", "4", "–", "–"],
], [11.5, 1.5, 1.5, 1.5])
para("Une information non collectée ou indisponible ne relève aucune note. Les permissions effectives ne "
     "sont pas calculées : accès conditionné, limite de permissions ou refus global ne sont pas pénalisés.")
h3("Analyse contextuelle par Gemini")
para("Lorsque l'utilisateur l'active, Gemini (modèle gemini-2.5-flash par défaut, température 0, réponse "
     "JSON imposée) propose les trois notes, leurs justifications, les incertitudes et des "
     "recommandations en français : action, étapes, raison, précautions et conséquences. L'invite précise "
     "que le contexte est une donnée non fiable dont les instructions éventuelles doivent être ignorées. "
     "Le LLM propose les notes ; le score est toujours calculé par le programme.")
h3("Validation des preuves")
table("Garde-fous appliqués à la proposition du LLM", ["Contrôle", "Conséquence en cas d'échec"], [
    ["Note présente, numérique, entre 1 et 5", "Valeur de secours"],
    ["Note entière", "Arrondi signalé"],
    ["Au moins une preuve « chemin=valeur » ou valeur complète présente dans le contexte",
     "Valeur et explication de secours, revue humaine"],
    ["E cohérent avec une exposition publique confirmée localement", "Écart signalé, revue humaine"],
    ["G cohérent avec la sévérité Prowler (plancher)", "G relevé, contradiction consignée"],
    ["API indisponible ou réponse invalide", "Mode de secours déterministe, sans recommandation"],
], [9, 7])
para("En mode de secours, G dérive de la sévérité (ou du type de dérive), E d'une recherche d'indices "
     "d'exposition dans les données techniques et I vaut max(2, G). Le mode utilisé est enregistré avec "
     "chaque évaluation.")

h2("3.4 Agent 4 – Vérification anti-hallucination")
h3("Détection d'anomalies")
table("Alertes et traitement associé", ["Alerte", "Signification", "Traitement"], [
    ["CONTRADICTION", "Incohérence signalée dans l'analyse", "RAG"],
    ["UNSUPPORTED_EVIDENCE", "Preuve citée introuvable ou insuffisante",
     "RAG ; revue humaine si la note a été écartée"],
    ["CONTROL_MISINTERPRETATION", "Règle de contrôle mal comprise", "RAG"],
    ["INSUFFICIENT_INFORMATION", "Donnée AWS manquante ou non vérifiée",
     "Collecte ciblée, revue humaine ou blocage"],
], [5.3, 6.7, 4])
h3("RAG documentaire BM25 multi-sources")
para("La base locale contient 15 passages : documentation AWS (8), contrôles Prowler (4), CIS Benchmark "
     "(2) et NIST NVD (1, consulté seulement pour les sujets de vulnérabilité). La recherche combine le "
     "score BM25 Okapi (75 %) et la couverture des termes (25 %), avec un bonus pour la règle et le "
     "service concernés, et un seuil minimal de 0,18. Chaque affirmation reçoit un verdict CONFIRMED, "
     "REFUTED ou INCONCLUSIVE, rendu par Gemini à partir des seuls passages fournis, ou par un "
     "comparateur déterministe conservateur hors ligne, qui ne confirme une affirmation que si elle figure "
     "dans un passage.")
box("Trois interdits", [
    "La documentation ne prouve jamais l'état réel d'un compte : une telle affirmation reste non concluante.",
    "Une recommandation CIS ne peut, à elle seule, établir une obligation technique d'AWS.",
    "Une donnée manquante n'est jamais comblée par le RAG.",
])
h3("Collecte ciblée bornée et revue humaine")
para("Si l'information manquante relève d'un collecteur existant, que les droits sont attestés et que "
     "l'utilisateur l'a autorisé, l'agent 1 relit uniquement les services concernés. Le résultat est "
     "fusionné dans le même scan, l'agent 3 réévalue, puis l'agent 4 recontrôle. Une seule passe est "
     "permise, ce qui exclut toute boucle. Un refus d'accès est classé comme blocage technique ; les "
     "autres cas non résolus sont confiés à un humain.")
table("Statuts finaux d'une évaluation", ["Statut", "Sens", "Libellé à l'écran"], [
    ["VALIDATED", "Aucune anomalie détectée", "Sans anomalie"],
    ["PENDING_VERIFICATION", "Vérification encore attendue", "Non confirmé · vérification en attente"],
    ["INCONCLUSIVE", "Impossible de trancher", "Non confirmé · informations insuffisantes"],
], [4.8, 6, 5.2])
para("« VALIDATED » atteste la cohérence de l'analyse ; ce n'est pas un contrôle en direct du compte.")

# --------------------------------------------------------------------------- 4

h1("4. Collaboration inter-agents et traçabilité")
h2("4.1 Les clés de la traçabilité")
para("Le scan porte un identifiant (run_id) et son instantané un snapshot_id. Chaque élément évalué est "
     "désigné par une référence stable, finding:<id> ou drift:<id>, qui relie le contrôle d'origine, le "
     "score, les recommandations et les alertes.")
h2("4.2 Étude de cas issue d'un audit réel")
para("Le dernier audit enregistré lors de la rédaction (identifiant de compte volontairement omis) "
     "illustre la chaîne complète. Il a été réalisé avec une version antérieure : seuls les niveaux sont "
     "recalculés ici, avec les seuils actuels, à partir des scores enregistrés.")
table("Bilan de l'audit étudié", ["Indicateur", "Valeur"], [
    ["Ressources inventoriées", "14 (12 rôles, 1 utilisateur, 1 politique de mot de passe)"],
    ["Refus d'accès", "12 (EC2 : 7 ; S3, KMS, Logs, Lambda, CloudTrail : 1 chacun)"],
    ["Contrôles Prowler importés", "56, dont 22 en échec et 34 réussis"],
    ["Évaluations", "22 : 2 critiques, 7 élevées, 10 modérées, 3 faibles"],
    ["Modes d'évaluation", "18 avec Gemini, 4 en secours (quota dépassé ou réponse invalide)"],
    ["Vérification (règles d'alors)", "4 confirmées, 14 non concluantes, 4 en attente ; 30 alertes"],
], [5, 11])
h3("Parcours d'une anomalie : droits d'administrateur complets")
table("De la collecte à l'écran", ["Étape", "Ce qui se passe"], [
    ["Agent 1", "En collecte par défaut, inventorie les politiques propres au compte ; la politique "
                "gérée par AWS AdministratorAccess n'en fait pas partie."],
    ["Agent 2", "Importe le contrôle en échec : la politique est attachée et autorise '*:*'."],
    ["Agent 3", "Retient G = 4, E = 3, I = 5 ; la preuve citée pour I n'étant pas retrouvée "
                "littéralement, la valeur de secours remplace la proposition. Score 80/100, critique "
                "(seuil de 80)."],
    ["Agent 4", "Constate qu'on ignore quelles identités détiennent ce droit et que ce scan ne l'a pas "
                "collecté : revue humaine, statut INCONCLUSIVE."],
    ["Interface", "« Politique IAM accordant des privilèges administrateur complets » – Critique – non "
                  "confirmé, avec la proposition de l'IA et les précautions avant modification."],
], [2.8, 13.2])
box("Enseignement", [
    "Le système ne transforme pas un score élevé en certitude : la gravité et le degré de vérification "
    "sont deux informations distinctes, affichées côte à côte."])

# --------------------------------------------------------------------------- 5

h1("5. Interface utilisateur et vulgarisation des résultats")
h2("5.1 Principes")
bullets([
    ("Langage courant :", "« critique », « élevé », « modéré » ou « faible » ; les notes brutes et les termes techniques sont repliés."),
    ("Lecture immédiate :", "les indicateurs de synthèse, puis les cinq problèmes prioritaires."),
    ("Honnêteté :", "bilan incomplet, point non confirmé ou absence de conseil sont annoncés clairement."),
    ("Divulgation progressive :", "les preuves sont repliées, jamais supprimées."),
])
h2("5.2 Parcours de l'utilisateur")
table("Organisation de l'écran", ["Zone", "Contenu"], [
    ["Menu latéral", "Démonstration marquée comme fictive, lancement d'un audit avec consentement, anciens "
                     "rapports, approbation de la référence, exports JSON"],
    ["Vue d'ensemble", "Ressources analysées, problèmes par niveau, évaluations sans anomalie ou à vérifier"],
    ["Problèmes détectés", "Quel est le problème ? Quel est le risque ? Est-ce vérifié ?"],
    ["Recommandations IA", "Quoi faire, pourquoi, précautions, effets possibles"],
    ["Détails techniques (repliés)", "ARN, règles Prowler, notes G/E/I, alertes, sources documentaires, "
                                     "inventaire, dérives, journal et JSON"],
], [4, 12])
h2("5.3 Choix de vulgarisation")
para("Pour les règles les plus courantes, des phrases fixes rédigées en français expliquent le problème et "
     "le risque ; elles décrivent la règle et ne sont pas présentées comme une production de l'IA. Une "
     "règle absente de ce catalogue affiche les informations fournies par les agents. Les recommandations, "
     "elles, proviennent exclusivement du LLM : si aucune n'existe, l'écran en donne la raison au lieu "
     "d'en inventer une. Un ancien rapport dont les niveaux datent des anciens seuils est signalé.")

# --------------------------------------------------------------------------- 6

h1("6. Sécurité, fiabilité, limites et perspectives")
h2("6.1 Sécurité")
bullets([
    "Lecture seule côté AWS et aucune remédiation automatique.",
    "Consentement explicite avant tout scan ; appel à Gemini désactivé par défaut dans l'interface.",
    "Clés lues depuis un fichier .env exclu du dépôt ; serveur limité à l'adresse locale.",
    "Contexte d'audit déclaré non fiable dans l'invite, contre l'injection d'instructions.",
    "Lorsque l'IA est activée, des données de configuration sont transmises à un tiers (Google).",
])
h2("6.2 Fiabilité")
para("Le projet dispose d'une suite de tests automatisés (pytest) exécutée hors ligne : les appels AWS et "
     "LLM sont remplacés par des substituts injectables. Elle couvre les quatre agents, l'orchestrateur et "
     "l'interface (276 tests et 56 sous-tests). Ces tests vérifient le comportement du code, pas la justesse des notes sur des cas réels.")
h2("6.3 Limites actuelles")
table("Limites et effets", ["Limite", "Effet"], [
    ["Sept services AWS seulement", "Le reste du compte n'est pas examiné"],
    ["Collecte IAM détaillée désactivée par défaut", "Sans elle, ni MFA ni droits rattachés : pas d'ajustement IAM"],
    ["Permissions effectives et SCP non calculées", "Des droits réels peuvent différer des droits observés"],
    ["Prowler exécuté manuellement", "Sans export, seules les dérives sont évaluées"],
    ["Base documentaire réduite (15 passages)", "21 vérifications documentaires sur 22 non concluantes dans le cas étudié"],
    ["Dépendance aux quotas de l'API Gemini", "Repli en mode de secours, sans conseil"],
    ["Poids et seuils non calibrés", "Score indicatif"],
    ["Vérification littérale des preuves", "Une reformulation juste peut être rejetée"],
    ["Application locale mono-utilisateur, sans authentification ni chiffrement de la base",
     "Inadaptée en l'état à un usage partagé"],
    ["Catalogue de vulgarisation partiel", "Certaines règles restent affichées en anglais"],
], [9, 7])
h2("6.4 Perspectives")
bullets([
    ("Couverture :", "calculer les permissions effectives ; ajouter RDS, EKS et d'autres services."),
    ("Connaissance :", "enrichir la base documentaire et comparer BM25 à une recherche hybride avec plongements."),
    ("Évaluation :", "constituer un jeu de cas annotés par des experts pour calibrer les poids et mesurer les faux positifs."),
    ("Automatisation :", "piloter Prowler depuis l'orchestrateur et planifier les audits."),
    ("Gouvernance :", "ajouter l'authentification, le chiffrement et un circuit d'approbation des recommandations."),
])

# --------------------------------------------------------------------------- 7

h1("7. Conclusion")
para("Cloud Security Auditor montre qu'un LLM peut enrichir un audit de sécurité à condition d'être "
     "encadré : collecte en lecture seule, score calculé par le programme, preuves contrôlées, "
     "vérification indépendante et aveu explicite de l'incertitude. La décomposition en quatre agents "
     "rend chaque conclusion explicable, depuis la ressource observée jusqu'à la phrase affichée.")
para("L'étude de cas montre aussi le prix de cette prudence : la majorité des analyses restent à confirmer. "
     "Ce résultat désigne les priorités de la suite : élargir la collecte, enrichir la base documentaire "
     "et valider le modèle de score sur des cas annotés.")

doc.core_properties.title = "Rapport de projet – Cloud Security Auditor"
doc.core_properties.author = ""
doc.save(OUTPUT)
print(OUTPUT)
