import json
from collections import Counter
from html import escape

import streamlit as st

from ui.examples import _clean_recommendation
from ui.service import axes, level, read_rows


MARK = """<svg viewBox="0 0 210 125" fill="none" stroke="#69dbc9" stroke-width="2">
<g opacity=".45"><circle cx="105" cy="63" r="61"/><circle cx="105" cy="63" r="50"/>
<path d="M0 30H40L70 60M210 85H170L141 56M14 104H49L76 77M191 13H167L145 35"/>
<circle cx="14" cy="104" r="4"/><circle cx="191" cy="13" r="4"/></g>
<path d="M81 83H62a22 22 0 0 1 -2 -44a38 38 0 0 1 73 -1a25 25 0 0 1 6 49h-10" stroke="white" stroke-width="3"/>
<path d="M105 45L131 56V74Q131 96 105 108Q79 96 79 74V56Z" fill="#12374b" stroke-width="3"/>
<path d="M92 74l10 10 17-20" stroke-width="4"/></svg>"""
COLORS = ["#d74a58", "#e79033", "#5183d7", "#0b9985", "#94a3b8"]
STATES = {"VALIDATED": "Validée", "INCONCLUSIVE": "Non concluante",
          "PENDING_VERIFICATION": "En attente"}
TITLES = {"administrative_privileges": "Privilèges administrateur",
          "minimum_length": "Longueur des mots de passe",
          "lowercase": "Minuscules dans les mots de passe",
          "expires_passwords": "Expiration des mots de passe",
          "public_access": "Accès public au stockage S3",
          "kms_key_rotation": "Rotation des clés KMS",
          "cloudtrail": "Journalisation CloudTrail"}


def chart(title, pairs):
    total = sum(n for _, n in pairs)
    rows = ""
    for (name, value), color in zip(pairs, COLORS):
        rows += f'<div class="bar">{escape(name)}<div><i style="width:{100*value/max(total,1)}%;background:{color}"></i></div><b>{value}</b></div>'
    st.html(f'<div class="plot"><strong>{title}</strong>{rows}</div>')


def overview(data, items, checks):
    levels = Counter(map(level, items))
    states = Counter(x["assessment_status"] for x in checks)
    verified = "agent4" in data
    metrics = [("Évaluations", len(items)), ("Critiques", levels["CRITICAL"]),
               ("Alertes", sum(len(x["alerts"]) for x in checks) if verified else "—"),
               ("Revue humaine", sum(bool(x["requires_human_review"]) for x in checks) if verified else "—")]
    cards = "".join(f'<div class="stat"><span><i style="--c:{color}"></i>{name}</span><b>{value}</b></div>'
                    for (name,value),color in zip(metrics, ["#5183d7","#d74a58","#e79033","#0b9985"]))
    st.html(f'<div class="kpis">{cards}</div>')
    if not items:
        st.warning("Aucune évaluation disponible. Vérifiez la collecte, la référence et les contrôles importés.")
        return
    left, right = st.columns(2)
    with left:
        chart("Priorité des risques", [(label,levels[key]) for key,label in
              zip(["CRITICAL","HIGH","MEDIUM","LOW"],["Critique","Élevée","Moyenne","Faible"])])
    with right:
        if verified:
            chart("Vérification des évaluations", [("Non concluante",states["INCONCLUSIVE"]),
                  ("En attente",states["PENDING_VERIFICATION"]),("Validée",states["VALIDATED"]),
                  ("Non vérifiée",len(items)-len(checks))])
        else:
            st.info("Les verdicts de l’agent 4 ne sont pas archivés. Utilisez le recalcul pour obtenir une nouvelle vérification.")
    st.caption("La validation porte sur l’évaluation. Elle ne garantit pas la conformité de la ressource.")
    st.subheader("Registre des risques")
    st.dataframe([{"Cible":x["target_ref"],"Niveau":level(x),"Score / 100":x.get("score"),
                   "Règle":x["factors"].get("rule_id"), "Ressource":x["factors"].get("resource_id"),
                   "Mode":x["factors"].get("mode")} for x in items], hide_index=True, width="stretch")


def details(items, checks):
    lookup = {x["target_ref"]:x for x in checks}
    query = st.text_input("Rechercher une règle, une ressource ou une cible").casefold()
    left, right = st.columns(2)
    selected = left.multiselect("Priorité", sorted(set(map(level,items))))
    filters = right.multiselect("État ou alerte", [*STATES.values(), "Revue humaine", "Blocage technique",
        "Contradiction ou interprétation", "Information manquante", "Preuve insuffisante", "Réfutation", "Constat de sécurité"])
    count = 0
    for item in items:
        ref = item["target_ref"]
        check = lookup.get(ref, {})
        alerts = check.get("alerts", [])
        state = STATES.get(check.get("assessment_status"), "Non vérifiée")
        tags = {state}
        if item["target_type"] == "FINDING":
            tags.add("Constat de sécurité")
        if check.get("requires_human_review"):
            tags.add("Revue humaine")
        for alert in alerts:
            tags.add({"CONTRADICTION":"Contradiction ou interprétation",
                      "CONTROL_MISINTERPRETATION":"Contradiction ou interprétation",
                      "INSUFFICIENT_INFORMATION":"Information manquante",
                      "UNSUPPORTED_EVIDENCE":"Preuve insuffisante"}.get(alert["alert_type"]))
            if alert["alert_status"] == "UNVERIFIABLE_TECHNICAL":
                tags.add("Blocage technique")
            if alert["alert_status"] == "RAG_REFUTED":
                tags.add("Réfutation")
        factors = item["factors"]
        rule = factors.get("rule_id") or ""
        resource = factors.get("resource_id") or ""
        title = next((v for k,v in TITLES.items() if k in rule), rule or "Dérive de configuration")
        if (selected and level(item) not in selected or filters and not tags.intersection(filters)
                or query not in " ".join([ref,title,rule,resource]).casefold()):
            continue
        count += 1
        # Only controlled fields enter the Markdown label.
        short = title if title in TITLES.values() else "Évaluation"
        with st.expander(f"{ref}  ·  {short}  ·  {level(item)}  ·  {state}", expanded=count==1):
            st.text(rule or title)
            st.text(resource or "Ressource non fournie")
            for col,name,value in zip(st.columns(4), ["Score / 100","Gravité / 5","Exposition / 5","Impact / 5"],
                                      [item.get("score"),*axes(item)]):
                col.metric(name, value if value is not None else "—")
            st.text(item.get("justification") or "Justification non fournie")
            if check.get("requires_human_review"):
                st.warning("Revue humaine demandée par l’agent 4.")
            if check.get("inconclusive_reason"):
                st.text(check["inconclusive_reason"])
            for alert in alerts:
                st.divider()
                st.text(f'{alert["alert_type"]} · {alert["alert_status"]} · {alert["verification_route"]}')
                st.text(alert.get("description",""))
                st.text(alert.get("recommended_action",""))
                result = alert.get("rag_verification") or {}
                if result.get("justification"):
                    st.text(result["justification"])
                for doc in result.get("sources_used") or []:
                    if isinstance(doc, dict):
                        st.text("Source · " + str(doc.get("title") or doc.get("doc_id")))
                st.json(alert, expanded=False)
            proposal = factors.get("llm_proposal") or {}
            if proposal.get("recommendation"):
                st.caption("Recommandation issue de la proposition initiale")
                st.text(proposal["recommendation"])
            if rule:
                st.markdown("**Pistes de l’ancienne interface à valider manuellement**")
                for hint in _clean_recommendation(rule, ""):
                    st.text("– " + hint)
            st.caption("Facteurs, proposition initiale et preuves")
            st.json(factors,expanded=False)
    st.caption(f"{count} résultat(s) sur {len(items)}")


def collection(a1):
    if not a1:
        st.info("La démonstration ne contient aucun inventaire AWS. Les indications simulées figurent dans le journal.")
        return
    meta = a1["scan_metadata"]
    st.text(f'{meta["status"]}  ·  Compte {meta.get("account_id") or "inconnu"}  ·  {meta.get("started_at")}')
    services = a1.get("service_statuses",{})
    resources = a1.get("resources",[])
    counts = Counter(x["service"] for x in resources)
    st.dataframe([{"Service":name,"Statut":v.get("status"),"Ressources":counts[name],
                   "Opérations":len(v.get("operations",[]))} for name,v in services.items()],hide_index=True)
    st.subheader("Erreurs et refus")
    if a1.get("errors"):
        st.dataframe(a1["errors"],hide_index=True)
    else:
        st.caption("Aucune erreur enregistrée.")
    st.subheader(f"Inventaire · {len(resources)}")
    service = st.multiselect("Filtrer les services", list(counts))
    visible = [x for x in resources if not service or x["service"] in service]
    if visible:
        st.dataframe([{k:x.get(k) for k in ("service","region","resource_type","resource_id","arn")}
                      for x in visible], hide_index=True)
        index = st.selectbox("Propriétés",range(len(visible)),format_func=lambda i:str(visible[i]["resource_id"]))
        st.json(visible[index])
    st.caption("Couverture détaillée et opérations")
    st.json(services,expanded=False)


def analysis(data):
    if "agent2" not in data:
        st.info("Aucune analyse de dérive ou import OCSF dans ce jeu de démonstration.")
        return
    for title,section,field in [("Comparaison avec la référence","drift_analysis","drifts"),
                                ("Contrôles Prowler","security_analysis","findings")]:
        result = data["agent2"][section]
        rows = result[field]
        st.subheader(f"{title} · {len(rows)}")
        st.text(result["status"])
        if isinstance(result, dict):
            if result.get("message"):
                st.write(result["message"])
        elif result is not None:
            st.caption(f"Détail de collecte : {result}")
        if field=="drifts":
            st.caption(f'Instantané de référence au lancement · {result.get("baseline_snapshot_id") or "non disponible"}   /   Actuel · {data.get("snapshot_id")}')
            st.caption("Vérifiez les périmètres et les refus avant d’interpréter un retrait.")
            refs = read_rows("SELECT name,snapshot_id,approved_at,approved_by FROM baselines")
            if refs:
                st.caption("Références actuellement enregistrées")
                st.dataframe(refs,hide_index=True)
        if rows:
            key = "change_type" if field=="drifts" else "status_code"
            chosen = st.multiselect("Type de dérive" if field=="drifts" else "Statut du contrôle",
                                    sorted({r[key] for r in rows}))
            current = [r for r in rows if not chosen or r[key] in chosen]
            st.dataframe([{k:v for k,v in r.items() if k not in ("details","diff")} for r in current],hide_index=True)
            if current:
                idx = st.selectbox("Avant et après" if field=="drifts" else "Preuves et remédiation Prowler",
                                   range(len(current)),format_func=lambda i:f'{i+1} · {current[i].get("resource_id")}')
                st.json(current[idx])


def render(source, data, timestamp, elapsed):
    items = data["agent3"]["assessments"]
    checks = data.get("agent4",{}).get("assessments",[])
    st.html(f'<div class="hero"><div><small>Cloud Security Auditor &nbsp; / &nbsp; AWS</small><h1>Supervision de la sécurité</h1><div class="sub">{escape(source)} &nbsp; · &nbsp; {timestamp} &nbsp; · &nbsp; {elapsed:.2f} s</div></div>{MARK}</div>')
    status = data.get("agent1",{}).get("scan_metadata",{}).get("status")
    if status and status != "COMPLETED":
        st.warning(f"Collecte {status}. Les ressources absentes peuvent être invisibles. Consultez les erreurs avant de conclure.")
    if "agent1" not in data:
        st.caption("Démonstration uniquement. Les scores absents sont affichés par un tiret. Aucun compte AWS interrogé.")
    elif "archive" not in data:
        for result in data["agent2"].values():
            if isinstance(result, dict):
                if result.get("message"):
                    st.write(result["message"])
            elif result is not None:
                st.caption(f"Détail de collecte : {result}")
    tabs = st.tabs(["Vue d’ensemble","Risques et alertes","Infrastructure","Dérives et contrôles","Journal"])
    with tabs[0]:
        overview(data,items,checks)
    with tabs[1]:
        details(items,checks)
    with tabs[2]:
        collection(data.get("agent1"))
    with tabs[3]:
        analysis(data)
    with tabs[4]:
        if st.toggle("Afficher les étapes",value=True):
            st.text(source)
            if "agent1" in data:
                st.text(f"1   Cartographie   ·   {len(data['agent1']['resources'])} ressources")
                a2 = data["agent2"]
                st.text(f"2   Analyse   ·   {len(a2['drift_analysis']['drifts'])} dérives, "
                        f"{len(a2['security_analysis']['findings'])} contrôles")
            st.text(f"3   Évaluation   ·   {len(items)} résultats fournis")
            if "agent4" in data:
                st.text(f"4   Vérification   ·   {len(checks)} évaluations examinées")
            st.json(data.get("agent4",{}).get("summary",{}))
            st.json(data.get("agent4",{}).get("collection_history",[]))
        st.caption("Sorties intégrales, y compris les statuts des services et les motifs d’arrêt")
        st.json(data,expanded=False)
    with st.sidebar:
        st.divider()
        st.caption("Export du rapport affiché · données potentiellement sensibles")
        for label, obj, name in [("Rapport complet",{"source":source,"date":timestamp,"data":data},"audit"),
                                 ("Agent 4",data.get("agent4"),"verification")]:
            if obj is not None:
                st.download_button(label,json.dumps(obj,ensure_ascii=False,indent=2).encode(),
                                   name+".json","application/json",width="stretch")