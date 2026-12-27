# Cloud Security Auditor

**Comment prioriser les écarts observés sur AWS et savoir quand les preuves ne suffisent pas ?** Le projet rapproche un inventaire, un état approuvé et des contrôles externes. Il chiffre les risques puis examine la solidité des explications. Il s’agit d’un prototype d’aide à la décision, exécuté à la demande. Aucune remédiation automatique, surveillance continue ou certification de conformité n’est fournie.

La conception fonctionnelle revient à la porteuse du projet. L’implémentation a été assistée par IA puis intégrée manuellement. Cette étude reconstruit le comportement de la version Git **7a0cb74** à partir du code, des tests et des exemples. Faute de cahier des charges initial indépendant, les intentions historiques et l’origine exacte de chaque écart restent à confirmer. Les agents et leurs paramètres sont conservés.

## 1. Première utilisation

Depuis PowerShell, dans le dossier contenant app.py, avec Python 3.14 (version locale 3.14.2), pour une installation propre sur une nouvelle copie :

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pytest
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
~~~

Dans la copie livrée, l’environnement local utilise aussi les paquets Python déjà installés sur le poste. La dernière commande suffit. Ouvrir l’adresse locale affichée par Streamlit. Arrêter avec Ctrl+C. Les versions minimales du manifeste ne constituent pas un verrou de reproductibilité. Pour reproduire la couche visuelle, utiliser Streamlit 1.58.0. Ne pas publier le serveur tel quel.

1. Commencer par la démonstration locale, sans clé. Les trois cas IAM proviennent du JSON fourni. Le jeu étendu ajoute deux scénarios fictifs S3 et KMS. Seul le vérificateur est relancé. Les notes du fichier sont en entrée.
2. Distinguer le **niveau** (priorité de traitement), le **statut de collecte** (visibilité) et le **statut de vérification** (cohérence de l’évaluation). Un contrôle FAIL peut donner une évaluation VALIDATED. La défaillance reste à examiner.
3. Consulter les preuves, les opérations refusées et les limites avant de diffuser un export. Le JSON peut contenir des identifiants de compte, ARN, politiques, descriptions et extraits de configuration.
4. Pour un audit autorisé uniquement, préparer un profil AWS à droits de lecture, choisir services et régions et, si disponible, un export Prowler du même compte et de la même période. Aucun exécutable Prowler ne sera lancé. Un scan écrit dans SQLite. Les services externes ne sont pas nécessaires à la démonstration locale.

### Configuration

Le fichier facultatif `.env` reste local et ignoré par Git. Exemple sans secret :

~~~ini
DATABASE_PATH=data/audit_history.db
AWS_DEFAULT_REGION=eu-west-1
MODEL=gpt-4o-mini
OPENAI_MODEL=gpt-4o
~~~

Boto3 utilise la session par défaut si aucune session n’est injectée. AWS_PROFILE peut désigner un profil existant. Donner uniquement les lectures nécessaires aux opérations listées au §4 et à STS GetCallerIdentity. Ne pas stocker une clé dans le code. Le client A3 lit OPENAI_API_KEY puis OPEN_IA_KEY, MODEL puis model. A4 inverse la priorité des clés et lit OPENAI_MODEL puis model. Définir une seule clé si l’envoi de données est autorisé. Une clé présente ne garantit ni accès au modèle ni quota. A3 et A4 peuvent transmettre du contexte à OpenAI par HTTPS et entraîner des frais. Laisser ces options désactivées pour rester en traitement local des données déjà acquises.

## 2. Architecture et responsabilités

~~~mermaid
flowchart TD
 UI[Streamlit] --> O[orchestrator.py]
 O --> A1[1 Cartographie]
 AWS[AWS via Boto3] --> A1
 A1 --> DB[(SQLite)]
 DB --> A2[2 Analyse]
 P[Export OCSF] --> A2
 A2 --> DB
 DB --> A3[3 Évaluation]
 A3 --> DB
 A3 --> A4[4 Détection et vérification]
 KB[Corpus JSON local] --> A4
 A4 --> UI
 A4 -. demande conditionnelle .-> A1
~~~

La chaîne est synchrone. Les agents sont des modules Python appelés dans le même processus. La base transporte les données entre les trois premières étapes. A4 reçoit directement le dictionnaire de sortie d’A3. Les appels de modèles sont facultatifs. Deux conséquences pratiques en découlent. Un échec en fin de chaîne peut laisser un inventaire enregistré. Relire une exécution ne restitue pas automatiquement le verdict historique d’A4.

| Emplacement | Responsabilité |
|---|---|
| app.py et ui/ | Entrée Streamlit, navigation, sélection du mode, présentation et accès local aux données |
| orchestrator.py | run_full_audit, reprise run_verification_for_existing_run et synthèse. Fonctions injectables pour isoler les tests |
| database.py | Chemins, connexions, création du schéma, sauvegarde, références approuvées et historique |
| agents/__init__.py | Déclaration du paquet, sans initialisation métier |
| agents/agent1_cartographe.py | Session, appels de lecture, normalisation et visibilité |
| agents/agent2_analyste.py | Différences entre inventaires et normalisation OCSF |
| agents/agent3_evaluateur.py | Corrélation, proposition G/E/I, contrôle des preuves, score et classement |
| agents/agent4_alert_detector.py | Identification des alertes et choix de la destination |
| agents/agent4_rag_verifier.py | Index BM25, assertions, sources, verdicts et mise à jour du statut |
| agents/agent4_orchestrator.py | Assemblage de la vérification et limite des nouvelles collectes |
| data/agent3_result_run1_sample.json | Entrée de démonstration contenant trois évaluations IAM |
| data/agent4_alerts_run1_sample.json | Exemple d’alertes antérieur, distinct du résultat recalculé |
| data/knowledge_base/ | aws_official.json pour les comportements techniques, prowler_controls.json pour les définitions, cis_benchmark.json pour les pratiques, nist_nvd.json pour les vulnérabilités |
| tests/test_*.py | Un module de test par composant actif des agents et pour l’orchestrateur global. pytest.ini fixe tests/ et le chemin d’import |
| requirements.txt | boto3 et botocore transitif pour AWS, python-dotenv pour la configuration, requests pour OpenAI, Streamlit pour la présentation. google-genai déclaré sans appel actif identifié |
| simulator.py | Fichier vide. La simulation repose sur des données d’exemple ou des doublures de test |
| agents/*.bak*, agent4_code_changes.diff, agent4_test_changes.diff | Versions intermédiaires et différences sur les permissions, la polarité et les tests. Conservées hors du chemin normal d’import |
| .gitignore | Exclusions locales, dont .env, bases data/*.db et exports data/*.ocsf.json. Vérifier séparément les fichiers portant d’autres extensions |

## 3. Du lancement à la restitution

**Audit complet.** Le formulaire appelle run_full_audit. Le schéma est initialisé, puis run_cartography renvoie scan_metadata, service_statuses, resources, errors et collection_summary. save_cartography_result attribue run_id et snapshot_id. Le premier désigne l’exécution, le second son état figé. run_analysis utilise ces deux clés. evaluate_run_risks relit les événements du run. run_agent4_verification reçoit ses évaluations et charge le corpus. La sortie regroupe les deux identifiants, agent1 à agent4 et summary.

**Reprise.** run_verification_for_existing_run saute les deux premières étapes. Les scores sont recalculés sur les événements enregistrés, puis revérifiés. Aucun fichier Prowler n’est réimporté. Un recalcul peut différer après modification du modèle ou de la base documentaire. La consultation simple doit rester distincte de cette action.

**Stockage.** get_db_path privilégie l’argument db_path, puis DATABASE_PATH, puis data/audit_history.db. get_connection active les clés étrangères. init_db crée les tables absentes sans migration de version. Les dates métier sont normalement en UTC. Les écritures successives ne forment pas une transaction unique couvrant les quatre agents.

| Table | Contenu et usage |
|---|---|
| collection_runs | Identité, début, fin, compte, région, statut, détail des services et synthèse |
| snapshots | Charge JSON intégrale et indicateur is_simulated. Ce champ étiquette une collecte sans empêcher un appel AWS |
| resources | Une ligne par ressource, liée au run et au snapshot, avec properties_json |
| collection_errors | Service, opération, statut, code et message d’erreur |
| baselines | Nom unique, snapshot, auteur, date et note d’approbation |
| findings | Règle, sévérité, statut, cible, titre et détails OCSF |
| drifts | Référence, type de changement, diff_json et is_approved |
| risk_assessments | Cible, note, niveau, facteurs, justification et date |
| recommendations | Schéma prévu pour les décisions. Aucun remplissage automatique observé dans le parcours global |

list_recent_runs liste les exécutions. get_snapshot_resources redécode les propriétés. get_active_baseline cherche une référence nommée. approve_baseline(snapshot_id, approved_by, name="default", notes=None, db_path=None) insère ou remplace le pointeur du même nom. C’est une décision humaine qui change les futures comparaisons. Ne jamais approuver une collecte incomplète sans vérifier le périmètre. L’identifiant de ligne peut rester identique après changement de snapshot. Pour conserver une piste d’audit, employer des noms versionnés et conserver les exports datés.

## 4. Agent 1 — Établir ce qui est visible

run_cartography déduplique la sélection. None sélectionne les sept services. Une liste vide ou inconnue provoque ValueError. Le contexte _ScanContext associe un UUID, un horodatage et l’identité STS au scan. Une erreur STS est enregistrée et les collecteurs peuvent continuer. Les régions explicites sont dédupliquées, sinon la région de session est utilisée. L’absence de région devient une erreur de configuration pour chaque service régional concerné.

| Portée | Lectures et informations exploitées |
|---|---|
| IAM global | list_users, list_roles, list_groups, list_policies avec Scope Local et get_account_password_policy. Une politique gérée par AWS peut manquer. Avec IAM_DETAILED_COLLECTION=1 (désactivé par défaut) : politiques rattachées et inline, groupes, MFA et métadonnées des clés d’accès |
| S3 par bucket | list_buckets puis localisation, blocage public, chiffrement, versionnage, journalisation et statut de politique. Certaines réponses de configuration absente sont prévues |
| EC2 régional | describe_instances et extraction des réservations, volumes, groupes de sécurité, VPC, sous-réseaux, ACL réseau et tables de routage |
| KMS régional | list_keys, describe_key, get_key_rotation_status |
| CloudWatch Logs régional | describe_log_groups, propriétés des groupes de journaux |
| Lambda régional | list_functions et métadonnées des fonctions |
| CloudTrail régional | describe_trails sans pistes fantômes, get_trail_status et get_event_selectors |

_fetch_all utilise le paginateur disponible ou poursuit avec NextToken, Marker ou NextContinuationToken. Un jeton déjà vu interrompt la boucle manuelle. normalize_resource unifie identifiant, type, ARN, compte, région et propriétés. _json_safe adapte notamment dates et nombres décimaux et remplace les données binaires par un marqueur.

Les opérations conservent leurs succès, refus et erreurs. aggregate_scan_status exclut NOT_CONFIGURED et NOT_APPLICABLE. Un succès de lecture de ressources accompagné d’un échec donne PARTIAL. Avec succès et sans échec, le résultat est COMPLETED. Sans succès, des refus seuls donnent DENIED, sinon ERROR. STS seul ne suffit pas à valider la collecte. Un inventaire vide exige donc de consulter la visibilité avant toute interprétation.

## 5. Agent 2 — Séparer dérive et contrôle

**Dérive.** detect_drift cherche la référence approuvée. NO_BASELINE signifie comparaison impossible. La branche Prowler reste indépendante. Les dictionnaires de ressources sont indexés par (service, resource_type, resource_id). Une clé présente seulement maintenant produit ADDED, seulement avant REMOVED. Une clé commune produit MODIFIED si _diff_properties trouve une différence au premier niveau. Les valeurs imbriquées sont comparées en bloc. Pour un ajout ou un retrait le diff contient l’état complet d’un côté et null de l’autre. Les changements démarrent non approuvés.

Exemple de lecture : si le versionnage d’un bucket passe de Enabled à Suspended, chercher la propriété modifiée et ses deux valeurs. En revanche, si tout S3 disparaît après un refus, REMOVED décrit une différence de visibilité. Comparer les comptes, régions, opérations et erreurs avant de conclure à une suppression.

**Contrôle.** _load_ocsf_records accepte un tableau JSON ou des objets JSON par ligne. Un fichier vide donne zéro enregistrement. Avec fichier absent ou omis, security_analysis indique NOT_CONFIGURED. Un JSON invalide peut lever une exception après la sauvegarde de la collecte. normalize_prowler_finding privilégie metadata.event_code, finding_info.uid puis check_id, sinon unknown_rule. La première ressource fournit uid ou name avant le resource_id de secours. Les autres restent dans details.resources_all. Sévérité et statut passent en majuscules. Le titre provient du constat, du message ou de la règle. Les détails conservent aussi remédiation, références et contexte brut. import_prowler_findings enregistre les résultats y compris PASS et autres. run_analysis retourne drift_analysis et security_analysis, chacune avec sa synthèse.

## 6. Agent 3 — De la preuve au classement

1. evaluate_run_risks sélectionne uniquement les findings FAIL et les dérives is_approved=0, par identifiant. Sans limite, les constats précèdent les dérives. Avec limite, _select_targets alterne en commençant par un constat. Zéro ne sélectionne rien. Les valeurs négatives, booléennes et non entières sont invalides. La limite intervient avant le tri par risque.
2. _reconstruct_collection_context rapproche statuts et erreurs. _build_resource_index et _resolve_resource rapprochent identifiants et ARN avec un traitement particulier de la politique de mot de passe du compte. _get_correlated_items cherche les événements apparentés. _prepare_context rassemble événement, ressource, corrélations, éléments manquants et informations de contrôle. L’absence de correspondance réduit les preuves disponibles.
3. _call_llm_for_gei demande une proposition structurée pour la gravité technique G, l’exposition E et l’impact I. Une clé absente, une erreur de requête ou une réponse inexploitable conduisent au secours déterministe. Une proposition demeure distincte des valeurs retenues.
4. _deterministic_fallback_gei choisit G selon la sévérité ou le changement. _detect_exposure examine des structures techniques, y compris le côté actuel des dérives. Un accès public explicite, une autorisation inconditionnelle à un principal générique ou une règle entrante ouverte peuvent porter E à 5. Une sortie ouverte ou une protection désactivée peut donner 4. Sans indice retenu, E vaut 3. Les refus explicites des politiques et les champs descriptifs sont écartés dans les branches prévues. L’impact de secours reprend la gravité avec un minimum de 2.
5. _validate_and_clamp_gei rejette les booléens, valeurs non finies et valeurs hors intervalle, arrondit les décimales admissibles et documente les corrections. Pour les propositions contrôlées, une preuve doit reprendre un couple chemin=valeur ou une valeur complète et discriminante. Sans preuve vérifiable, l’axe revient au secours, avec son explication. Une correspondance littérale ne démontre pas la causalité. Une gravité sous le plancher Prowler est relevée et la contradiction tracée.
**Signaux IAM** (agents/iam_risk.py, local, après validation, dans les deux modes). Ils concernent la seule identité corrélée à l’événement et relèvent un plancher, sans jamais additionner :

| Signal vérifié | G | E | I |
|---|---|---|---|
| Administrateur (`*` ou `iam:*` sur `*`, ou AdministratorAccess) | | | 5 |
| Action sensible ou `service:*` sur `*` | | | 4 |
| Utilisateur sans MFA, privilégié ou ayant utilisé la console | | 4 | |
| Clé d’accès active de plus de 90 jours | | 4 | |
| Administrateur + MFA absente ou clé ancienne | 5 | | |
| Droits sensibles + MFA absente ou clé ancienne | 4 | | |

Une information non collectée ou indisponible ne relève rien. Les accès conditionnés, les clés inactives et les droits sous limite de permissions ou refus global ne sont pas pénalisés. Les permissions effectives, les SCP et l’existence d’un mot de passe console ne sont pas vérifiés. factors["iam_risk"] conserve les notes avant et après, les raisons et les inconnues.

6. _compute_deterministic_score calcule R = 0,40 G + 0,30 E + 0,30 I, arrondi à quatre décimales, puis S = 100 R / 5, arrondi à deux. Tri par score décroissant puis target_ref. factors contient les notes finales, la proposition, les réserves, corrections et références. Avec replace_existing, le recalcul complet remplace les scores du run, le partiel seulement ceux des cibles traitées.

**Exemple vérifiable.** Pour finding:4 du fichier fourni, (4, 3, 2) donne 1,6 + 0,9 + 0,6 = 3,1 puis 62/100, HIGH. Les classes sont : LOW de 20 à moins de 40, MEDIUM de 40 à moins de 60, HIGH de 60 à moins de 80, CRITICAL à partir de 80. Avec les trois notes minimales, S vaut 20, donc LOW. En secours, le minimum théorique (1, 3, 2) donne 38, LOW ; une sévérité LOW avec (2, 3, 2) donne 46, MEDIUM. Les évaluations enregistrées avant ce changement gardent leur niveau d’origine.

## 7. Agent 4 — Vérifier les assertions

detect_alerts parcourt les évaluations. _analyze_single_assessment lit factors, les notes de validation, les contradictions, les incertitudes et la proposition du modèle. Les règles textuelles filtrent les marqueurs neutres, relient des axes aux preuves et donnent un identifiant stable aux alertes. Plusieurs alertes peuvent viser une seule cible.

| Famille | Question et suite |
|---|---|
| CONTRADICTION | Deux indications sont-elles incompatibles ? Extraire l’affirmation à vérifier |
| UNSUPPORTED_EVIDENCE | Une preuve annoncée manque-t-elle au contexte ? Rechercher si une assertion documentaire est isolable |
| CONTROL_MISINTERPRETATION | Le sens du contrôle a-t-il été inversé ou mal attribué ? Consulter sa définition en tenant compte de la polarité |
| INSUFFICIENT_INFORMATION | Une information concrète manque-t-elle ? Examiner si A1 sait et peut la collecter |

**Routage.** Une contradiction documentaire peut suivre RAG. Pour une donnée manquante, _evaluate_agent1_collection_feasibility confronte service, opérations, champs, région, permissions et historique. Un refus explicite ou un obstacle technique peut donner NONE et UNVERIFIABLE_TECHNICAL. Service inconnu, capacité absente, cible imprécise, politique AWS hors portée, lecture déjà tentée sans résultat ou permissions non confirmées orientent vers HUMAN_REVIEW. Un succès global du service ne prouve pas l’autorisation d’une opération particulière. Une demande exploitable peut passer en AGENT1_COLLECTION.

**Recherche.** KnowledgeBase.from_directory charge les fragments DocumentChunk. L’index inverse les fréquences utiles au calcul BM25. Les termes rares pèsent davantage, les répétitions ont un effet décroissant et la longueur du document est prise en compte. search combine score normalisé, couverture de la requête et bonus de métadonnées. Un faible recouvrement est éliminé avant bonus. Une source NVD est réservée aux sujets de vulnérabilité. Une pratique CIS ne suffit pas à établir une obligation technique AWS.

**Verdict.** extract_claims_from_alert isole les affirmations. verify_alert_with_rag distingue définition vérifiable et état vivant du compte. Un texte documentaire ne peut attester le réglage actuel d’un bucket. En local, le comparateur tient compte du recouvrement, des négations et des ambiguïtés. Avec modèle, les réponses structurées et les pièces citées sont contrôlées. Des sources conflictuelles ou des sous-verdicts mélangés rendent le résultat INCONCLUSIVE. Les verdicts homogènes peuvent donner CONFIRMED ou REFUTED. Une réfutation demande un examen humain. verify_agent4_alerts actualise les statuts sans recalculer S. Une vérification automatisée encore attendue peut laisser PENDING_VERIFICATION. Lire requires_human_review séparément.

**Boucle.** run_agent4_verification extrait les demandes en attente. Sans les deux fonctions de collecte et de réévaluation, arrêt runners_not_configured. À la borne, arrêt max_collection_passes_reached. Une passe peut inclure plusieurs demandes. Chaque exception de collecte est enregistrée dans collection_history. Une réévaluation relance la détection. La synthèse donne routes, statuts, nombre de fragments et mode demandé. Conserver le JSON pour tracer les preuves.

## 8. Paramètres à défendre en soutenance

| Paramètre | Valeur actuelle | Rôle | Justification disponible | À justifier ? |
|---|---|---|---|---|
| G, E, I | 1 à 5 | Échelle ordinale | Convention du projet | Oui, comparabilité des écarts |
| Pondération | 40 %, 30 %, 30 % | Priorité à G | Choix méthodologique explicite | Oui, analyse de sensibilité |
| Classes | ≥80 CRITICAL, ≥60 HIGH, ≥40 MEDIUM, sinon LOW | Trier | Seuils internes, alignés sur l’intervalle 20–100 | Oui |
| G minimal | critique 4, haute 3, moyenne 2, basse et info 1 | Limiter les sous-estimations | Garde-fou logiciel | Oui |
| G de secours | 5, 4, 3, 2, 1 dans le même ordre, inconnu 3 | Traiter sans modèle | Correspondance empirique | Oui |
| Dérive G | retrait 4, modification 3, ajout 2, autre 3 | Priorité initiale | Hypothèse dépendante du contexte | Oui |
| E et I de secours | 5/4/3, max(2,G) | Compenser les inconnues | Approximation explicite | Oui, double influence de G |
| BM25 | k1 1,5 et b 0,75 | Saturation et longueur | Forme classique, réglage local | Oui |
| Filtre | rejet si moins de 2 termes communs et couverture <34 % | Réduire le bruit | Heuristique | Oui |
| Pertinence | 75 % BM25 + 25 % couverture, bonus règle 0,20 et service 0,08, plafond 1 | Classer les fragments | Favoriser le contexte | Oui |
| Sélection | seuil 0,18 et 4 fragments par assertion | Borner la recherche | Compromis empirique | Oui |
| Comparaison | seuil initial 70 % et 4 termes, réfutation 75 % et 5, confirmation 80 % et 5, affirmation présente telle quelle dans le passage | Limiter les conclusions faibles | Prudence lexicale | Oui, validation bilingue |
| Modèles et délais HTTP | gpt-4o-mini 45 s, gpt-4o 30 s | Proposition puis vérification | Défauts configurés | Oui, coûts et disponibilité |
| Collecte ciblée | désactivée, 1 passe par défaut | Prévenir une boucle | Garde-fou explicite | Oui, volume par passe |
| Référence et limite | default, max_items=None pour audit complet | Périmètre | Conventions d’appel | Vérifier la couverture |

## 9. Bilan d’audit et validation

| Priorité et localisation | Constat, effet et état |
|---|---|
| Blocage d’installation | Boto3 absent du poste initial. Installé dans .venv. Un environnement incomplet empêche l’import de l’orchestrateur |
| Bug de contrat, orchestrator._build_global_summary | Lit agent1.status et agent2.findings_imported au lieu de scan_metadata.status et security_analysis.summary.total. Champs potentiellement nuls. Lire les sorties détaillées dans la vue. Backend inchangé |
| Bug d’intégration, run_full_audit | Le scan ciblé crée un autre run. _reevaluate_agent3 conserve le run_id initial et ignore les résultats collectés. La boucle est bornée mais le complément peut rester sans effet. Ouvert |
| Risque de données | save_to_db=False dans le parcours complet laisse la sauvegarde A1 active et prive A3 des nouveaux événements A2. A3 appelle init_db même sans sauvegarde. Aucun mode à blanc global garanti. Ouvert |
| Risque fonctionnel, detect_drift | Compte et région absents de la clé. Couvertures différentes, doublons et refus peuvent produire de faux écarts. Pas de blocage automatique après un run partiel. Ouvert |
| Cohérence de la référence | Une réapprobation remplace le pointeur par nom. lastrowid après mise à jour ne garantit pas l’identifiant attendu. Une référence actuelle ne reconstitue pas forcément l’ancienne. Ouvert |
| Cohérence du score | LOW inaccessible, impact et gravité corrélés en secours. Ouvert, calibration à soumettre à l’encadrement |
| Présentation initiale | Faux zéros possibles, conformité déduite de la validation, durées fixes, recalcul avec remplacement à l’ouverture et perte de détails A1/A2. Traité dans la présentation. La consultation utilise SQLite en lecture seule et le recalcul exige une action distincte |
| Risque technique | Corpus local restreint, correspondances lexicales, appels externes, données sensibles dans SQLite et les exports. Aucune mesure de précision obtenue |
| Améliorations facultatives | Versionner les références et le corpus, enregistrer les verdicts A4, comparer à des décisions d’experts, séparer les mesures par service et verrouiller les dépendances |

**Protocole.** Sur le dépôt initial, 84 tests ont réussi localement avec connexions socket bloquées. Les sept suites couvrent cartographie simulée, dérives et import, évaluation, détection, recherche, boucle et coordination globale. Rejeu indépendant du JSON IAM en mode déterministe : 15 fragments chargés, trois évaluations HIGH (62, 60, 52), six alertes dont trois routées vers RAG et trois vers revue humaine, trois évaluations non concluantes, zéro passe supplémentaire. Les scores viennent du fichier. Ces trois cas ne mesurent ni précision générale ni couverture AWS.

~~~powershell
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q
~~~

Aucune collecte AWS réelle, modification distante ou requête de modèle n’est nécessaire à cette validation. Pour une validation future, annoter indépendamment un ensemble de cas couvrant refus, changements légitimes, contradictions et données absentes. Séparer réglage et évaluation. Mesurer les erreurs de classement, la part de verdicts injustifiés et le taux d’abstention. Comparer les résultats avec et sans modèle à couverture identique.

## 10. Repères bibliographiques

Le [guide NIST SP 800-30 Rev. 1](https://csrc.nist.gov/pubs/sp/800/30/r1/final) situe l’évaluation du risque. Il ne prescrit pas les coefficients de ce projet. Le [schéma OCSF](https://github.com/ocsf/ocsf-schema) éclaire le format d’entrée. L’article de [Lewis et al.](https://arxiv.org/abs/2005.11401) fournit le contexte de la génération augmentée par recherche. Le mode local du projet est une recherche lexicale suivie de règles, sans génération neuronale.

## 11. Interface livrée et bilan final

- app.py configure la page, présente les choix et conserve le dernier résultat dans la session. Le bandeau identifie le rapport réellement affiché même si la sélection latérale change. La démo locale se charge automatiquement. Aucun scan ne démarre à l’ouverture.
- ui/service.py relie les modes aux orchestrateurs, ouvre les archives en mode SQLite ro et adapte les variantes de notes. ui/examples.py conserve les cas et les pistes de remédiation historiques. Ces conseils statiques demandent une validation indépendante. ui/views.py sépare synthèse, examen par cible, inventaire, analyse et journal. ui/style.css et .streamlit/config.toml règlent la présentation et l’écoute locale.
- Dans Risques et alertes, combiner recherche, niveau et type de signalement. Déplier une cible puis les objets de preuve pour examiner les sources et les incertitudes. Le journal contient la sortie intégrale. Les deux exports distinguent le rapport avec provenance et le JSON brut de vérification, disponible seulement après A4.
- Dans Historique, consulter le scan pour lire les notes enregistrées. Les statuts A2 non conservés et les verdicts A4 absents restent signalés. Recalculer relance A3 et A4, avec une limite initiale de 15. Dans ce formulaire uniquement, 0 transmet None pour lever la limite. La case de remplacement autorise explicitement la sauvegarde. Un recalcul même sans remplacement peut initialiser le schéma. L’approbation de référence reste une opération explicite de database.py, hors consultation.
- Les services externes sont désactivés par défaut. Le lancement AWS nécessite la case d’autorisation. Le chemin Prowler est local au serveur. Après un échec, vérifier le bandeau avant d’exporter le rapport précédent.

### Vérifications hors ligne après refonte

| Essai | Résultat observé |
|---|---|
| Suite initiale puis finale, connexions socket bloquées | 84 réussites avant, 88 après. Une exécution intermédiaire a révélé un import JSON manquant, corrigé et retesté |
| tests/test_dashboard.py, démonstrations et recherche | 5 cas et 7 alertes, filtre KMS donnant une cible, puis 3 cas et 6 alertes |
| Navigation et champs absents | Aucun fichier de base créé à la navigation, lancement AWS inactif par défaut, aucune note imputée pour un champ absent |
| Intégration locale avec doublure A1 | Référence approuvée temporaire, versionnage modifié, un PASS et un FAIL, deux évaluations. Consultation puis recalcul sans remplacement, fichier SQLite identique octet par octet |
| Énumération des 125 triplets G/E/I | LOW 0, MEDIUM 14, HIGH 73, CRITICAL 38. Répartition mathématique sans interprétation statistique sur AWS |
| Collecte simulée DENIED vide après une ressource de référence | Un retrait signalé. La synthèse globale de la première collecte donne deux valeurs nulles pour statut et nombre de constats |
| Même scénario avec save_to_db=False | Troisième run créé, une dérive en mémoire, zéro évaluation. Défaut confirmé |
| Nettoyage de base temporaire sous Windows | Un verrou de fichier observé lors d’un essai. Rejeu terminé après libération des connexions par le ramasse-miettes. Examiner la fermeture explicite des connexions du backend |
| Serveur local Streamlit | Réponse ok sur /_stcore/health, processus de contrôle arrêté |

Les tests Streamlit utilisent AppTest. Aucun contrôle visuel multi-navigateur ou sur téléphone physique, essai de charge, appel réel AWS ou OpenAI n’a été effectué. Les essais diagnostiques sur les 125 triplets et les collectes refusées sont distincts des 88 tests automatisés. Le rapport académique est fourni dans Rapport_Audit_AWS.docx.
