# Cloud Security Auditor

Projet de fin de module **IA Agentique**, présenté par Bounadar Douaa et encadré par le Professeur Chamlal Yaman.

**Comment prioriser les écarts de sécurité d'un compte AWS, et savoir quand les preuves ne suffisent pas ?** Quatre agents inventorient le compte en lecture seule, le comparent à un état approuvé et aux contrôles de Prowler, notent les risques, puis vérifient les justifications.

C'est un prototype d'aide à la décision, exécuté à la demande. Il n'applique aucune correction, ne surveille pas en continu et ne certifie aucune conformité.

Ce README décrit la version de travail du 29 décembre 2026. Le rapport complet est dans [rapport_final+PPT/](rapport_final+PPT/).

## 1. Installation et lancement

Depuis PowerShell, à la racine du projet (développé avec Python 3.13.2) :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pytest
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Ouvrir l'adresse locale affichée, arrêter avec Ctrl+C. Le serveur n'écoute que sur `127.0.0.1` ([.streamlit/config.toml](.streamlit/config.toml)) ; ne pas le publier tel quel. `requirements.txt` fixe des versions minimales et non exactes.

### Essayer sans compte AWS ni clé

Ouvrir **Historique**, puis **Voir une démonstration (données fictives)**. La démonstration n'appelle ni AWS ni Gemini et n'est pas enregistrée.

### Configuration

Le fichier `.env` reste local et ignoré par Git. Exemple sans secret :

```ini
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
AWS_DEFAULT_REGION=eu-north-1
GEMINI_API_KEY=
GEMINI_MODEL=gemini-3.5-flash-lite
DATABASE_PATH=data/audit_history.db
# Facultatifs, désactivés par défaut (mettre 1 pour la collecte IAM détaillée)
IAM_DETAILED_COLLECTION=0
IAM_FINGERPRINT_KEY=
```

| Variable | Rôle |
|---|---|
| `AWS_*` | Accès au compte. Donner uniquement des droits de lecture |
| `GEMINI_API_KEY` | Active les propositions et la vérification par Gemini |
| `GEMINI_MODEL` | Modèle utilisé (`MODEL` en repli, `gemini-3.5-flash-lite` par défaut) |
| `DATABASE_PATH` | Autre emplacement de la base |
| `IAM_DETAILED_COLLECTION` | `1`, `true` ou `yes` : politiques rattachées et inline, groupes, MFA, métadonnées des clés d'accès (jamais leur secret) |
| `IAM_FINGERPRINT_KEY` | Clé locale (32 caractères au moins, variés) pour les empreintes HMAC des valeurs sensibles. Sans elle, ces valeurs sont masquées |

### Utiliser Gemini

Sur la page **Accueil**, Gemini est **activé par défaut dès qu'une clé est présente** ; on peut le désactiver avant le lancement. Les appels partent vers Google en HTTPS, consomment un quota et peuvent échouer (quota, service indisponible). Sur les erreurs 429, 500, 502, 503 et 504, l'Agent 3 réessaie trois fois (après 2, 4 et 8 secondes) avant le calcul de secours ; l'Agent 4 ne réessaie pas.

## 2. Utilisation

| Menu | Contenu |
|---|---|
| Accueil | Choix des régions, des services et de l'export Prowler, lancement avec autorisation, progression en huit étapes (la clé Gemini puis la connexion AWS sont vérifiées en premier) |
| Résultats | Vue générale, Problèmes détectés, Recommandations, Vérification, Comprendre les notes |
| Historique | Anciens audits relus depuis SQLite, sans recalcul ; démonstration |

Aucun scan ne démarre à l'ouverture.

**Trois notions à ne pas confondre** : le *niveau* (priorité de traitement), le *statut de collecte* (ce qui a pu être lu) et le *statut de vérification* (solidité de l'évaluation). Un problème peut être grave et non confirmé.

**Prowler** n'est pas lancé par l'application. Produire à part un export OCSF du même compte et le placer dans `data/` avec l'extension `.ocsf.json`. Sans lui, seuls les changements par rapport à la référence sont signalés.

Sur un compte AWS à « Projets » (plan gratuit), seule la région du projet est autorisée (ici `eu-north-1`, Stockholm) ; ailleurs, AWS répond par un refus. Exemple avec l'image Docker, en PowerShell :

```powershell
python -m dotenv run -- docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION -v "${PWD}/data:/home/prowler/output" toniblyx/prowler:latest aws --region eu-north-1 --service iam s3 ec2 kms cloudwatch awslambda cloudtrail --output-formats json-ocsf --output-directory /home/prowler/output
```

Les exports et la base peuvent contenir des identifiants de compte, des ARN et des extraits de configuration. Les relire avant tout partage.

## 3. Architecture

```mermaid
flowchart TD
  UI[Interface Streamlit] --> O[orchestrator.py]
  O --> A1[Agent 1 : cartographie]
  AWS[(Compte AWS)] --> A1
  A1 --> DB[(SQLite)]
  DB --> A2[Agent 2 : dérives et contrôles]
  P[Export Prowler OCSF] --> A2
  A2 --> DB
  DB --> A3[Agent 3 : évaluation]
  A3 --> DB
  A3 --> A4[Agent 4 : vérification]
  KB[Base documentaire] --> A4
  G[API Gemini, facultative] -.-> A3
  G -.-> A4
  A4 --> UI
  A4 -. collecte ciblée, facultative .-> A1
```

La chaîne est synchrone et son ordre est fixe (`run_full_audit`). Les agents sont des modules Python appelés dans le même processus : ils ne planifient pas et ne négocient pas entre eux. Il n'y a pas de transaction globale : un échec tardif laisse en base ce qui a déjà été enregistré.

| Emplacement | Responsabilité |
|---|---|
| `app.py` | Point d'entrée et menu |
| `orchestrator.py` | Enchaînement, synthèse, reprise des agents 3 et 4 sur une exécution (`run_verification_for_existing_run`, non exposée dans l'interface) |
| `database.py` | Schéma SQLite, sauvegardes, références, historique |
| `collection_status.py` | Marquage des données non lues ou non revérifiées |
| `agents/agent1_cartographe.py` | Lectures AWS et normalisation |
| `agents/agent2_analyste.py` | Dérives et import OCSF |
| `agents/agent3_evaluateur.py`, `agents/iam_risk.py` | Notation, contrôle des preuves, planchers IAM |
| `agents/agent4_alert_detector.py` | Alertes et choix de leur destination |
| `agents/agent4_rag_verifier.py` | Recherche BM25, affirmations, sources, verdicts |
| `agents/agent4_orchestrator.py` | Vérification et limite des collectes supplémentaires |
| `ui/home.py`, `ui/simplified.py` | Accueil et résultats en langage courant |
| `ui/views.py`, `ui/presentation.py` | Ancienne vue détaillée (non affichée) et mise en forme |
| `ui/service.py`, `ui/examples.py` | Accès au moteur et aux archives ; données de démonstration |
| `data/knowledge_base/` | 15 passages : documentation AWS (8), Prowler (4), CIS (2), NIST NVD (1) |
| `tests/` | Tests automatisés |

Fichiers hors du fonctionnement de l'application :

- `scripts/` : génération d'un rapport antérieur.
- `test_iam_details.py`, `test_iam_permissions.py` (racine) et `agents/test_openai.py` : essais manuels qui **appellent réellement AWS ou Gemini**. Ne pas les lancer sans le vouloir. `google-genai` ne sert qu'au dernier ; l'application appelle Gemini avec `requests`.
- `simulator.py` (vide), `rules/` (vide), `agents/*.bak*`, `*.diff` : restes de développement.

## 4. Les quatre agents

### Agent 1 : établir ce qui est visible

Fichier `agents/agent1_cartographe.py`, fonction `run_cartography`. Aucune intelligence artificielle, aucune écriture dans AWS.

- **Entrées** : identifiants AWS du `.env`, services et régions choisis à l'écran.
- **Logique** : identification du compte (STS), puis un collecteur par service, avec pagination. Chaque appel est isolé : un refus est noté et la collecte continue. Chaque ressource est ramenée au même format (identifiant, ARN, type, service, région, compte, propriétés).
- **Sorties** : ressources, erreurs, statut par service et par opération, statut global. `orchestrator.py` les enregistre dans SQLite (instantané).

| Service | Lectures |
|---|---|
| IAM | Utilisateurs, rôles, groupes, politiques propres au compte, règles de mot de passe ; détails en option |
| S3 | Buckets : région, accès public, chiffrement, versionnage, journalisation, statut de politique |
| EC2 / VPC | Instances, volumes, groupes de sécurité, VPC, sous-réseaux, ACL réseau, tables de routage |
| KMS | Clés, description, rotation |
| CloudWatch Logs | Groupes de journaux |
| Lambda | Fonctions |
| CloudTrail | Pistes, état, sélecteurs d'événements |

Le statut global vaut `COMPLETED`, `PARTIAL`, `DENIED` ou `ERROR`. Une donnée non lue est marquée indisponible et n'est pas confondue avec « désactivée ». Un inventaire vide n'a de sens qu'après avoir consulté ces statuts. La collecte S3 utilise la région du `.env` (`AWS_DEFAULT_REGION`), pas celle choisie à l'écran.

### Agent 2 : séparer dérive et contrôle

Fichier `agents/agent2_analyste.py`, fonction `run_analysis`. Aucune intelligence artificielle, aucun appel à AWS.

- **Entrées** : instantané de l'Agent 1, référence approuvée, export Prowler facultatif.
- **Sorties** : tables `drifts` (changements) et `findings` (contrôles).
- **Dérive** : les ressources sont appariées par service, type, identifiant et région, puis classées `ADDED`, `REMOVED` ou `MODIFIED`. Les métadonnées volatiles et les propriétés non collectées sont ignorées ; une suppression ou un ajout n'est déclaré que si le service avait été lu avec succès. Sans référence approuvée : `NO_BASELINE`.
- **Contrôles** : l'export OCSF (tableau JSON ou un objet par ligne) est normalisé. Sans export : `NOT_CONFIGURED`. Les constats d'un autre compte sont ignorés (statut `PARTIAL`). L'Agent 2 n'a pas de règles de détection propres.

La référence n'est jamais créée automatiquement : une personne approuve un instantané (`approve_baseline` dans `database.py` ; l'interface ne le propose pas).

### Agent 3 : noter

Il évalue les contrôles en échec et les dérives non approuvées : contexte, filtrage et pseudonymes, proposition de Gemini ou calcul de secours, contrôle des preuves, planchers IAM, score.

**R = 0,40 G + 0,30 E + 0,30 I** et **score = R / 5 × 100** (de 20 à 100). G : gravité, E : exposition, I : impact.

| Niveau | Score |
|---|---|
| LOW | moins de 40 |
| MEDIUM | 40 à moins de 60 |
| HIGH | 60 à moins de 80 |
| CRITICAL | 80 et plus |

Une note proposée sans preuve retrouvée dans le contexte est remplacée par le calcul de secours. Une preuve retrouvée montre que la donnée existe, pas que le raisonnement est juste.

Les signaux IAM imposent des notes minimales (maximum, jamais d'addition) et demandent la collecte détaillée :

| Signal vérifié | G | E | I |
|---|---|---|---|
| Administrateur sur toutes les ressources | | | 5 |
| Action sensible ou `service:*` sur `*` | | | 4 |
| Utilisateur sans MFA, privilégié ou ayant utilisé la console | | 4 | |
| Clé d'accès active de plus de 90 jours | | 4 | |
| Administrateur et authentification faible | 5 | | |
| Droits sensibles et authentification faible | 4 | | |

Les permissions effectives et les SCP ne sont pas calculées. Les recommandations viennent uniquement de Gemini et restent au statut `PENDING`.

### Agent 4 : vérifier

Alertes : `CONTRADICTION`, `UNSUPPORTED_EVIDENCE`, `CONTROL_MISINTERPRETATION`, `INSUFFICIENT_INFORMATION`. Elles sont orientées vers la recherche documentaire, une collecte ciblée (une passe au plus, sur autorisation) ou une revue humaine.

La recherche est lexicale (BM25, k1 = 1,5, b = 0,75), sans plongements : 0,75 × BM25 + 0,25 × couverture, bonus de règle et de service, seuil 0,18, 4 passages au plus. Un texte documentaire ne prouve jamais l'état réel d'un compte.

Statuts : `VALIDATED` (aucune anomalie détectée), `PENDING_VERIFICATION`, `INCONCLUSIVE`. L'Agent 4 ne recalcule pas le score et ne vérifie pas le texte des recommandations.

## 5. Stockage SQLite

| Table | Contenu |
|---|---|
| `collection_runs` | Une ligne par exécution : compte, régions, statut, synthèse |
| `collection_errors` | Refus et erreurs par opération |
| `snapshots` | Inventaire complet et indicateur de simulation |
| `resources` | Ressources et propriétés |
| `baselines` | Références approuvées |
| `findings` | Contrôles importés |
| `drifts` | Changements détectés |
| `risk_assessments` | Notes, niveaux, justifications |
| `recommendations` | Conseils proposés |
| `agent4_reports` | Rapport de vérification par exécution |

La base n'est pas chiffrée. Le chemin est choisi dans l'ordre : argument `db_path`, `DATABASE_PATH`, `data/audit_history.db`.

## 6. Tests

```powershell
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q
```

Résultat du 29 décembre 2026 : **299 tests et 56 sous-tests réussis, 5 échecs**, hors ligne, avec des substituts pour AWS et Gemini. Les 5 échecs viennent de `tests/test_presentation_jury.py`, qui vise le fichier `presentation_jury.py` retiré du dépôt. Les tests vérifient le comportement du code, pas la justesse des notes sur des cas réels.

## 7. Limites connues

- Sur le compte d'essai, seule la région `eu-north-1` est autorisée. Le 29 décembre 2026, les sept services y ont été lus sans erreur (29 éléments IAM, 7 EC2, rien dans les autres services).
- La détection dépend de l'export Prowler et de la référence ; il n'y a pas de règles propres.
- La collecte IAM détaillée est désactivée par défaut : sans elle, aucun plancher IAM.
- Poids et seuils non calibrés ; aucune mesure de précision sur des cas annotés.
- Base documentaire très réduite : les confirmations sont rares.
- Le numéro de compte n'entre pas dans la clé de comparaison des dérives.
- Une dérive ne peut pas être approuvée individuellement.
- À la relecture d'un ancien audit, la référence utilisée au lancement n'est pas restituée.
- Avec `save_to_db=False`, l'inventaire de l'Agent 1 est tout de même enregistré.
- Application locale mono-utilisateur, sans authentification.

## 8. Références

- [NIST SP 800-30 Rev. 1](https://csrc.nist.gov/pubs/sp/800/30/r1/final) : cadre d'évaluation du risque ; il ne prescrit pas les coefficients de ce projet.
- [Schéma OCSF](https://schema.ocsf.io)
- [Lewis et al., Retrieval-Augmented Generation](https://arxiv.org/abs/2005.11401)

La conception fonctionnelle revient à l'auteur du projet ; l'implémentation a été assistée par IA puis intégrée manuellement.
