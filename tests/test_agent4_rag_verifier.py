"""Tests unitaires du module RAG de vérification documentaire de l'Agent 4.

Tous les tests s'exécutent 100 % en local, sans appel AWS, sans requête HTTP et
sans consommation de crédits API (base documentaire locale + réponses LLM simulées).
Vérifie également la non-régression complète et l'intégration avec detect_alerts().
"""

from __future__ import annotations
from pathlib import Path
import json
import unittest
from typing import Any, Dict, List
from unittest.mock import patch
import os
from dotenv import load_dotenv

from agents.agent4_alert_detector import (
    ALERT_CONTRADICTION,
    ALERT_CONTROL_MISINTERPRETATION,
    ALERT_INSUFFICIENT_INFORMATION,
    ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
    ALERT_STATUS_PENDING_COLLECTION,
    ALERT_UNSUPPORTED_EVIDENCE,
    ASSESSMENT_STATUS_INCONCLUSIVE,
    ASSESSMENT_STATUS_PENDING_VERIFICATION,
    ASSESSMENT_STATUS_VALIDATED,
    ROUTE_AGENT1_COLLECTION,
    ROUTE_HUMAN_REVIEW,
    ROUTE_RAG,
    detect_alerts,
    
)
from agents.agent4_rag_verifier import (
   ALERT_STATUS_RAG_CONFIRMED,
    ALERT_STATUS_RAG_INCONCLUSIVE,
    ALERT_STATUS_RAG_REFUTED,
    SOURCE_AWS_OFFICIAL,
    SOURCE_CIS_BENCHMARK,
    SOURCE_NIST_NVD,
    SOURCE_PROWLER_CONTROL,
    VERDICT_CONFIRMED,
    VERDICT_INCONCLUSIVE,
    VERDICT_REFUTED,
    DocumentChunk,
    KnowledgeBase,
    build_openai_rag_verifier,
    verify_agent4_alerts,
    verify_alert_with_rag,
)


def _build_reference_kb() -> KnowledgeBase:
    """Construit une base documentaire représentative respectant les 4 sources du projet."""
    return KnowledgeBase(
        [
            DocumentChunk(
                doc_id="aws-s3-pab-001",
                source_type=SOURCE_AWS_OFFICIAL,
                title="Amazon S3 Block Public Access — Fonctionnement technique",
                service="s3",
                section="BlockPublicAcls & IgnorePublicAcls",
                reference="https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
                content=(
                    "Activer BlockPublicAcls bloque uniquement l'ajout de nouvelles ACL publiques "
                    "lors des requêtes PUT, mais ne supprime pas et n'ignore pas les ACL publiques "
                    "existantes. Pour ignorer toutes les ACL publiques existantes sur un compartiment S3, "
                    "l'option IgnorePublicAcls doit être activée."
                ),
                tags=("s3", "blockpublicacls", "ignorepublicacls", "acl"),
            ),
            DocumentChunk(
                doc_id="aws-kms-rot-001",
                source_type=SOURCE_AWS_OFFICIAL,
                title="AWS KMS — Rotation automatique des clés KMS",
                service="kms",
                section="Automatic key rotation",
                reference="https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html",
                content=(
                    "La rotation automatique des clés KMS gérées par le client renouvelle le "
                    "matériel cryptographique chaque année tout en conservant le même KeyId et "
                    "les anciens matériaux pour déchiffrer les données chiffrées antérieurement."
                ),
                tags=("kms", "rotation", "keyid"),
            ),
            DocumentChunk(
                doc_id="prowler-iam-pwd-14",
                source_type=SOURCE_PROWLER_CONTROL,
                title="Prowler Check iam_password_policy_minimum_length_14",
                service="iam",
                rule_id="iam_password_policy_minimum_length_14",
                section="Check Definition & Compliance Criteria",
                reference="prowler://checks/aws/iam_password_policy_minimum_length_14",
                content=(
                    "Le contrôle Prowler iam_password_policy_minimum_length_14 vérifie que la "
                    "politique de mot de passe IAM du compte exige une longueur minimale d'au "
                    "moins 14 caractères (MinimumPasswordLength >= 14). Ce contrôle ne vérifie "
                    "pas l'activation du MFA."
                ),
                tags=("iam", "password_policy", "minimum_length_14"),
            ),
            DocumentChunk(
                doc_id="cis-aws-iam-1.8",
                source_type=SOURCE_CIS_BENCHMARK,
                title="CIS AWS Foundations Benchmark v3.0 — Control 1.8",
                service="iam",
                rule_id="iam_password_policy_minimum_length_14",
                section="1.8 Ensure IAM password policy requires minimum length of 14 or greater",
                reference="cis://aws-foundations-v3.0/1.8",
                content=(
                    "Recommandation CIS : configurer la politique de mot de passe IAM avec une "
                    "longueur minimale recommandée de 14 caractères ou plus. Il s'agit d'une "
                    "bonne pratique de sécurité ; techniquement, AWS IAM accepte une valeur "
                    "MinimumPasswordLength comprise entre 6 et 128 caractères."
                ),
                tags=("cis", "iam", "password", "14"),
            ),
            DocumentChunk(
                doc_id="nvd-cve-2024-21626",
                source_type=SOURCE_NIST_NVD,
                title="NVD — CVE-2024-21626 runc container breakout",
                service="ecs",
                section="CVE-2024-21626",
                reference="https://nvd.nist.gov/vuln/detail/CVE-2024-21626",
                content=(
                    "CVE-2024-21626 concerne une vulnérabilité de fuite de descripteur de fichier "
                    "dans runc permettant une évasion de conteneur vers le système hôte."
                ),
                tags=("cve-2024-21626", "runc", "vulnerability"),
            ),
        ]
    )


def _make_rag_alert(
    *,
    alert_type: str = ALERT_UNSUPPORTED_EVIDENCE,
    target_ref: str = "finding:201",
    resource_id: str = "arn:aws:kms:eu-west-1:123456789012:key/ab12-cd34",
    rule_id: str = "prowler-aws-kms_cmk_rotation_enabled",
    description: str = "Certaines preuves de G ne sont pas retrouvées dans le contexte.",
    evidence_to_verify: List[Any] | None = None,
) -> Dict[str, Any]:
    """Construit une alerte au format exact produit par detect_alerts() d'Agent 4."""
    return {
        "alert_id": f"alert_{target_ref}_{alert_type.lower()}_001",
        "alert_type": alert_type,
        "target_ref": target_ref,
        "resource_id": resource_id,
        "rule_id": rule_id,
        "description": description,
        "evidence_to_verify": evidence_to_verify or [],
        "evidence_context": {
            "target_ref": target_ref,
            "resource_id": resource_id,
            "rule_id": rule_id,
            "axes_concerned": ["G"],
            "treat_as_unverified_not_false": True,
        },
        "missing_information": [],
        "verification_route": ROUTE_RAG,
        "alert_status": "PENDING_RAG",
        "recommended_action": "VERIFY_EVIDENCE_WITH_RAG",
        "verification_required": True,
        "human_review_required": False,
    }


class TestAgent4RagVerifier(unittest.TestCase):
    """Couvre les 10 exigences de test du module RAG ainsi que l'intégration Agent 4."""

    def setUp(self) -> None:
        self.kb = _build_reference_kb()

    def test_1_claim_supported_by_official_documentation_is_confirmed(self) -> None:
        """Test 1 : Une affirmation correctement soutenue par la documentation -> CONFIRMED."""
        claim = (
            "La rotation automatique des clés KMS gérées par le client renouvelle le "
            "matériel cryptographique chaque année tout en conservant le même KeyId."
        )
        alert = _make_rag_alert(
            evidence_to_verify=[{"axis": "G", "evidence": claim}],
        )

        result = verify_alert_with_rag(alert, self.kb)

        self.assertFalse(result["skipped"])
        self.assertEqual(result["verdict"], VERDICT_CONFIRMED)
        self.assertEqual(len(result["confirmed_claims"]), 1)
        self.assertEqual(result["refuted_claims"], [])
        self.assertEqual(result["unverifiable_claims"], [])
        self.assertEqual(result["confirmed_claims"][0]["claim"], claim)
        self.assertIn("aws-kms-rot-001", [s["doc_id"] for s in result["sources_used"]])

    def test_2_claim_contradicted_by_official_documentation_is_refuted(self) -> None:
        """Test 2 : Une affirmation contredite par une documentation officielle -> REFUTED."""
        wrong_claim = (
            "Activer BlockPublicAcls supprime et ignore toutes les ACL publiques existantes "
            "sur un compartiment S3 sans activer IgnorePublicAcls."
        )
        alert = _make_rag_alert(
            alert_type=ALERT_CONTRADICTION,
            target_ref="finding:202",
            resource_id="arn:aws:s3:::sample-bucket",
            rule_id="prowler-aws-s3_bucket_public_access",
            description=wrong_claim,
        )

        def mock_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "REFUTED",
                        "explanation": (
                            "La documentation AWS S3 précise que BlockPublicAcls ne supprime pas "
                            "et n'ignore pas les ACL publiques existantes ; IgnorePublicAcls est requis."
                        ),
                        "supporting_doc_ids": ["aws-s3-pab-001"],
                    }
                ]
            }

        # Vérifie que le comparateur déterministe reste conservateur (INCONCLUSIVE) sur
        # une phrase complexe multi-clauses, tandis que le vérificateur sémantique LLM
        # produit REFUTED avec citation traçable.
        det_result = verify_alert_with_rag(alert, self.kb)
        self.assertEqual(det_result["verdict"], VERDICT_INCONCLUSIVE)

        llm_result = verify_alert_with_rag(alert, self.kb, llm_verifier=mock_llm)
        self.assertEqual(llm_result["verdict"], VERDICT_REFUTED)
        self.assertEqual(len(llm_result["refuted_claims"]), 1)
        self.assertEqual(llm_result["confirmed_claims"], [])
        self.assertEqual(llm_result["sources_used"][0]["doc_id"], "aws-s3-pab-001")

    def test_3_claim_without_relevant_documentation_is_inconclusive(self) -> None:
        """Test 3 : Une affirmation sans documentation pertinente -> INCONCLUSIVE (jamais présumée fausse)."""
        unknown_claim = (
            "AWS Macie exécute une classification automatique par expression régulière "
            "sur les archives Parquet compressées en Zstandard."
        )
        alert = _make_rag_alert(
            target_ref="finding:203",
            resource_id="arn:aws:macie2:eu-west-1:123456789012:job/1",
            rule_id="prowler-aws-macie_enabled",
            evidence_to_verify=[{"axis": "E", "evidence": unknown_claim}],
        )

        result = verify_alert_with_rag(alert, self.kb)

        self.assertEqual(result["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(result["confirmed_claims"], [])
        self.assertEqual(result["refuted_claims"], [])
        self.assertEqual(len(result["unverifiable_claims"]), 1)
        self.assertEqual(result["sources_used"], [])

    def test_4_multiple_claims_with_different_conclusions(self) -> None:
        """Test 4 : Plusieurs affirmations avec des conclusions différentes (CONFIRMED, REFUTED, INCONCLUSIVE)."""
        c_confirmed = (
            "La rotation automatique des clés KMS renouvelle le matériel cryptographique "
            "chaque année en conservant le même KeyId."
        )
        c_refuted = (
            "Le contrôle Prowler iam_password_policy_minimum_length_14 vérifie l'activation du MFA."
        )
        c_unknown = (
            "AWS Shield Advanced atténue automatiquement les requêtes HTTP/3 QUIC malformées."
        )

        alert = _make_rag_alert(
            target_ref="finding:204",
            evidence_to_verify=[
                {"axis": "G", "evidence": c_confirmed},
                {"axis": "E", "evidence": c_refuted},
                {"axis": "I", "evidence": c_unknown},
            ],
        )

        def mock_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "CONFIRMED",
                        "explanation": "Confirmé par la documentation officielle AWS KMS.",
                        "supporting_doc_ids": ["aws-kms-rot-001"],
                    },
                    {
                        "claim_id": "claim_2",
                        "verdict": "REFUTED",
                        "explanation": "Contredit par la définition Prowler du check password policy.",
                        "supporting_doc_ids": ["prowler-iam-pwd-14"],
                    },
                    {
                        "claim_id": "claim_3",
                        "verdict": "INCONCLUSIVE",
                        "explanation": "Aucune documentation Shield dans la base.",
                        "supporting_doc_ids": [],
                    },
                ]
            }

        result = verify_alert_with_rag(alert, self.kb, llm_verifier=mock_llm)

        self.assertEqual(len(result["confirmed_claims"]), 1)
        self.assertEqual(len(result["refuted_claims"]), 1)
        self.assertEqual(len(result["unverifiable_claims"]), 1)
        # Dès que les verdicts sont mixtes ou qu'au moins une affirmation reste
        # INCONCLUSIVE, le verdict global doit rester INCONCLUSIVE tout en conservant
        # les verdicts individuels.
        self.assertEqual(result["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(
            {s["doc_id"] for s in result["sources_used"]},
            {"aws-kms-rot-001", "prowler-iam-pwd-14"},
        )

    def test_5_contradictory_sources_produce_inconclusive_verdict(self) -> None:
        """Test 5 : Des sources documentaires contradictoires maintiennent le verdict à INCONCLUSIVE."""
        conflicting_kb = KnowledgeBase(
            [
                DocumentChunk(
                    doc_id="doc-lambda-a",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="Lambda VPC cold start — Note A",
                    service="lambda",
                    reference="aws://lambda/note-a",
                    content=(
                        "L'attachement d'une fonction AWS Lambda à un VPC ajoute une latence de "
                        "création d'interface réseau ENI lors du démarrage à froid."
                    ),
                ),
                DocumentChunk(
                    doc_id="doc-lambda-b",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="Lambda Hyperplane ENI — Note B",
                    service="lambda",
                    reference="aws://lambda/note-b",
                    content=(
                        "Avec AWS Hyperplane, l'attachement d'une fonction AWS Lambda à un VPC "
                        "n'ajoute pas de latence de création d'interface réseau ENI lors du démarrage à froid."
                    ),
                ),
            ]
        )

        claim = (
            "L'attachement d'une fonction AWS Lambda à un VPC ajoute une latence de création "
            "d'interface réseau ENI lors du démarrage à froid."
        )
        alert = _make_rag_alert(
            target_ref="finding:205",
            resource_id="arn:aws:lambda:eu-west-1:123456789012:function:api",
            rule_id="prowler-aws-lambda_function_inside_vpc",
            evidence_to_verify=[{"axis": "I", "evidence": claim}],
        )

        result = verify_alert_with_rag(alert, conflicting_kb)

        self.assertEqual(result["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(result["confirmed_claims"], [])
        self.assertEqual(result["refuted_claims"], [])
        self.assertEqual(len(result["unverifiable_claims"]), 1)
        self.assertTrue(
            any("contradictoires" in lim.lower() for lim in result["verification_limits"])
        )

    def test_6_irrelevant_source_cannot_justify_a_conclusion(self) -> None:
        """Test 6 : Une source non pertinente (même service/rule_id ou NVD hors CVE) ne justifie aucune conclusion."""
        # Même si le LLM simulé tente de citer un doc_id hors sujet non retenu par la recherche,
        # le garde-fou rejette la référence invalide et ramène le verdict à INCONCLUSIVE.
        unrelated_claim = (
            "La réplication inter-région S3 chiffre automatiquement les métadonnées des tags objet."
        )
        alert = _make_rag_alert(
            target_ref="finding:206",
            resource_id="arn:aws:s3:::archive",
            rule_id="prowler-aws-s3_bucket_public_access",
            evidence_to_verify=[{"axis": "E", "evidence": unrelated_claim}],
        )

        # Vérifie aussi que NIST/NVD n'est jamais remonté sur une requête non liée à une vulnérabilité
        matches = self.kb.search(unrelated_claim, rule_id="prowler-aws-s3_bucket_public_access", service="s3")
        self.assertEqual(matches, [])

        def hallucinating_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "CONFIRMED",
                        "explanation": "Confirmé par une source non pertinente citée à tort.",
                        "supporting_doc_ids": ["aws-s3-pab-001", "nvd-cve-2024-21626"],
                    }
                ]
            }

        result = verify_alert_with_rag(alert, self.kb, llm_verifier=hallucinating_llm)
        self.assertEqual(result["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(result["confirmed_claims"], [])
        self.assertEqual(result["sources_used"], [])

    def test_7_insufficient_information_alert_is_never_processed_by_rag(self) -> None:
        """Test 7 : Une alerte INSUFFICIENT_INFORMATION n'est jamais traitée par le RAG."""
        agent3_output = {
            "run_id": "run-rag-007",
            "status": "COMPLETED",
            "assessments": [
                {
                    "target_ref": "finding:207",
                    "factors": {
                        "resource_id": "corp-logs-bucket",
                        "rule_id": "prowler-aws-s3_bucket_public_access",
                        "llm_proposal": {
                            "uncertainties": [
                                "Données Boto3 absentes pour le bucket S3 corp-logs-bucket : public_access_block manquant."
                            ]
                        },
                    },
                }
            ],
            "service_statuses": {"s3": {"status": "COMPLETED"}},
        }

        detected = detect_alerts(agent3_output)
        self.assertEqual(len(detected), 1)
        insuff_alert = detected[0]["alerts"][0]
        self.assertEqual(insuff_alert["alert_type"], ALERT_INSUFFICIENT_INFORMATION)
        self.assertEqual(insuff_alert["verification_route"], ROUTE_AGENT1_COLLECTION)

        # Appel direct à verify_alert_with_rag -> explicitement ignoré (skipped=True)
        direct_rag = verify_alert_with_rag(insuff_alert, self.kb)
        self.assertTrue(direct_rag["skipped"])
        self.assertEqual(direct_rag["sources_used"], [])

        # Intégration via verify_agent4_alerts -> l'alerte Agent 1 et sa collection_request restent intactes
        llm_called = False

        def forbidden_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal llm_called
            llm_called = True
            return {}

        updated = verify_agent4_alerts(detected, self.kb, llm_verifier=forbidden_llm)
        self.assertFalse(llm_called)
        preserved_alert = updated[0]["alerts"][0]
        self.assertNotIn("rag_verification", preserved_alert)
        self.assertEqual(preserved_alert["verification_route"], ROUTE_AGENT1_COLLECTION)
        self.assertEqual(preserved_alert["alert_status"], ALERT_STATUS_PENDING_COLLECTION)
        self.assertIsNotNone(preserved_alert["collection_request"])
        self.assertEqual(updated[0]["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)

    def test_8_references_and_excerpts_are_preserved_and_cis_not_confused_with_aws_mandate(self) -> None:
        """Test 8 : Conservation traçable des références/extraits + distinction CIS vs obligation AWS."""
        # Partie A : Vérification complète des métadonnées et extraits dans sources_used
        control_alert = _make_rag_alert(
            alert_type=ALERT_CONTROL_MISINTERPRETATION,
            target_ref="finding:208",
            resource_id="account-password-policy",
            rule_id="prowler-aws-iam_password_policy_minimum_length_14",
            description=(
                "Le contrôle Prowler iam_password_policy_minimum_length_14 vérifie que la "
                "politique de mot de passe IAM exige une longueur minimale d'au moins 14 caractères."
            ),
            evidence_to_verify=[
                {
                    "control_id": "prowler-aws-iam_password_policy_minimum_length_14",
                    "control_name": "iam_password_policy_minimum_length_14",
                    "reported_mismatch": (
                        "Le contrôle Prowler iam_password_policy_minimum_length_14 vérifie que la "
                        "politique de mot de passe IAM du compte exige une longueur minimale d'au moins 14 caractères."
                    ),
                }
            ],
        )

        res = verify_alert_with_rag(control_alert, self.kb)
        self.assertEqual(res["verdict"], VERDICT_CONFIRMED)
        self.assertGreaterEqual(len(res["sources_used"]), 1)

        prowler_src = next(s for s in res["sources_used"] if s["doc_id"] == "prowler-iam-pwd-14")
        self.assertEqual(prowler_src["source_type"], SOURCE_PROWLER_CONTROL)
        self.assertEqual(
            prowler_src["reference"],
            "prowler://checks/aws/iam_password_policy_minimum_length_14",
        )
        self.assertEqual(prowler_src["section"], "Check Definition & Compliance Criteria")
        self.assertIn("MinimumPasswordLength >= 14", prowler_src["excerpt"])
        self.assertIsInstance(prowler_src["relevance_score"], float)

        # Partie B : Une recommandation CIS ne peut pas confirmer à elle seule une prétendue obligation technique AWS
        cis_only_kb = KnowledgeBase([c for c in self.kb.chunks if c.source_type == SOURCE_CIS_BENCHMARK])
        mandate_claim = (
            "AWS impose techniquement dans IAM une longueur minimale obligatoire de 14 caractères "
            "pour toute politique de mot de passe."
        )
        cis_alert = _make_rag_alert(
            target_ref="finding:208b",
            rule_id="prowler-aws-iam_password_policy_minimum_length_14",
            evidence_to_verify=[{"axis": "G", "evidence": mandate_claim}],
        )

        def overconfident_cis_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "CONFIRMED",
                        "explanation": "Le benchmark CIS mentionne 14 caractères.",
                        "supporting_doc_ids": ["cis-aws-iam-1.8"],
                    }
                ]
            }

        cis_res = verify_alert_with_rag(cis_alert, cis_only_kb, llm_verifier=overconfident_cis_llm)
        self.assertEqual(cis_res["verdict"], VERDICT_INCONCLUSIVE)
        self.assertTrue(
            any("CIS Benchmark" in lim for lim in cis_res["verification_limits"])
        )

    def test_9_malformed_or_incomplete_llm_response_falls_back_to_inconclusive(self) -> None:
        """Test 9 : Une réponse LLM malformée, incomplète ou en exception produit INCONCLUSIVE sans crash."""
        claim = (
            "La rotation automatique des clés KMS gérées par le client renouvelle le "
            "matériel cryptographique chaque année."
        )
        alert = _make_rag_alert(
            target_ref="finding:209",
            evidence_to_verify=[{"axis": "G", "evidence": claim}],
        )

        malformed_callbacks = [
            lambda _p: "ceci n'est pas du JSON {{{",
            lambda _p: json.dumps({"unexpected_key": []}),
            lambda _p: {"claim_evaluations": [{"claim_id": "claim_1", "verdict": "UNKNOWN_VERDICT"}]},
            lambda _p: {"claim_evaluations": [{"claim_id": "claim_1", "verdict": "CONFIRMED"}]},  # sans explanation
            lambda _p: (_ for _ in ()).throw(RuntimeError("Timeout API simulé")),
        ]

        for bad_llm in malformed_callbacks:
            res = verify_alert_with_rag(alert, self.kb, llm_verifier=bad_llm)
            self.assertEqual(res["verdict"], VERDICT_INCONCLUSIVE)
            self.assertEqual(res["confirmed_claims"], [])
            self.assertEqual(res["refuted_claims"], [])
            self.assertEqual(len(res["unverifiable_claims"]), 1)

    def test_10_cannot_conclude_on_real_aws_account_state_from_documentation_alone(self) -> None:
        """Test 10 : Impossibilité de conclure sur l'état réel AWS à partir de la seule documentation + préservation Agent 1 / revue humaine."""
        live_state_claim = (
            "Le bucket corp-audit-logs-prod a actuellement BlockPublicAcls=True dans le snapshot "
            "Boto3 sur notre compte AWS."
        )
        alert = _make_rag_alert(
            alert_type=ALERT_CONTRADICTION,
            target_ref="finding:210",
            resource_id="arn:aws:s3:::corp-audit-logs-prod",
            rule_id="prowler-aws-s3_bucket_public_access",
            description=live_state_claim,
        )

        # Même si un LLM simulé tentait à tort de confirmer l'état du bucket à partir de la doc S3,
        # le garde-fou architectural bloque toute conclusion sur l'infrastructure réelle.
        def faulty_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "CONFIRMED",
                        "explanation": "La doc S3 parle de BlockPublicAcls.",
                        "supporting_doc_ids": ["aws-s3-pab-001"],
                    }
                ]
            }

        res = verify_alert_with_rag(alert, self.kb, llm_verifier=faulty_llm)
        self.assertEqual(res["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(res["confirmed_claims"], [])
        self.assertEqual(len(res["unverifiable_claims"]), 1)
        self.assertTrue(
            any("état réel" in lim.lower() for lim in res["verification_limits"])
        )

        # Vérifie de plus qu'une conclusion RAG CONFIRMED sur une première alerte
        # ne supprime JAMAIS une collecte Agent 1 ou une revue humaine présente sur le même assessment.
        mixed_agent3 = {
            "run_id": "run-mixed-210",
            "status": "COMPLETED",
            "assessments": [
                {
                    "target_ref": "finding:211",
                    "factors": {
                        "resource_id": "arn:aws:kms:eu-west-1:123456789012:key/ab12-cd34",
                        "rule_id": "prowler-aws-kms_cmk_rotation_enabled",
                        "validation_notes": [
                            "Certaines preuves de G ne sont pas retrouvées dans le contexte."
                        ],
                        "llm_proposal": {
                            "G": {
                                "score": 3,
                                "justification": "Rotation KMS.",
                                "evidences": [
                                    "La rotation automatique des clés KMS gérées par le client renouvelle le matériel cryptographique chaque année tout en conservant le même KeyId."
                                ],
                            },
                            "uncertainties": [
                                "Données Boto3 manquantes sur la rotation de la clé KMS."
                            ],
                        },
                    },
                }
            ],
            # Pas de service_statuses fourni -> la seconde alerte exige une revue humaine (HUMAN_REVIEW)
        }

        detected_mixed = detect_alerts(mixed_agent3)
        self.assertEqual(len(detected_mixed[0]["alerts"]), 2)

        verified_mixed = verify_agent4_alerts(detected_mixed, self.kb)
        alerts_after = verified_mixed[0]["alerts"]

        rag_alert_after = next(a for a in alerts_after if a["verification_route"] == ROUTE_RAG)
        human_alert_after = next(a for a in alerts_after if a["verification_route"] == ROUTE_HUMAN_REVIEW)

        self.assertEqual(rag_alert_after["alert_status"], ALERT_STATUS_RAG_CONFIRMED)
        # Malgré la confirmation documentaire RAG, la revue humaine sur la donnée Boto3 absente est préservée !
        self.assertEqual(human_alert_after["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
        self.assertTrue(human_alert_after["human_review_required"])
        self.assertEqual(verified_mixed[0]["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(verified_mixed[0]["requires_human_review"])

    def test_11_rag_refuted_keeps_verification_and_human_review_required(self) -> None:
        """Cohérence RAG_REFUTED : l'alerte reste non résolue (verification + human review requises)."""
        wrong_claim = (
            "Activer BlockPublicAcls supprime et ignore toutes les ACL publiques existantes "
            "sur un compartiment S3 sans activer IgnorePublicAcls."
        )
        assessment = {
            "target_ref": "finding:301",
            "resource_id": "arn:aws:s3:::sample-bucket",
            "rule_id": "prowler-aws-s3_bucket_public_access",
            "assessment_status": ASSESSMENT_STATUS_PENDING_VERIFICATION,
            "requires_human_review": False,
            "alerts": [
                _make_rag_alert(
                    alert_type=ALERT_CONTRADICTION,
                    target_ref="finding:301",
                    resource_id="arn:aws:s3:::sample-bucket",
                    rule_id="prowler-aws-s3_bucket_public_access",
                    description=wrong_claim,
                )
            ],
        }

        def refuting_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "REFUTED",
                        "explanation": "Contredit directement par la documentation officielle AWS S3.",
                        "supporting_doc_ids": ["aws-s3-pab-001"],
                    }
                ]
            }

        updated = verify_agent4_alerts([assessment], self.kb, llm_verifier=refuting_llm)
        alert_after = updated[0]["alerts"][0]

        self.assertEqual(alert_after["alert_status"], ALERT_STATUS_RAG_REFUTED)
        self.assertTrue(alert_after["verification_required"])
        self.assertTrue(alert_after["human_review_required"])
        self.assertEqual(updated[0]["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(updated[0]["requires_human_review"])

    def test_12_mixed_aggregation_always_inconclusive(self) -> None:
        """Agrégation prudente : tout mélange ou présence d'INCONCLUSIVE -> verdict global INCONCLUSIVE."""
        c1 = "La rotation automatique des clés KMS renouvelle le matériel cryptographique chaque année."
        c2 = "Le contrôle Prowler iam_password_policy_minimum_length_14 vérifie l'activation du MFA."
        alert = _make_rag_alert(
            target_ref="finding:302",
            evidence_to_verify=[
                {"axis": "G", "evidence": c1},
                {"axis": "E", "evidence": c2},
            ],
        )

        combinations = [
            ("CONFIRMED", "aws-kms-rot-001", "REFUTED", "prowler-iam-pwd-14"),
            ("REFUTED", "aws-kms-rot-001", "INCONCLUSIVE", None),
            ("CONFIRMED", "aws-kms-rot-001", "INCONCLUSIVE", None),
        ]
        for v1, d1, v2, d2 in combinations:
            def _make_llm(verdict1: str, doc1: str, verdict2: str, doc2: str | None):
                def _cb(_p: Dict[str, Any]) -> Dict[str, Any]:
                    return {
                        "claim_evaluations": [
                            {
                                "claim_id": "claim_1",
                                "verdict": verdict1,
                                "explanation": "Eval 1.",
                                "supporting_doc_ids": [doc1] if doc1 else [],
                            },
                            {
                                "claim_id": "claim_2",
                                "verdict": verdict2,
                                "explanation": "Eval 2.",
                                "supporting_doc_ids": [doc2] if doc2 else [],
                            },
                        ]
                    }
                return _cb

            res = verify_alert_with_rag(alert, self.kb, llm_verifier=_make_llm(v1, d1, v2, d2))
            self.assertEqual(res["verdict"], VERDICT_INCONCLUSIVE)
            self.assertEqual(len(res["claim_evaluations"]), 2)
            self.assertEqual(
                [e["verdict"] for e in res["claim_evaluations"]],
                [v1, v2],
            )

    def test_13_live_aws_state_fr_en_variants_block_before_search_and_llm(self) -> None:
        """Garde-fou état réel AWS FR/EN : bloque AVANT recherche documentaire et AVANT appel LLM."""
        live_claims = [
            "Le bucket est public.",
            "The bucket is public.",
            "Notre instance est exposée sur Internet.",
            "Le bucket de production est chiffré.",
            "Le rôle dispose des droits administrateur.",
            "La politique de mot de passe IAM n'expire pas les mots de passe.",
            "The password policy does not require lowercase letters.",
            "L'accès public est activé.",
            "Encryption is currently disabled.",
            "Le bucket 'audit-archive' autorise l'accès public.",
        ]

        search_called = False
        llm_called = False
        original_search = self.kb.search

        def spying_search(*args: Any, **kwargs: Any) -> Any:
            nonlocal search_called
            search_called = True
            return original_search(*args, **kwargs)

        def forbidden_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal llm_called
            llm_called = True
            return {}

        self.kb.search = spying_search  # type: ignore[method-assign]
        try:
            for idx, live_claim in enumerate(live_claims):
                alert = _make_rag_alert(
                    alert_type=ALERT_CONTRADICTION,
                    target_ref=f"finding:31{idx}",
                    description=live_claim,
                )
                res = verify_alert_with_rag(alert, self.kb, llm_verifier=forbidden_llm)
                self.assertEqual(res["verdict"], VERDICT_INCONCLUSIVE, msg=f"Échec sur : {live_claim}")
                self.assertEqual(res["confirmed_claims"], [])
                self.assertEqual(res["refuted_claims"], [])
                self.assertEqual(len(res["unverifiable_claims"]), 1)
                self.assertFalse(search_called, msg=f"search() ne doit pas être appelé pour : {live_claim}")
                self.assertFalse(llm_called, msg=f"llm_verifier ne doit pas être appelé pour : {live_claim}")
        finally:
            self.kb.search = original_search  # type: ignore[method-assign]

    def test_14_conservative_deterministic_comparator_avoids_false_refutations(self) -> None:
        """Comparateur déterministe conservateur : n'importe, nuances et conflits intra-chunk -> INCONCLUSIVE."""
        kb = KnowledgeBase(
            [
                DocumentChunk(
                    doc_id="doc-intra-conflict",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="Lambda VPC note mixte",
                    service="lambda",
                    reference="aws://lambda/mixed",
                    content=(
                        "L'attachement d'une fonction AWS Lambda à un VPC ajoute une latence de "
                        "création d'interface réseau ENI lors du démarrage à froid. "
                        "L'attachement d'une fonction AWS Lambda à un VPC n'ajoute pas de latence "
                        "de création d'interface réseau ENI lors du démarrage à froid."
                    ),
                ),
                DocumentChunk(
                    doc_id="doc-nuance",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="IAM condition",
                    service="iam",
                    reference="aws://iam/nimporte",
                    content=(
                        "Une politique IAM autorise n'importe quelle action uniquement si "
                        "le paramètre Action contient le caractère générique étoile."
                    ),
                ),
            ]
        )

        # Conflit intra-document -> INCONCLUSIVE (et non REFUTED)
        a_intra = _make_rag_alert(
            target_ref="finding:340",
            resource_id="arn:aws:lambda:eu-west-1:123456789012:function:fn",
            rule_id="prowler-aws-lambda_function_inside_vpc",
            evidence_to_verify=[
                {
                    "axis": "I",
                    "evidence": (
                        "L'attachement d'une fonction AWS Lambda à un VPC ajoute une latence de "
                        "création d'interface réseau ENI lors du démarrage à froid."
                    ),
                }
            ],
        )
        res_intra = verify_alert_with_rag(a_intra, kb)
        self.assertEqual(res_intra["verdict"], VERDICT_INCONCLUSIVE)

        # Phrase contenant "n'importe" et "uniquement si" -> INCONCLUSIVE
        a_nimporte = _make_rag_alert(
            target_ref="finding:341",
            resource_id="account-iam",
            rule_id="prowler-aws-iam_policy_check",
            evidence_to_verify=[
                {
                    "axis": "G",
                    "evidence": "Une politique IAM autorise une action lorsque le paramètre Action contient étoile.",
                }
            ],
        )
        res_nimporte = verify_alert_with_rag(a_nimporte, kb)
        self.assertEqual(res_nimporte["verdict"], VERDICT_INCONCLUSIVE)

    def test_15_source_authority_distinguishes_aws_cis_and_prowler(self) -> None:
        """Distinction autorité AWS / CIS / Prowler : ni CIS ni Prowler (même combinés) ne prouvent une obligation AWS."""
        non_aws_kb = KnowledgeBase(
            [c for c in self.kb.chunks if c.source_type in {SOURCE_CIS_BENCHMARK, SOURCE_PROWLER_CONTROL}]
        )
        mandate_claims = [
            "AWS requiert techniquement une longueur minimale de 14 caractères pour les mots de passe IAM.",
            "AWS requires a minimum password length of 14 characters in IAM.",
        ]
        for idx, claim_text in enumerate(mandate_claims):
            alert = _make_rag_alert(
                target_ref=f"finding:35{idx}",
                rule_id="prowler-aws-iam_password_policy_minimum_length_14",
                evidence_to_verify=[{"axis": "G", "evidence": claim_text}],
            )
            for attempted_verdict in (VERDICT_CONFIRMED, VERDICT_REFUTED):
                def _llm(_p: Dict[str, Any], v: str = attempted_verdict) -> Dict[str, Any]:
                    return {
                        "claim_evaluations": [
                            {
                                "claim_id": "claim_1",
                                "verdict": v,
                                "explanation": "Conclusion basée sur CIS et Prowler uniquement.",
                                "supporting_doc_ids": ["cis-aws-iam-1.8", "prowler-iam-pwd-14"],
                            }
                        ]
                    }

                res = verify_alert_with_rag(alert, non_aws_kb, llm_verifier=_llm)
                self.assertEqual(res["verdict"], VERDICT_INCONCLUSIVE)
                self.assertTrue(
                    any("TECHNICAL_BEHAVIOR" in lim for lim in res["verification_limits"])
                )
                for src in res["sources_used"]:
                    self.assertIn(src["authority_level"], {"BEST_PRACTICE", "CONTROL_DEFINITION"})

        # Avec une source AWS_OFFICIAL, authority_level=TECHNICAL_BEHAVIOR est bien exposé
        aws_doc = DocumentChunk(
            doc_id="aws-iam-pwd-limits",
            source_type=SOURCE_AWS_OFFICIAL,
            title="AWS IAM Password Policy Limits",
            service="iam",
            rule_id="iam_password_policy_minimum_length_14",
            reference="https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccountPasswordPolicy.html",
            content="AWS IAM autorise techniquement MinimumPasswordLength entre 6 et 128 caractères.",
        )
        aws_kb = KnowledgeBase([aws_doc])
        alert_aws = _make_rag_alert(
            target_ref="finding:359",
            rule_id="prowler-aws-iam_password_policy_minimum_length_14",
            evidence_to_verify=[{"axis": "G", "evidence": mandate_claims[0]}],
        )

        def aws_refute_llm(_p: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "REFUTED",
                        "explanation": "La documentation API officielle AWS IAM indique une plage de 6 à 128.",
                        "supporting_doc_ids": ["aws-iam-pwd-limits"],
                    }
                ]
            }

        res_aws = verify_alert_with_rag(alert_aws, aws_kb, llm_verifier=aws_refute_llm)
        self.assertEqual(res_aws["verdict"], VERDICT_REFUTED)
        self.assertEqual(res_aws["sources_used"][0]["authority_level"], "TECHNICAL_BEHAVIOR")

    def test_16_strict_llm_response_validation(self) -> None:
        """Validation LLM stricte : doublon claim_id, conflicting_sources non bool, supporting_doc_ids invalide, doc_id halluciné tracé."""
        claim = (
            "La rotation automatique des clés KMS gérées par le client renouvelle le "
            "matériel cryptographique chaque année tout en conservant le même KeyId."
        )
        alert = _make_rag_alert(
            target_ref="finding:360",
            evidence_to_verify=[{"axis": "G", "evidence": claim}],
        )

        # 1. claim_id dupliqué -> INCONCLUSIVE + avertissement
        dup_llm = lambda _p: {
            "claim_evaluations": [
                {
                    "claim_id": "claim_1",
                    "verdict": "CONFIRMED",
                    "explanation": "Première entrée.",
                    "supporting_doc_ids": ["aws-kms-rot-001"],
                },
                {
                    "claim_id": "claim_1",
                    "verdict": "REFUTED",
                    "explanation": "Seconde entrée contradictoire.",
                    "supporting_doc_ids": ["aws-kms-rot-001"],
                },
            ]
        }
        res_dup = verify_alert_with_rag(alert, self.kb, llm_verifier=dup_llm)
        self.assertEqual(res_dup["verdict"], VERDICT_INCONCLUSIVE)
        self.assertTrue(any("dupliqué" in lim.lower() for lim in res_dup["verification_limits"]))

        # 2. conflicting_sources = "false" (chaîne au lieu de bool) -> INCONCLUSIVE + avertissement
        str_bool_llm = lambda _p: {
            "claim_evaluations": [
                {
                    "claim_id": "claim_1",
                    "verdict": "CONFIRMED",
                    "explanation": "Confirme.",
                    "supporting_doc_ids": ["aws-kms-rot-001"],
                    "conflicting_sources": "false",
                }
            ]
        }
        res_str_bool = verify_alert_with_rag(alert, self.kb, llm_verifier=str_bool_llm)
        self.assertEqual(res_str_bool["verdict"], VERDICT_INCONCLUSIVE)
        self.assertTrue(
            any("conflicting_sources" in lim for lim in res_str_bool["verification_limits"])
        )

        # 3. supporting_doc_ids = "aws-kms-rot-001" (str au lieu de list) -> INCONCLUSIVE + avertissement
        bad_docs_llm = lambda _p: {
            "claim_evaluations": [
                {
                    "claim_id": "claim_1",
                    "verdict": "CONFIRMED",
                    "explanation": "Confirme.",
                    "supporting_doc_ids": "aws-kms-rot-001",
                }
            ]
        }
        res_bad_docs = verify_alert_with_rag(alert, self.kb, llm_verifier=bad_docs_llm)
        self.assertEqual(res_bad_docs["verdict"], VERDICT_INCONCLUSIVE)
        self.assertTrue(
            any("supporting_doc_ids" in lim for lim in res_bad_docs["verification_limits"])
        )

        # 4. Mélange doc_id valide + doc_id halluciné -> doc halluciné écarté ET tracé dans verification_limits
        mixed_docs_llm = lambda _p: {
            "claim_evaluations": [
                {
                    "claim_id": "claim_1",
                    "verdict": "CONFIRMED",
                    "explanation": "Confirmé par KMS.",
                    "supporting_doc_ids": ["aws-kms-rot-001", "doc-invente-999"],
                }
            ]
        }
        res_mixed = verify_alert_with_rag(alert, self.kb, llm_verifier=mixed_docs_llm)
        self.assertEqual(res_mixed["verdict"], VERDICT_CONFIRMED)
        self.assertEqual([s["doc_id"] for s in res_mixed["sources_used"]], ["aws-kms-rot-001"])
        self.assertTrue(
            any("doc-invente-999" in lim for lim in res_mixed["verification_limits"])
        )


    def test_17_control_misinterpretation_polarity_refutes_wrong_llm_hypothesis_instead_of_validating(self) -> None:
        """Étape 3 (Points 1 & 2) : Une mauvaise interprétation signalée dans reported_mismatch est REFUTED (jamais VALIDATED)."""
        # Pipeline complet Détecteur -> RAG sur le cas classique :
        # "Le LLM interprète le contrôle comme une vérification MFA alors que la définition Prowler porte sur la longueur minimale..."
        agent3_payload = {
            "run_id": "run-step3-polarity",
            "status": "COMPLETED",
            "assessments": [
                {
                    "target_type": "FINDING",
                    "target_ref": "finding:370",
                    "factors": {
                        "resource_id": "account-password-policy",
                        "rule_id": "prowler-aws-iam_password_policy_minimum_length_14",
                        "control_context": {
                            "check_id": "iam_password_policy_minimum_length_14",
                            "description": "Ensure IAM password policy requires minimum length of 14 or greater.",
                        },
                        "control_misinterpretations": [
                            "Le LLM interprète le contrôle comme une vérification de l'activation du MFA alors que la définition Prowler porte sur la longueur minimale du mot de passe IAM."
                        ],
                        "llm_proposal": {
                            "global_summary": "Le contrôle échoue car le MFA n'est pas activé."
                        },
                    },
                }
            ],
        }

        detected = detect_alerts(agent3_payload)
        self.assertEqual(len(detected), 1)
        self.assertEqual(len(detected[0]["alerts"]), 1)

        # Le détecteur et l'extracteur RAG soumettent l'hypothèse erronée du LLM ("...vérifie l'activation du MFA")
        # que la fiche Prowler prowler-iam-pwd-14 ("Ce contrôle ne vérifie pas l'activation du MFA.") réfute directement !
        verified = verify_agent4_alerts(detected, self.kb)
        res_after = verified[0]
        alert_after = res_after["alerts"][0]

        self.assertEqual(alert_after["rag_verification"]["verdict"], VERDICT_REFUTED)
        self.assertEqual(alert_after["alert_status"], ALERT_STATUS_RAG_REFUTED)
        # L'évaluation erronée ne doit JAMAIS ressortir VALIDATED
        self.assertEqual(res_after["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(res_after["requires_human_review"])

    def test_18_public_aws_managed_policy_documentation_claims_are_not_blocked_as_live_state(self) -> None:
        """Étape 3 (Point 3) : Les affirmations documentaires sur arn:aws:iam::aws:policy/... sont vérifiées par le RAG."""
        kb_with_admin_policy = KnowledgeBase(
            list(self.kb.chunks)
            + [
                DocumentChunk(
                    doc_id="aws-iam-admin-policy-doc",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="AWS Managed Policy: AdministratorAccess",
                    service="iam",
                    rule_id="iam_aws_attached_policy_no_administrative_privileges",
                    reference="https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html",
                    content=(
                        "La politique gérée par AWS arn:aws:iam::aws:policy/AdministratorAccess "
                        "accorde tous les privilèges administrateur ('*:*') sur tous les services et ressources AWS."
                    ),
                    tags=("iam", "administratoraccess", "aws-managed"),
                )
            ]
        )

        # 1. Affirmation documentaire légitime citant l'ARN public AWS-managed -> NON bloquée par _LIVE_AWS_STATE_PATTERNS
        public_policy_claim = (
            "La politique gérée par AWS arn:aws:iam::aws:policy/AdministratorAccess "
            "n'accorde pas tous les privilèges administrateur sur les services et ressources AWS."
        )
        alert_public = _make_rag_alert(
            alert_type=ALERT_CONTRADICTION,
            target_ref="finding:380",
            resource_id="arn:aws:iam::aws:policy/AdministratorAccess",
            rule_id="iam_aws_attached_policy_no_administrative_privileges",
            description=public_policy_claim,
        )

        def refuting_admin_llm(_payload: Dict[str, Any]) -> Dict[str, Any]:
            return {
                "claim_evaluations": [
                    {
                        "claim_id": "claim_1",
                        "verdict": "REFUTED",
                        "explanation": "La doc officielle AWS indique qu'AdministratorAccess accorde '*:*'.",
                        "supporting_doc_ids": ["aws-iam-admin-policy-doc"],
                    }
                ]
            }

        res_public = verify_alert_with_rag(
            alert_public, kb_with_admin_policy, llm_verifier=refuting_admin_llm
        )
        self.assertEqual(res_public["verdict"], VERDICT_REFUTED)
        self.assertEqual(res_public["sources_used"][0]["doc_id"], "aws-iam-admin-policy-doc")

        # 2. En revanche, une affirmation d'attachement réel sur le compte client reste bloquée en INCONCLUSIVE !
        live_attachment_claim = (
            "La politique arn:aws:iam::aws:policy/AdministratorAccess est attachée au rôle sur notre compte AWS."
        )
        alert_live = _make_rag_alert(
            alert_type=ALERT_CONTRADICTION,
            target_ref="finding:381",
            resource_id="arn:aws:iam::aws:policy/AdministratorAccess",
            rule_id="iam_aws_attached_policy_no_administrative_privileges",
            description=live_attachment_claim,
        )
        res_live = verify_alert_with_rag(
            alert_live, kb_with_admin_policy, llm_verifier=refuting_admin_llm
        )
        self.assertEqual(res_live["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(res_live["refuted_claims"], [])

    def test_19_short_context_metadata_like_severity_low_does_not_poison_valid_rag_verdict(self) -> None:
        """Étape 3 (Point 4) : Une métadonnée courte ('severity: LOW') ne fait pas échouer une preuve documentaire CONFIRMED."""
        valid_doc_claim = (
            "La rotation automatique des clés KMS gérées par le client renouvelle le "
            "matériel cryptographique chaque année tout en conservant le même KeyId."
        )
        # Cas mixte (comme finding:18 du run1) : une vraie affirmation documentaire + "severity: LOW"
        alert_with_meta = _make_rag_alert(
            target_ref="finding:390",
            evidence_to_verify=[
                {"axis": "G", "evidence": valid_doc_claim},
                {"axis": "G", "evidence": "severity: LOW"},
            ],
        )
        res_mixed = verify_alert_with_rag(alert_with_meta, self.kb)
        self.assertEqual(res_mixed["verdict"], VERDICT_CONFIRMED)
        self.assertEqual(len(res_mixed["confirmed_claims"]), 1)
        self.assertEqual(res_mixed["unverifiable_claims"], [])
        self.assertTrue(
            any("severity: LOW" in lim for lim in res_mixed["verification_limits"])
        )

        # Garde-fou : si l'alerte ne contient QUE "severity: LOW" sans aucune affirmation documentaire,
        # le verdict global reste prudemment INCONCLUSIVE.
        alert_only_meta = _make_rag_alert(
            target_ref="finding:391",
            evidence_to_verify=[{"axis": "G", "evidence": "severity: LOW"}],
        )
        res_only_meta = verify_alert_with_rag(alert_only_meta, self.kb)
        self.assertEqual(res_only_meta["verdict"], VERDICT_INCONCLUSIVE)
        self.assertEqual(len(res_only_meta["unverifiable_claims"]), 1)

    def test_20_pending_agent1_collection_keeps_pending_verification_after_rag_while_keeping_human_review_info(self) -> None:
        """Étape 3 (Point 5) : Après RAG, une collecte Agent 1 en attente garde PENDING_VERIFICATION sans perdre requires_human_review."""
        agent3_payload = {
            "run_id": "run-step3-agg",
            "status": "COMPLETED",
            "assessments": [
                {
                    "target_type": "FINDING",
                    "target_ref": "finding:400",
                    "factors": {
                        "resource_id": "arn:aws:ec2:eu-west-1:123456789012:volume/vol-099988887777",
                        "rule_id": "prowler-aws-ec2_ebs_volume_encryption",
                        "validation_notes": [
                            "Certaines preuves de G ne sont pas retrouvées dans le contexte."
                        ],
                        "llm_proposal": {
                            "G": {
                                "score": 3,
                                "justification": "Test.",
                                "evidences": [
                                    # Preuve sans documentation correspondante -> RAG_INCONCLUSIVE (human_review_required=True)
                                    "AWS Macie chiffre automatiquement les volumes EBS orphelins via Zstandard."
                                ],
                            },
                            "uncertainties": [
                                # Collecte Agent 1 possible sur EC2 -> PENDING_COLLECTION
                                "Exposition réseau inconnue en l'absence des règles de Security Group EC2.",
                                # Permission KMS non confirmée -> HUMAN_REVIEW_REQUIRED
                                "Données Boto3 manquantes sur la clé de chiffrement KMS associée.",
                            ],
                        },
                    },
                }
            ],
            "service_statuses": {"ec2": {"status": "COMPLETED"}},
        }

        detected = detect_alerts(agent3_payload)
        self.assertEqual(detected[0]["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertTrue(detected[0]["requires_human_review"])

        verified = verify_agent4_alerts(detected, self.kb)
        res_after = verified[0]

        # La collecte EC2 est toujours en attente -> le statut global reste PENDING_VERIFICATION
        self.assertEqual(res_after["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        # Toutes les alertes nécessitant une revue humaine et leurs raisons sont intégralement préservées
        self.assertTrue(res_after["requires_human_review"])
        self.assertIn("inconclusive_reason", res_after)
        self.assertIn("kms", res_after["inconclusive_reason"])

        rag_alert = next(a for a in res_after["alerts"] if a["verification_route"] == ROUTE_RAG)
        col_alert = next(a for a in res_after["alerts"] if a["verification_route"] == ROUTE_AGENT1_COLLECTION)
        hum_alert = next(a for a in res_after["alerts"] if a["verification_route"] == ROUTE_HUMAN_REVIEW)

        self.assertEqual(rag_alert["alert_status"], ALERT_STATUS_RAG_INCONCLUSIVE)
        self.assertTrue(rag_alert["human_review_required"])
        self.assertEqual(col_alert["alert_status"], ALERT_STATUS_PENDING_COLLECTION)
        self.assertIsNotNone(col_alert["collection_request"])
        self.assertEqual(hum_alert["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
        self.assertTrue(hum_alert["human_review_required"])
    def test_21_run1_sample_end_to_end_detection_and_rag_regression(self) -> None:
        """Étape 4 (Régression run1) : Vérifie detect_alerts() puis verify_agent4_alerts() sur data/agent3_result_run1_sample.json."""
        sample_path = Path(__file__).resolve().parents[1] / "data" / "agent3_result_run1_sample.json"
        self.assertTrue(sample_path.exists(), f"Fichier d'échantillon introuvable : {sample_path}")

        run1_payload = json.loads(sample_path.read_text(encoding="utf-8"))
        detected = detect_alerts(run1_payload)
        self.assertEqual(len(detected), 3)

        by_ref = {item["target_ref"]: item for item in detected}
        self.assertEqual(set(by_ref.keys()), {"finding:4", "finding:17", "finding:18"})

        # --- finding:4 (AdministratorAccess) ---
        f4 = by_ref["finding:4"]
        # Étape 3 (Point 5) : PENDING_RAG maintient PENDING_VERIFICATION tout en gardant requires_human_review=True
        self.assertEqual(f4["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertTrue(f4["requires_human_review"])
        f4_types = [a["alert_type"] for a in f4["alerts"]]
        self.assertEqual(
            f4_types,
            [ALERT_CONTRADICTION, ALERT_UNSUPPORTED_EVIDENCE, ALERT_INSUFFICIENT_INFORMATION],
        )
        # Étape 1 : le message réel d'ajustement de G ("Le G proposé (3.0)...") ne crée pas de 2e contradiction
        f4_contradictions = [a for a in f4["alerts"] if a["alert_type"] == ALERT_CONTRADICTION]
        self.assertEqual(len(f4_contradictions), 1)
        # Étape 2 : politique AWS-managed -> HUMAN_REVIEW direct, sans collection_request futile
        f4_insuff = next(a for a in f4["alerts"] if a["alert_type"] == ALERT_INSUFFICIENT_INFORMATION)
        self.assertEqual(f4_insuff["verification_route"], ROUTE_HUMAN_REVIEW)
        self.assertIsNone(f4_insuff["collection_request"])
        self.assertIn("Scope='Local'", f4_insuff["inconclusive_reason"])

        # --- finding:17 (password-policy 90 days) ---
        f17 = by_ref["finding:17"]
        self.assertEqual(f17["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(f17["requires_human_review"])
        self.assertEqual(len(f17["alerts"]), 1)
        self.assertEqual(f17["alerts"][0]["alert_type"], ALERT_INSUFFICIENT_INFORMATION)
        self.assertEqual(f17["alerts"][0]["verification_route"], ROUTE_HUMAN_REVIEW)

        # --- finding:18 (password-policy lowercase + 'severity: LOW') ---
        f18 = by_ref["finding:18"]
        self.assertEqual(f18["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertTrue(f18["requires_human_review"])
        self.assertEqual(
            [a["alert_type"] for a in f18["alerts"]],
            [ALERT_UNSUPPORTED_EVIDENCE, ALERT_INSUFFICIENT_INFORMATION],
        )

        # --- Passage RAG local (sans LLM) sur les alertes run1 ---
        kb_run1 = KnowledgeBase(
            [
                DocumentChunk(
                    doc_id="prowler-iam-lowercase",
                    source_type=SOURCE_PROWLER_CONTROL,
                    title="Prowler Check iam_password_policy_lowercase",
                    service="iam",
                    rule_id="iam_password_policy_lowercase",
                    reference="prowler://checks/aws/iam_password_policy_lowercase",
                    content="IAM password policy requires at least one lowercase letter.",
                    tags=("iam", "password_policy", "lowercase"),
                )
            ]
        )
        verified = verify_agent4_alerts(detected, kb_run1)
        verified_by_ref = {item["target_ref"]: item for item in verified}

        # Sur finding:18, la preuve technique est confirmée malgré la présence de 'severity: LOW' (Étape 3 Point 4),
        # mais la revue humaine Boto3 est préservée -> INCONCLUSIVE + requires_human_review=True
        f18_after = verified_by_ref["finding:18"]
        f18_rag = next(a for a in f18_after["alerts"] if a["verification_route"] == ROUTE_RAG)
        f18_hum = next(a for a in f18_after["alerts"] if a["verification_route"] == ROUTE_HUMAN_REVIEW)
        self.assertEqual(f18_rag["alert_status"], ALERT_STATUS_RAG_CONFIRMED)
        self.assertEqual(f18_hum["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
        self.assertEqual(f18_after["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(f18_after["requires_human_review"])

        # Sur finding:4 et finding:17, les alertes humaines restent intactes et le statut final est INCONCLUSIVE
        for ref in ("finding:4", "finding:17"):
            self.assertEqual(verified_by_ref[ref]["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
            self.assertTrue(verified_by_ref[ref]["requires_human_review"])
    def test_22_bm25_prioritizes_rare_technical_terms_over_generic_words(self) -> None:
        """Étape 5 (BM25) : BM25 classe en premier le document contenant les termes techniques rares (IDF)."""
        kb = KnowledgeBase(
            [
                DocumentChunk(
                    doc_id="doc-generic-1",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="AWS IAM Security Overview",
                    service="iam",
                    reference="aws://iam/overview-1",
                    content="AWS IAM security policy configuration for AWS accounts and AWS resources.",
                ),
                DocumentChunk(
                    doc_id="doc-generic-2",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="AWS S3 Security Overview",
                    service="s3",
                    reference="aws://s3/overview-2",
                    content="AWS S3 security policy configuration for AWS buckets and AWS resources.",
                ),
                DocumentChunk(
                    doc_id="doc-specific-pab",
                    source_type=SOURCE_AWS_OFFICIAL,
                    title="S3 IgnorePublicAcls",
                    service="s3",
                    reference="aws://s3/pab",
                    content="AWS S3 IgnorePublicAcls blocks existing public ACLs on buckets.",
                ),
            ]
        )

        results = kb.search("AWS S3 IgnorePublicAcls existing public ACLs")
        self.assertGreaterEqual(len(results), 1)
        self.assertEqual(results[0][0].doc_id, "doc-specific-pab")

    def test_23_knowledge_base_loads_local_directory_and_retrieves_run1_controls(self) -> None:
        """Étape 5 (KB locale) : KnowledgeBase.from_directory() charge data/knowledge_base/ et filtre NIST_NVD."""
        kb_dir = Path(__file__).resolve().parents[1] / "data" / "knowledge_base"
        self.assertTrue(kb_dir.exists(), f"Dossier KB introuvable : {kb_dir}")

        kb = KnowledgeBase.from_directory(kb_dir)
        self.assertGreaterEqual(len(kb.chunks), 10)
        source_types = {c.source_type for c in kb.chunks}
        self.assertEqual(
            source_types,
            {SOURCE_AWS_OFFICIAL, SOURCE_PROWLER_CONTROL, SOURCE_CIS_BENCHMARK, SOURCE_NIST_NVD},
        )

        # Requête sur AdministratorAccess (run1) -> remonte AWS_OFFICIAL / PROWLER_CONTROL, jamais NIST_NVD
        matches = kb.search(
            "AdministratorAccess administrative privileges",
            rule_id="iam_aws_attached_policy_no_administrative_privileges",
            service="iam",
        )
        self.assertGreaterEqual(len(matches), 1)
        self.assertTrue(all(chunk.source_type != SOURCE_NIST_NVD for chunk, _ in matches))
        top_ids = {chunk.doc_id for chunk, _ in matches}
        self.assertIn("prowler-iam-no-admin-001", top_ids)

        # Requête CVE explicite -> autorise NIST_NVD
        cve_matches = kb.search("CVE-2024-21626 runc container breakout vulnerability")
        self.assertTrue(any(chunk.source_type == SOURCE_NIST_NVD for chunk, _ in cve_matches))

    def test_24_openai_rag_verifier_adapter_parses_response_without_network(self) -> None:
        """Étape 5.3 (OpenAI) : build_openai_rag_verifier() envoie le bon payload et s'intègre au RAG sans appel réseau."""
        captured: Dict[str, Any] = {}

        class _FakeResponse:
            def raise_for_status(self) -> None:
                return None

            def json(self) -> Dict[str, Any]:
                return {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "claim_evaluations": [
                                            {
                                                "claim_id": "claim_1",
                                                "verdict": "REFUTED",
                                                "explanation": "La doc AWS S3 précise qu'IgnorePublicAcls est requis.",
                                                "supporting_doc_ids": ["aws-s3-pab-001"],
                                                "conflicting_sources": False,
                                            }
                                        ]
                                    }
                                )
                            }
                        }
                    ]
                }

        def _fake_post(url: str, headers: Dict[str, str], json: Dict[str, Any], timeout: float) -> _FakeResponse:
            captured["url"] = url
            captured["headers"] = headers
            captured["body"] = json
            captured["timeout"] = timeout
            return _FakeResponse()

        verifier = build_openai_rag_verifier(
            api_key="sk-test-local-only",
            model="gemini-2.5-flash",
            load_env=False,
            http_post=_fake_post,
        )
        self.assertIsNotNone(verifier)

        alert = _make_rag_alert(
            alert_type=ALERT_CONTRADICTION,
            target_ref="finding:501",
            resource_id="arn:aws:s3:::sample-bucket",
            rule_id="prowler-aws-s3_bucket_public_access",
            # Extrait mot pour mot d'un passage public : seul ce type de texte est transmis.
            description=(
                "Activer BlockPublicAcls bloque uniquement l'ajout de nouvelles ACL publiques "
                "lors des requêtes PUT"
            ),
        )
        result = verify_alert_with_rag(alert, self.kb, llm_verifier=verifier)

        self.assertEqual(result["verdict"], VERDICT_REFUTED)
        self.assertEqual(result["sources_used"][0]["doc_id"], "aws-s3-pab-001")
        self.assertEqual(captured["headers"]["Authorization"], "Bearer sk-test-local-only")
        self.assertEqual(
            captured["url"],
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        )
        self.assertEqual(captured["body"]["model"], "gemini-2.5-flash")
        self.assertEqual(captured["body"]["response_format"], {"type": "json_object"})

    def test_25_openai_rag_verifier_missing_key_and_http_error_fallback(self) -> None:
        """Étape 5.3 (OpenAI) : clé absente -> None ; erreur HTTP -> repli prudent en INCONCLUSIVE."""
        self.assertIsNone(build_openai_rag_verifier(api_key="", load_env=False))
        with patch.dict(os.environ):
            os.environ.pop("GEMINI_API_KEY", None)
            self.assertIsNone(build_openai_rag_verifier(load_env=False))

        def _failing_post(*_args: Any, **_kwargs: Any) -> Any:
            raise TimeoutError("Simulated HTTP timeout")

        failing_verifier = build_openai_rag_verifier(
            api_key="sk-test-local-only",
            model="gemini-2.5-flash",
            load_env=False,
            http_post=_failing_post,
        )
        alert = _make_rag_alert(
            target_ref="finding:502",
            evidence_to_verify=[
                {
                    "axis": "G",
                    "evidence": (
                        "La rotation automatique des clés KMS gérées par le client renouvelle le "
                        "matériel cryptographique chaque année tout en conservant le même KeyId."
                    ),
                }
            ],
        )
        result = verify_alert_with_rag(alert, self.kb, llm_verifier=failing_verifier)
        self.assertEqual(result["verdict"], VERDICT_INCONCLUSIVE)
        self.assertTrue(
            any("TimeoutError" in lim for lim in result["verification_limits"])
        )

class TestAgent4LlmConfidentiality(unittest.TestCase):
    """Le transport Gemini n'envoie que des champs autorisés, y compris sans Agent 3."""

    ARN = "arn:aws:iam::123456789012:user/equipe-paie/carol"
    PUBLIC = "La rotation des clés d'accès IAM limite la durée d'exposition d'une clé compromise."

    def _run(self, claim_texts, answer=None):
        from agents.agent4_rag_verifier import _invoke_and_parse_llm_verifier

        chunk = DocumentChunk.__new__(DocumentChunk)
        object.__setattr__(chunk, "to_trace_dict",
                           lambda relevance_score=None: {"doc_id": "doc-1", "content": self.PUBLIC + " Suite."})
        sent = []

        class _Response:
            def raise_for_status(self) -> None:
                return None

            def json(self):
                return {"choices": [{"message": {"content": json.dumps(answer)}}]}

        def post(url, headers, json, timeout):
            sent.append(json["messages"][1]["content"])
            return _Response()

        claims = [{"claim_id": f"claim_{i + 1}", "claim_text": t} for i, t in enumerate(claim_texts)]
        alert = {"target_ref": "finding:1", "resource_id": self.ARN, "rule_id": "iam_user_accesskey_unused",
                 "alert_type": "CONTRADICTION", "description": "Carol (carol@corp.com) sur 1234 5678 9012."}
        parsed, _ = _invoke_and_parse_llm_verifier(
            llm_verifier=build_openai_rag_verifier(api_key="sk-test-local-only", load_env=False, http_post=post),
            alert=alert, claims=claims, retrieved_by_claim={c["claim_id"]: [(chunk, 1.0)] for c in claims},
            evidence_context={"resource_id": self.ARN, "note": "carol", "axes_concerned": ["E", "carol"]})
        self.assertEqual(alert["resource_id"], self.ARN)  # objets locaux intacts
        self.assertEqual([c["claim_text"] for c in claims], list(claim_texts))
        return sent, parsed

    def test_free_text_claims_are_never_sent(self) -> None:
        sent, parsed = self._run([
            "L'utilisateur carol n'a pas de MFA sur ce compte.",
            "User CAROL's access key has not been used for 90 days.",
            "carol",
            self.PUBLIC + " Carol n'est pas concernée.",
        ])
        self.assertEqual(sent, [])
        self.assertEqual({p["verdict"] for p in parsed.values()}, {"INCONCLUSIVE"})
        self.assertEqual(len(parsed), 4)

    def test_only_public_extracts_are_sent_and_answer_is_restored(self) -> None:
        answer = {"claim_evaluations": [{"claim_id": "claim_1", "verdict": "CONFIRMED",
                                         "explanation": "Vrai pour Resource-1.", "supporting_doc_ids": ["doc-1"]}]}
        sent, parsed = self._run([self.PUBLIC.upper(), "Carol n'a pas de rotation de clés en place."], answer)
        for forbidden in ("carol\"", "n'a pas de rotation", "corp.com", "123456789012", "1234 5678", "equipe-paie",
                          "description"):
            self.assertNotIn(forbidden, sent[0].lower())
        self.assertIn('"resource_id": "resource-1"', sent[0])
        self.assertEqual(parsed["claim_1"]["explanation"], f"Vrai pour {self.ARN}.")
        self.assertEqual(parsed["claim_2"]["verdict"], "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
