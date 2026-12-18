"""Tests unitaires du module RAG de vérification documentaire de l'Agent 4.

Tous les tests s'exécutent 100 % en local, sans appel AWS, sans requête HTTP et
sans consommation de crédits API (base documentaire locale + réponses LLM simulées).
Vérifie également la non-régression complète et l'intégration avec detect_alerts().
"""

from __future__ import annotations

import json
import unittest
from typing import Any, Dict, List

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

        # Vérifie à la fois avec l'évaluateur déterministe et avec le callback LLM simulé
        det_result = verify_alert_with_rag(alert, self.kb)
        self.assertEqual(det_result["verdict"], VERDICT_REFUTED)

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
        # Dès qu'une affirmation est formellement contredite, le verdict global signale REFUTED
        self.assertEqual(result["verdict"], VERDICT_REFUTED)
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


if __name__ == "__main__":
    unittest.main()
