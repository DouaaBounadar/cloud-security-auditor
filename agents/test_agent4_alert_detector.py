"""Tests unitaires du détecteur et routeur d'alertes de l'Agent 4 (agent4_alert_detector.py).

Couvre les 10 scénarios historiques déjà validés ainsi que les nouveaux comportements
de routage (RAG vs collecte ciblée Agent 1 vs INCONCLUSIVE), la vérification stricte
des permissions, l'alignement sur les 7 collecteurs Boto3 réels d'Agent 1, la
séparation entre statut d'alerte et statut d'évaluation, et la distinction entre
impossibilité technique et revue humaine requise.
"""

from __future__ import annotations

import copy
import unittest
from typing import Any, Dict, List, Optional

from agents.agent4_alert_detector import (
    ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
    ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER,
    ACTION_REQUEST_AGENT1_TARGETED_COLLECTION,
    ACTION_VERIFY_CONTRADICTION_WITH_RAG,
    ACTION_VERIFY_CONTROL_WITH_RAG,
    ACTION_VERIFY_EVIDENCE_WITH_RAG,
    ALERT_CONTRADICTION,
    ALERT_CONTROL_MISINTERPRETATION,
    ALERT_INSUFFICIENT_INFORMATION,
    ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
    ALERT_STATUS_PENDING_COLLECTION,
    ALERT_STATUS_PENDING_RAG,
    ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
    ALERT_UNSUPPORTED_EVIDENCE,
    ASSESSMENT_STATUS_INCONCLUSIVE,
    ASSESSMENT_STATUS_PENDING_VERIFICATION,
    ASSESSMENT_STATUS_VALIDATED,
    ROUTE_AGENT1_COLLECTION,
    ROUTE_HUMAN_REVIEW,
    ROUTE_NONE,
    ROUTE_RAG,
    detect_alerts,
)


def _make_agent3_payload(
    assessments: List[Dict[str, Any]],
    *,
    service_statuses: Optional[Dict[str, Any]] = None,
    errors: Optional[List[Dict[str, Any]]] = None,
    scan_metadata: Optional[Dict[str, Any]] = None,
    granted_permissions: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Construit une enveloppe réaliste simulant la sortie de evaluate_run_risks()."""
    payload: Dict[str, Any] = {
        "run_id": "run-2026-12-17-001",
        "status": "COMPLETED",
        "summary": {
            "total_assessments": len(assessments),
            "critical": 0,
            "high": 1,
            "medium": len(assessments),
            "low": 0,
        },
        "assessments": assessments,
    }
    if service_statuses is not None:
        payload["service_statuses"] = service_statuses
    if errors is not None:
        payload["errors"] = errors
    if scan_metadata is not None:
        payload["scan_metadata"] = scan_metadata
    if granted_permissions is not None:
        payload["granted_permissions"] = granted_permissions
    return payload


def _make_base_assessment(
    target_ref: str = "finding:18",
    resource_id: Optional[str] = "arn:aws:s3:::corp-audit-logs-prod",
    rule_id: str = "prowler-aws-s3_bucket_public_access",
    llm_contradictions: Optional[List[str]] = None,
    factors_contradictions: Optional[List[str]] = None,
    validation_notes: Optional[List[str]] = None,
    llm_uncertainties: Optional[List[str]] = None,
    factors_uncertainties: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Génère un assessment complet inspiré d'un finding réel de l'Agent 3."""
    return {
        "target_type": "finding",
        "target_ref": target_ref,
        "score": 6.8,
        "level": "HIGH",
        "factors": {
            "resource_id": resource_id,
            "rule_id": rule_id,
            "validation_notes": validation_notes or [],
            "contradictions": factors_contradictions or [],
            "uncertainties": factors_uncertainties or [],
            "llm_proposal": {
                "G": {
                    "score": 3,
                    "justification": "Le bucket S3 stocke des journaux d'audit sensibles.",
                    "evidences": [
                        "severity=HIGH dans le finding Prowler",
                        "status_extended mentionne un accès ACL non restreint",
                    ],
                },
                "E": {
                    "score": 4,
                    "justification": "Exposition potentielle via la configuration d'accès public.",
                    "evidences": [
                        "PublicAccessBlockConfiguration.BlockPublicAcls=False",
                        "BucketPolicy autorise Principal=*",
                    ],
                },
                "I": {
                    "score": 3,
                    "justification": "Risque de divulgation ou d'altération des logs.",
                    "evidences": [
                        "Tag Environment=prod observé sur le bucket",
                    ],
                },
                "contradictions": llm_contradictions or [],
                "uncertainties": llm_uncertainties or [],
                "global_summary": "Bucket S3 de production potentiellement exposé.",
            },
        },
    }


class TestAgent4AlertDetector(unittest.TestCase):
    """Suite complète de tests unitaires pour detect_alerts() (100% locale, sans AWS ni RAG)."""

    def test_1_explicit_llm_contradiction_routed_to_rag(self) -> None:
        """Cas 1 / Cas A : Une contradiction explicite du LLM est détectée et orientée vers RAG."""
        contradiction_msg = (
            "Prowler signale que le bucket S3 autorise l'accès public, alors que le "
            "snapshot Boto3 indique BlockPublicAcls=True et BlockPublicPolicy=True."
        )
        assessment = _make_base_assessment(
            target_ref="finding:11",
            llm_contradictions=[contradiction_msg],
            factors_contradictions=["Écart mineur entre score brut et score pondéré."],
        )

        results = detect_alerts(_make_agent3_payload([assessment]))
        self.assertEqual(len(results), 1)
        item = results[0]
        self.assertEqual(item["target_ref"], "finding:11")
        self.assertEqual(item["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertFalse(item["requires_human_review"])
        self.assertEqual(len(item["alerts"]), 1)

        alert = item["alerts"][0]
        self.assertEqual(alert["alert_type"], ALERT_CONTRADICTION)
        self.assertEqual(alert["description"], contradiction_msg)
        self.assertEqual(alert["verification_route"], ROUTE_RAG)
        self.assertEqual(alert["alert_status"], ALERT_STATUS_PENDING_RAG)
        self.assertEqual(alert["recommended_action"], ACTION_VERIFY_CONTRADICTION_WITH_RAG)
        self.assertTrue(alert["verification_required"])

    def test_2_unsupported_evidence_routed_to_rag_with_context(self) -> None:
        """Cas 2 / Cas B : Une preuve non retrouvée est orientée vers RAG sans être présumée fausse."""
        note_axis_e = (
            "Axe E : certaines preuves citées par le LLM ne sont pas retrouvées dans le contexte."
        )
        assessment_axis = _make_base_assessment(
            target_ref="finding:18",
            validation_notes=[note_axis_e],
        )
        note_global = "Validation : 2 preuve(s) non retrouvée(s) dans le contexte fourni."
        assessment_global = _make_base_assessment(
            target_ref="finding:19",
            validation_notes=[note_global],
        )

        results = detect_alerts(_make_agent3_payload([assessment_axis, assessment_global]))
        self.assertEqual(len(results), 2)

        self.assertEqual(results[0]["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        alert_a = results[0]["alerts"][0]
        self.assertEqual(alert_a["alert_type"], ALERT_UNSUPPORTED_EVIDENCE)
        self.assertEqual(alert_a["verification_route"], ROUTE_RAG)
        self.assertEqual(alert_a["alert_status"], ALERT_STATUS_PENDING_RAG)
        self.assertEqual(alert_a["recommended_action"], ACTION_VERIFY_EVIDENCE_WITH_RAG)
        self.assertTrue(alert_a["evidence_context"]["treat_as_unverified_not_false"])
        self.assertEqual(alert_a["evidence_context"]["axes_concerned"], ["E"])
        self.assertEqual(
            alert_a["evidence_to_verify"],
            [
                {
                    "axis": "E",
                    "evidence": "PublicAccessBlockConfiguration.BlockPublicAcls=False",
                },
                {
                    "axis": "E",
                    "evidence": "BucketPolicy autorise Principal=*",
                },
            ],
        )

        alert_b = results[1]["alerts"][0]
        self.assertEqual(alert_b["verification_route"], ROUTE_RAG)
        axes_present = {ev["axis"] for ev in alert_b["evidence_to_verify"]}
        self.assertEqual(axes_present, {"G", "E", "I"})
        self.assertEqual(len(alert_b["evidence_to_verify"]), 5)

    def test_3_missing_boto3_data_without_confirmed_permission_is_not_assumed_collectible(self) -> None:
        """Cas 3 & Règle 1 : Sans attestation explicite de permission, on ne présume pas la collecte possible."""
        missing_boto3_msg = (
            "Données Boto3 absentes pour l'instance i-0a1b2c3d4e5f6 : état réseau non vérifié."
        )
        general_uncertainty_msg = (
            "L'impact métier exact dépend de la criticité applicative définie par le métier."
        )
        assessment = _make_base_assessment(
            target_ref="finding:24",
            resource_id="arn:aws:ec2:eu-west-1:123456789012:instance/i-0a1b2c3d4e5f6",
            rule_id="prowler-aws-ec2_instance_public_ip",
            llm_uncertainties=[missing_boto3_msg, general_uncertainty_msg],
            factors_uncertainties=[missing_boto3_msg],
        )

        results = detect_alerts(_make_agent3_payload([assessment]))
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertEqual(res["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(res["requires_human_review"])

        alerts = res["alerts"]
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["alert_type"], ALERT_INSUFFICIENT_INFORMATION)
        self.assertEqual(alert["description"], missing_boto3_msg)
        self.assertNotEqual(alert["verification_route"], ROUTE_RAG)
        self.assertEqual(alert["verification_route"], ROUTE_HUMAN_REVIEW)
        self.assertEqual(alert["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
        self.assertTrue(alert["verification_required"])
        self.assertTrue(alert["human_review_required"])
        self.assertIsNone(alert["collection_request"])

    def test_4_score_g_adjustment_warning_produces_no_contradiction(self) -> None:
        """Cas 4 : Un avertissement de correction du score G ne crée aucune contradiction factuelle."""
        g_warning = (
            "Avertissement validation Python : score G corrigé de 4 à 3 pour respecter "
            "le plafond associé à la sévérité Prowler MEDIUM."
        )
        assessment = _make_base_assessment(
            target_ref="finding:31",
            validation_notes=[g_warning],
            factors_contradictions=[g_warning],
            llm_contradictions=[g_warning],
        )

        results = detect_alerts(_make_agent3_payload([assessment]))
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alerts"], [])
        self.assertEqual(results[0]["assessment_status"], ASSESSMENT_STATUS_VALIDATED)

    def test_5_clean_finding_returns_validated_and_no_action(self) -> None:
        """Cas 5 / Cas E : Une évaluation sans anomalie ne déclenche ni alerte, ni RAG, ni collecte."""
        assessment = _make_base_assessment(
            target_ref="finding:42",
            llm_contradictions=["Aucune"],
            validation_notes=["Validation Python OK : cohérence des axes G, E et I vérifiée."],
            llm_uncertainties=["L'environnement semble être utilisé par l'équipe analytique."],
        )

        results = detect_alerts(_make_agent3_payload([assessment]))
        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0],
            {
                "target_ref": "finding:42",
                "resource_id": "arn:aws:s3:::corp-audit-logs-prod",
                "rule_id": "prowler-aws-s3_bucket_public_access",
                "assessment_status": ASSESSMENT_STATUS_VALIDATED,
                "requires_human_review": False,
                "alerts": [],
            },
        )

    def test_6_multiple_anomalies_produce_independent_stable_alerts(self) -> None:
        """Cas 6 : Plusieurs anomalies produisent des alertes indépendantes, sans doublon et stables."""
        assessment = _make_base_assessment(
            target_ref="finding:55",
            resource_id="arn:aws:ec2:eu-west-1:123456789012:volume/vol-09988776655",
            rule_id="prowler-aws-ec2_ebs_volume_encryption",
            llm_contradictions=[
                "Le finding Prowler indique que le chiffrement EBS est désactivé alors que Boto3 indique Encrypted=True."
            ],
            validation_notes=[
                "Axe I : preuves non retrouvées dans le contexte."
            ],
            llm_uncertainties=[
                "Rôle IAM non trouvé dans l'inventaire IAM secondaire.",
                "Exposition réseau inconnue en l'absence des règles de Security Group.",
            ],
        )
        service_statuses = {
            "iam": {"status": "COMPLETED", "operations": [{"operation": "list_roles", "status": "COMPLETED"}]},
            "ec2": {
                "status": "COMPLETED",
                "operations": [
                    {"operation": "describe_volumes", "status": "COMPLETED"},
                    {"operation": "describe_security_groups", "status": "COMPLETED"},
                    {"operation": "describe_subnets", "status": "COMPLETED"},
                    {"operation": "describe_route_tables", "status": "COMPLETED"},
                    {"operation": "describe_network_acls", "status": "COMPLETED"},
                ],
            },
        }
        payload = _make_agent3_payload([assessment], service_statuses=service_statuses)
        first_run = detect_alerts(payload)
        second_run = detect_alerts(copy.deepcopy(payload))

        self.assertEqual(first_run, second_run)

        alerts = first_run[0]["alerts"]
        self.assertEqual(len(alerts), 4)
        self.assertEqual(first_run[0]["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)

        routes = [a["verification_route"] for a in alerts]
        self.assertEqual(
            routes,
            [ROUTE_RAG, ROUTE_RAG, ROUTE_AGENT1_COLLECTION, ROUTE_AGENT1_COLLECTION],
        )
        alert_ids = [a["alert_id"] for a in alerts]
        self.assertEqual(len(set(alert_ids)), 4)

    def test_7_incomplete_and_malformed_assessments_raise_no_exception(self) -> None:
        """Cas 7 : Des assessments incomplets ou malformés ne lèvent aucune exception."""
        malformed_payload = {
            "run_id": None,
            "service_statuses": "invalide",
            "errors": [None, "erreur_texte", {"service": None, "status": 123}],
            "assessments": [
                {},
                {
                    "target_ref": "finding:99",
                    "factors": None,
                },
                {
                    "target_ref": None,
                    "factors": {
                        "resource_id": None,
                        "rule_id": 12345,
                        "llm_proposal": None,
                        "validation_notes": None,
                        "uncertainties": [None, 42, ""],
                    },
                },
                {
                    "target_ref": "finding:100",
                    "factors": {
                        "llm_proposal": {
                            "G": None,
                            "E": "structure_inattendue",
                            "I": {"evidences": None},
                            "contradictions": None,
                            "uncertainties": 999,
                        },
                        "validation_notes": "Axe G : preuves introuvables dans le contexte",
                    },
                },
                "element_non_dict_ignore",
                None,
            ],
        }

        results = detect_alerts(malformed_payload)
        self.assertEqual(len(results), 4)
        self.assertEqual(results[0]["alerts"], [])
        self.assertEqual(results[0]["assessment_status"], ASSESSMENT_STATUS_VALIDATED)
        self.assertEqual(results[1]["alerts"], [])
        self.assertEqual(results[2]["rule_id"], "12345")
        self.assertEqual(len(results[3]["alerts"]), 1)
        self.assertEqual(results[3]["alerts"][0]["alert_type"], ALERT_UNSUPPORTED_EVIDENCE)
        self.assertEqual(results[3]["alerts"][0]["verification_route"], ROUTE_RAG)

        self.assertEqual(detect_alerts(None), [])
        self.assertEqual(detect_alerts([]), [])
        self.assertEqual(detect_alerts({"assessments": None}), [])

    def test_8_control_misinterpretation_routed_to_rag_with_control_details(self) -> None:
        """Cas 8 / Cas C : Mauvaise interprétation explicite d'un contrôle orientée vers RAG."""
        assessment_without_context = _make_base_assessment(
            target_ref="finding:70",
            rule_id="prowler-aws-iam_password_policy_minimum_length_14",
        )
        results = detect_alerts(_make_agent3_payload([assessment_without_context]))
        self.assertEqual(results[0]["alerts"], [])

        assessment_with_explicit_mismatch = _make_base_assessment(
            target_ref="finding:71",
            rule_id="prowler-aws-iam_password_policy_minimum_length_14",
        )
        assessment_with_explicit_mismatch["factors"]["control_context"] = {
            "check_id": "iam_password_policy_minimum_length_14",
            "description": "Ensure IAM password policy requires minimum length of 14 or greater.",
        }
        mismatch_text = (
            "Le LLM interprète le contrôle comme une vérification MFA alors que la définition "
            "Prowler porte sur la longueur minimale du mot de passe IAM."
        )
        assessment_with_explicit_mismatch["factors"]["control_misinterpretations"] = [mismatch_text]

        results_explicit = detect_alerts(_make_agent3_payload([assessment_with_explicit_mismatch]))
        res = results_explicit[0]
        self.assertEqual(res["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertEqual(len(res["alerts"]), 1)

        alert = res["alerts"][0]
        self.assertEqual(alert["alert_type"], ALERT_CONTROL_MISINTERPRETATION)
        self.assertEqual(alert["verification_route"], ROUTE_RAG)
        self.assertEqual(alert["alert_status"], ALERT_STATUS_PENDING_RAG)
        self.assertEqual(alert["recommended_action"], ACTION_VERIFY_CONTROL_WITH_RAG)
        self.assertEqual(alert["control_name"], "iam_password_policy_minimum_length_14")
        self.assertEqual(
            alert["evidence_to_verify"][0]["control_name"],
            "iam_password_policy_minimum_length_14",
        )

    def test_9_real_agent3_note_certaines_preuves_de_g_keeps_axis_g(self) -> None:
        """Cas 9 : Note réelle de l'Agent 3 sur l'axe G -> UNSUPPORTED_EVIDENCE vers RAG sans fausse contradiction."""
        real_note_g = "Certaines preuves de G ne sont pas retrouvées dans le contexte."
        g_adjustment_warning = (
            "Avertissement validation Python : score G corrigé de 4 à 3 selon la sévérité Prowler."
        )
        assessment = _make_base_assessment(
            target_ref="finding:81",
            validation_notes=[real_note_g, g_adjustment_warning],
            factors_contradictions=[g_adjustment_warning],
            llm_contradictions=[g_adjustment_warning],
        )

        results = detect_alerts(_make_agent3_payload([assessment]))
        alerts = results[0]["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_type"], ALERT_UNSUPPORTED_EVIDENCE)
        self.assertEqual(alerts[0]["verification_route"], ROUTE_RAG)
        self.assertEqual({item["axis"] for item in alerts[0]["evidence_to_verify"]}, {"G"})

    def test_10_all_requested_unsupported_evidence_formulations(self) -> None:
        """Cas 10 : Les 5 formulations UNSUPPORTED_EVIDENCE extraient les bons axes et routent vers RAG."""
        cases = [
            ("finding:82", "Certaines preuves ne sont pas retrouvées dans le contexte.", {"G", "E", "I"}, 5),
            ("finding:83", "Certaines preuves de G ne sont pas retrouvées dans le contexte.", {"G"}, 2),
            ("finding:84", "Certaines preuves de E ne sont pas retrouvées dans le contexte.", {"E"}, 2),
            ("finding:85", "Certaines preuves de I ne sont pas retrouvées dans le contexte.", {"I"}, 1),
            ("finding:86", "Les preuves ne sont pas retrouvées dans le contexte.", {"G", "E", "I"}, 5),
        ]
        assessments = [
            _make_base_assessment(target_ref=ref, validation_notes=[note])
            for ref, note, _, _ in cases
        ]
        results = detect_alerts(_make_agent3_payload(assessments))
        for res, (_, _, expected_axes, expected_count) in zip(results, cases):
            alert = res["alerts"][0]
            self.assertEqual(alert["verification_route"], ROUTE_RAG)
            self.assertEqual({item["axis"] for item in alert["evidence_to_verify"]}, expected_axes)
            self.assertEqual(len(alert["evidence_to_verify"]), expected_count)

    def test_11_recoverable_missing_info_produces_targeted_agent1_request_without_rag(self) -> None:
        """Cas D Situation 1 : Donnée supportée par Agent 1 + permissions confirmées -> collecte ciblée Agent 1, sans RAG."""
        missing_msg = (
            "Données Boto3 absentes pour le bucket S3 corp-audit-logs-prod : "
            "configuration public_access_block et chiffrement non collectés."
        )
        assessment = _make_base_assessment(
            target_ref="finding:110",
            resource_id="corp-audit-logs-prod",
            rule_id="prowler-aws-s3_bucket_public_access",
            llm_uncertainties=[missing_msg],
        )

        service_statuses = {
            "s3": {
                "status": "COMPLETED",
                "resources_collected": 4,
                "operations_attempted": 5,
                "operations": [
                    {"operation": "list_buckets", "status": "COMPLETED", "resources_collected": 4},
                    {"operation": "get_bucket_location", "status": "COMPLETED", "resources_collected": 0},
                    {"operation": "get_public_access_block", "status": "COMPLETED", "resources_collected": 0},
                    {"operation": "get_bucket_policy_status", "status": "COMPLETED", "resources_collected": 0},
                    {"operation": "get_bucket_encryption", "status": "COMPLETED", "resources_collected": 0},
                ],
            }
        }

        results = detect_alerts(
            _make_agent3_payload([assessment], service_statuses=service_statuses)
        )
        self.assertEqual(len(results), 1)
        res = results[0]

        self.assertEqual(res["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertFalse(res["requires_human_review"])

        alert = res["alerts"][0]
        self.assertEqual(alert["alert_type"], ALERT_INSUFFICIENT_INFORMATION)
        self.assertEqual(alert["verification_route"], ROUTE_AGENT1_COLLECTION)
        self.assertNotEqual(alert["verification_route"], ROUTE_RAG)
        self.assertEqual(alert["alert_status"], ALERT_STATUS_PENDING_COLLECTION)
        self.assertEqual(alert["recommended_action"], ACTION_REQUEST_AGENT1_TARGETED_COLLECTION)
        self.assertTrue(alert["verification_required"])

        req = alert["collection_request"]
        self.assertIsNotNone(req)
        self.assertEqual(req["target_resource"], "corp-audit-logs-prod")
        self.assertEqual(req["aws_service"], "s3")
        self.assertIn("get_public_access_block", req["boto3_operations"])
        self.assertIn("get_bucket_encryption", req["boto3_operations"])
        self.assertEqual(req["reason"], missing_msg)
        self.assertTrue(req["permission_constraints"]["permissions_verified"])
        self.assertFalse(req["full_inventory_rescan"])
        self.assertEqual(req["next_step_after_collection"], "AGENT3_REEVALUATION")

    def test_12_permission_denied_produces_inconclusive_technical_blocker_without_rag(self) -> None:
        """Cas D Situation 2 (refus de permission) : produit INCONCLUSIVE + UNVERIFIABLE_TECHNICAL, sans RAG ni collecte."""
        missing_msg = (
            "Données Boto3 manquantes sur la rotation de la clé KMS mrk-1234abcd."
        )
        assessment = _make_base_assessment(
            target_ref="finding:120",
            resource_id="arn:aws:kms:eu-west-1:123456789012:key/mrk-1234abcd",
            rule_id="prowler-aws-kms_cmk_rotation_enabled",
            llm_uncertainties=[missing_msg],
        )

        agent1_errors = [
            {
                "service": "kms",
                "operation": "get_key_rotation_status",
                "error_code": "AccessDeniedException",
                "message": "User is not authorized to perform: kms:GetKeyRotationStatus",
                "occurred_at": "2026-12-17T10:00:00Z",
                "status": "DENIED",
                "region": "eu-west-1",
            }
        ]
        service_statuses = {
            "kms": {
                "status": "DENIED",
                "operations": [
                    {"operation": "list_keys", "region": "eu-west-1", "status": "COMPLETED"},
                    {"operation": "get_key_rotation_status", "region": "eu-west-1", "status": "DENIED"},
                ],
            }
        }

        results = detect_alerts(
            _make_agent3_payload(
                [assessment],
                service_statuses=service_statuses,
                errors=agent1_errors,
            )
        )
        res = results[0]
        self.assertEqual(res["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertFalse(res["requires_human_review"])
        self.assertIn("AccessDeniedException", res["inconclusive_reason"])

        alert = res["alerts"][0]
        self.assertEqual(alert["verification_route"], ROUTE_NONE)
        self.assertNotEqual(alert["verification_route"], ROUTE_RAG)
        self.assertEqual(alert["alert_status"], ALERT_STATUS_UNVERIFIABLE_TECHNICAL)
        self.assertEqual(alert["recommended_action"], ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER)
        self.assertFalse(alert["verification_required"])
        self.assertIsNone(alert["collection_request"])

    def test_13_unsupported_service_or_operation_in_agent1_produces_inconclusive_human_review(self) -> None:
        """Cas D Situation 2 (hors capacité Agent 1) : RDS ou attribut IAM MFA non supporté -> INCONCLUSIVE + HUMAN_REVIEW_REQUIRED."""
        rds_assessment = _make_base_assessment(
            target_ref="finding:130",
            resource_id="arn:aws:rds:eu-west-1:123456789012:db:prod-orders-db",
            rule_id="prowler-aws-rds_instance_storage_encrypted",
            llm_uncertainties=[
                "Données Boto3 absentes pour l'instance RDS prod-orders-db."
            ],
        )

        iam_mfa_assessment = _make_base_assessment(
            target_ref="finding:131",
            resource_id="arn:aws:iam::123456789012:user/admin-ops",
            rule_id="prowler-aws-iam_user_mfa_enabled_console_access",
            llm_uncertainties=[
                "Configuration MFA manquante dans le snapshot Boto3 pour l'utilisateur IAM admin-ops."
            ],
        )

        results = detect_alerts(
            _make_agent3_payload(
                [rds_assessment, iam_mfa_assessment],
                granted_permissions=["rds:*", "iam:*"],
            )
        )
        self.assertEqual(len(results), 2)

        for res in results:
            self.assertEqual(res["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
            self.assertTrue(res["requires_human_review"])
            alert = res["alerts"][0]
            self.assertEqual(alert["verification_route"], ROUTE_HUMAN_REVIEW)
            self.assertEqual(alert["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
            self.assertTrue(alert["verification_required"])
            self.assertTrue(alert["human_review_required"])
            self.assertEqual(alert["recommended_action"], ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW)
            self.assertIsNone(alert["collection_request"])


    def test_14_redundant_insufficient_information_alerts_are_grouped_for_same_assessment(self) -> None:
        """Correction 1 : Plusieurs messages INSUFFICIENT_INFORMATION sur la même ressource/service sont regroupés."""
        msg_public_block = (
            "Données Boto3 absentes pour le bucket S3 corp-audit-logs-prod : "
            "configuration public_access_block non collectée."
        )
        msg_encryption = (
            "Configuration de chiffrement S3 manquante dans le snapshot Boto3 pour corp-audit-logs-prod."
        )
        msg_logging = (
            "Information de journalisation logging absente dans Boto3 pour le bucket corp-audit-logs-prod."
        )
        assessment = _make_base_assessment(
            target_ref="finding:140",
            resource_id="corp-audit-logs-prod",
            rule_id="prowler-aws-s3_bucket_public_access",
            llm_uncertainties=[msg_public_block],
            factors_uncertainties=[msg_encryption],
            validation_notes=[msg_logging],
        )

        service_statuses = {
            "s3": {
                "status": "COMPLETED",
                "operations": [
                    {"operation": "get_bucket_location", "status": "COMPLETED"},
                    {"operation": "get_public_access_block", "status": "COMPLETED"},
                    {"operation": "get_bucket_policy_status", "status": "COMPLETED"},
                    {"operation": "get_bucket_encryption", "status": "COMPLETED"},
                    {"operation": "get_bucket_logging", "status": "COMPLETED"},
                ],
            }
        }

        payload = _make_agent3_payload([assessment], service_statuses=service_statuses)
        results = detect_alerts(payload)
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertEqual(res["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)

        # Une seule alerte consolidée et une seule collection_request pour le bucket S3
        self.assertEqual(len(res["alerts"]), 1)
        alert = res["alerts"][0]
        self.assertEqual(alert["alert_type"], ALERT_INSUFFICIENT_INFORMATION)
        self.assertEqual(alert["verification_route"], ROUTE_AGENT1_COLLECTION)
        self.assertIn(msg_public_block, alert["description"])
        self.assertIn(msg_encryption, alert["description"])
        self.assertIn(msg_logging, alert["description"])

        req = alert["collection_request"]
        self.assertIsNotNone(req)
        self.assertEqual(req["aws_service"], "s3")
        self.assertEqual(req["target_resource"], "corp-audit-logs-prod")
        self.assertIn("get_public_access_block", req["boto3_operations"])
        self.assertIn("get_bucket_encryption", req["boto3_operations"])
        self.assertIn("get_bucket_logging", req["boto3_operations"])
        self.assertEqual(len(req["boto3_operations"]), len(set(req["boto3_operations"])))
        perms = req["permission_constraints"]["required_iam_permissions"]
        self.assertEqual(len(perms), len(set(perms)))

    def test_15_insufficient_information_on_distinct_services_remain_separate(self) -> None:
        """Correction 1 (garde-fou) : Deux manques sur deux services AWS distincts ne sont pas fusionnés."""
        msg_ec2 = "Exposition réseau inconnue en l'absence des règles de Security Group EC2."
        msg_kms = "Données Boto3 manquantes sur la clé de chiffrement KMS associée."
        assessment = _make_base_assessment(
            target_ref="finding:150",
            resource_id="arn:aws:ec2:eu-west-1:123456789012:volume/vol-0abc12345",
            rule_id="prowler-aws-ec2_ebs_volume_encryption",
            llm_uncertainties=[msg_ec2, msg_kms],
        )

        service_statuses = {
            "ec2": {"status": "COMPLETED"},
            "kms": {"status": "COMPLETED"},
        }
        results = detect_alerts(
            _make_agent3_payload([assessment], service_statuses=service_statuses)
        )
        alerts = results[0]["alerts"]
        self.assertEqual(len(alerts), 2)
        services = [a["collection_request"]["aws_service"] for a in alerts]
        self.assertEqual(services, ["ec2", "kms"])

    def test_16_status_and_route_coherence_across_all_outcomes(self) -> None:
        """Correction 2 : Cohérence stricte de verification_route, verification_required et human_review_required."""
        rag_assessment = _make_base_assessment(
            target_ref="finding:161",
            llm_contradictions=["Contradiction explicite entre Prowler et Boto3."],
        )
        collect_assessment = _make_base_assessment(
            target_ref="finding:162",
            resource_id="corp-audit-logs-prod",
            rule_id="prowler-aws-s3_bucket_public_access",
            llm_uncertainties=["Données Boto3 absentes pour le bucket S3 corp-audit-logs-prod."],
        )
        human_assessment = _make_base_assessment(
            target_ref="finding:163",
            resource_id="arn:aws:rds:eu-west-1:123456789012:db:prod-db",
            rule_id="prowler-aws-rds_instance_storage_encrypted",
            llm_uncertainties=["Données Boto3 absentes pour l'instance RDS prod-db."],
        )
        blocked_assessment = _make_base_assessment(
            target_ref="finding:164",
            resource_id="arn:aws:kms:eu-west-1:123456789012:key/k-1",
            rule_id="prowler-aws-kms_cmk_rotation_enabled",
            llm_uncertainties=["Données Boto3 manquantes sur la clé KMS k-1 (AccessDeniedException)."],
        )

        results = detect_alerts(
            _make_agent3_payload(
                [rag_assessment, collect_assessment, human_assessment, blocked_assessment],
                service_statuses={"s3": {"status": "COMPLETED"}},
            )
        )
        self.assertEqual(len(results), 4)

        a_rag = results[0]["alerts"][0]
        self.assertEqual(results[0]["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertEqual(a_rag["verification_route"], ROUTE_RAG)
        self.assertEqual(a_rag["alert_status"], ALERT_STATUS_PENDING_RAG)
        self.assertTrue(a_rag["verification_required"])
        self.assertFalse(a_rag["human_review_required"])

        a_col = results[1]["alerts"][0]
        self.assertEqual(results[1]["assessment_status"], ASSESSMENT_STATUS_PENDING_VERIFICATION)
        self.assertEqual(a_col["verification_route"], ROUTE_AGENT1_COLLECTION)
        self.assertEqual(a_col["alert_status"], ALERT_STATUS_PENDING_COLLECTION)
        self.assertTrue(a_col["verification_required"])
        self.assertFalse(a_col["human_review_required"])

        a_hum = results[2]["alerts"][0]
        self.assertEqual(results[2]["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertTrue(results[2]["requires_human_review"])
        self.assertEqual(a_hum["verification_route"], ROUTE_HUMAN_REVIEW)
        self.assertEqual(a_hum["alert_status"], ALERT_STATUS_HUMAN_REVIEW_REQUIRED)
        self.assertTrue(a_hum["verification_required"])
        self.assertTrue(a_hum["human_review_required"])

        a_blk = results[3]["alerts"][0]
        self.assertEqual(results[3]["assessment_status"], ASSESSMENT_STATUS_INCONCLUSIVE)
        self.assertFalse(results[3]["requires_human_review"])
        self.assertEqual(a_blk["verification_route"], ROUTE_NONE)
        self.assertEqual(a_blk["alert_status"], ALERT_STATUS_UNVERIFIABLE_TECHNICAL)
        self.assertFalse(a_blk["verification_required"])
        self.assertFalse(a_blk["human_review_required"])


if __name__ == "__main__":
    unittest.main()
