"""Détecteur et routeur d'alertes pour l'Agent 4 (Agent de Vérification des Alertes).

Ce module analyse la sortie produite par ``evaluate_run_risks()`` de l'Agent 3
dans le projet ``cloud-security-auditor`` afin d'identifier de manière
déterministe — sans appel LLM, AWS, HTTP, base SQLite ni RAG — les anomalies
nécessitant une vérification ultérieure, et de les router selon leur nature :

- ``CONTRADICTION`` : contradiction factuelle explicitement déclarée par le LLM
  -> routée vers ``RAG`` (sans tenter de trancher la contradiction dans Agent 4).
- ``UNSUPPORTED_EVIDENCE`` : preuves citées par le LLM non retrouvées dans le
  contexte d'après ``validation_notes`` -> routée vers ``RAG`` en conservant
  l'axe et le contexte des preuves (sans les présumer fausses).
- ``CONTROL_MISINTERPRETATION`` : incohérence explicitement établie entre
  l'interprétation du LLM et la définition officielle du contrôle Prowler
  -> routée vers ``RAG`` en conservant le contrôle et les éléments à vérifier.
- ``INSUFFICIENT_INFORMATION`` : données techniques réellement manquantes
  -> JAMAIS de RAG ; routée vers ``AGENT1_COLLECTION`` uniquement si les
  collecteurs Boto3 existants d'Agent 1 supportent la donnée ET que les
  permissions sont explicitement confirmées disponibles ; sinon l'évaluation est
  marquée ``INCONCLUSIVE`` en distinguant une impossibilité technique
  (``UNVERIFIABLE_TECHNICAL``) d'une revue humaine encore nécessaire
  (``HUMAN_REVIEW_REQUIRED``).
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

# Catégories d'alertes validées pour l'Agent 4
ALERT_CONTRADICTION = "CONTRADICTION"
ALERT_UNSUPPORTED_EVIDENCE = "UNSUPPORTED_EVIDENCE"
ALERT_CONTROL_MISINTERPRETATION = "CONTROL_MISINTERPRETATION"
ALERT_INSUFFICIENT_INFORMATION = "INSUFFICIENT_INFORMATION"

# Routes de vérification
ROUTE_RAG = "RAG"
ROUTE_AGENT1_COLLECTION = "AGENT1_COLLECTION"
ROUTE_HUMAN_REVIEW = "HUMAN_REVIEW"
ROUTE_NONE = "NONE"

# Statuts propres à l'alerte (cycle de vie du traitement de l'anomalie)
ALERT_STATUS_PENDING_RAG = "PENDING_RAG"
ALERT_STATUS_PENDING_COLLECTION = "PENDING_COLLECTION"
ALERT_STATUS_UNVERIFIABLE_TECHNICAL = "UNVERIFIABLE_TECHNICAL"
ALERT_STATUS_HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"

# Statuts propres à l'évaluation (assessment) — distincts du statut de l'alerte
ASSESSMENT_STATUS_VALIDATED = "VALIDATED"
ASSESSMENT_STATUS_PENDING_VERIFICATION = "PENDING_VERIFICATION"
ASSESSMENT_STATUS_INCONCLUSIVE = "INCONCLUSIVE"

# Actions recommandées
ACTION_VERIFY_CONTRADICTION_WITH_RAG = "VERIFY_CONTRADICTION_WITH_RAG"
ACTION_VERIFY_EVIDENCE_WITH_RAG = "VERIFY_EVIDENCE_WITH_RAG"
ACTION_VERIFY_CONTROL_WITH_RAG = "VERIFY_CONTROL_DEFINITION_WITH_RAG"
ACTION_REQUEST_AGENT1_TARGETED_COLLECTION = "REQUEST_AGENT1_TARGETED_COLLECTION"
ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER = "MARK_INCONCLUSIVE_TECHNICAL_BLOCKER"
ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW = "MARK_INCONCLUSIVE_HUMAN_REVIEW_REQUIRED"
ACTION_NONE = "NO_ACTION_REQUIRED"

AXES_GEI: Tuple[str, str, str] = ("G", "E", "I")

# ---------------------------------------------------------------------------
# Registre exact des capacités réelles des collecteurs Boto3 existants d'Agent 1
# (aligné strictement sur SERVICE_NAMES et _COLLECTORS de la cartographie AWS)
# ---------------------------------------------------------------------------

AGENT1_SUPPORTED_SERVICES: Tuple[str, ...] = (
    "iam",
    "s3",
    "ec2",
    "kms",
    "logs",
    "lambda",
    "cloudtrail",
)

AGENT1_ACCESS_DENIED_CODES: Set[str] = {
    "AccessDenied",
    "AccessDeniedException",
    "Client.UnauthorizedOperation",
    "Forbidden",
    "NotAuthorized",
    "UnauthorizedException",
    "UnauthorizedOperation",
}

# Capacités réelles d'Agent 1 par service : opérations Boto3 réellement appelées,
# permissions IAM associées, types de ressources normalisés et propriétés collectées.
AGENT1_COLLECTOR_CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "iam": {
        "regional": False,
        "operations": (
            "list_users",
            "list_roles",
            "list_groups",
            # Limite connue d'Agent 1 (non modifié) : list_policies() est appelé avec
            # Scope="Local". Les politiques gérées par AWS (arn:aws:iam::aws:policy/...)
            # ne sont donc pas collectées par l'implémentation actuelle d'Agent 1.
            "list_policies",
            "get_account_password_policy",
        ),
        "known_limitations": (
            "Collecte par défaut : list_policies utilise Scope='Local', les politiques gérées par AWS "
            "(ex. arn:aws:iam::aws:policy/AdministratorAccess) ne sont pas collectées, ni les politiques "
            "inline, leurs documents, les appareils MFA ou les clés d'accès.",
            "Avec IAM_DETAILED_COLLECTION=1 : politiques rattachées (dont gérées par AWS) et inline, "
            "limites de permissions, groupes, MFADevices et AccessKeys (métadonnées, jamais le secret). "
            "Le credential report n'est jamais collecté et les permissions effectives ne sont pas calculées.",
        ),
        "iam_permissions": (
            "iam:ListUsers",
            "iam:ListRoles",
            "iam:ListGroups",
            "iam:ListPolicies",
            "iam:GetAccountPasswordPolicy",
        ),
        "resource_types": (
            "AWS::IAM::User",
            "AWS::IAM::Role",
            "AWS::IAM::Group",
            "AWS::IAM::ManagedPolicy",
            "AWS::IAM::AccountPasswordPolicy",
        ),
        "collected_properties": (
            "UserName",
            "RoleName",
            "GroupName",
            "PolicyName",
            "Path",
            "CreateDate",
            "UpdateDate",
            "DefaultVersionId",
            "AttachmentCount",
            "PermissionsBoundaryUsageCount",
            "IsAttachable",
            "PasswordLastUsed",
            "AssumeRolePolicyDocument",
            "AttachedPolicies",
            "Tags",
            "PasswordPolicy",
        ),
        # Éléments IAM que le collecteur actuel d'Agent 1 ne récupère PAS (pas de get_policy_version, list_mfa_devices, etc.)
        "unsupported_keywords": (
            r"\bmfa\b",
            r"\bvirtual_mfa\b",
            r"\baccess_key\b",
            r"\bcredential_report\b",
            r"\binline\s+polic(?:y|ies)\b",
            r"\bpolitique[s]?\s+inline\b",
            r"\bget_policy_version\b",
        ),
    },
    "s3": {
        "regional": False,
        "operations": (
            "list_buckets",
            "get_bucket_location",
            "get_public_access_block",
            "get_bucket_encryption",
            "get_bucket_versioning",
            "get_bucket_logging",
            "get_bucket_policy_status",
        ),
        "iam_permissions": (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetBucketPublicAccessBlock",
            "s3:GetEncryptionConfiguration",
            "s3:GetBucketVersioning",
            "s3:GetBucketLogging",
            "s3:GetBucketPolicyStatus",
        ),
        "resource_types": ("AWS::S3::Bucket",),
        "collected_properties": (
            "location",
            "public_access_block",
            "encryption",
            "versioning",
            "logging",
            "policy_status",
        ),
        # Agent 1 appelle get_bucket_policy_status mais pas get_bucket_acl ni get_bucket_policy (JSON brut)
        "unsupported_keywords": (
            r"\bget_bucket_acl\b",
            r"\bobject_lock\b",
            r"\breplication\b",
            r"\bcors\b",
            r"\blifecycle\b",
        ),
    },
    "ec2": {
        "regional": True,
        "operations": (
            "describe_instances",
            "describe_volumes",
            "describe_security_groups",
            "describe_vpcs",
            "describe_subnets",
            "describe_network_acls",
            "describe_route_tables",
        ),
        "iam_permissions": (
            "ec2:DescribeInstances",
            "ec2:DescribeVolumes",
            "ec2:DescribeSecurityGroups",
            "ec2:DescribeVpcs",
            "ec2:DescribeSubnets",
            "ec2:DescribeNetworkAcls",
            "ec2:DescribeRouteTables",
        ),
        "resource_types": (
            "AWS::EC2::Instance",
            "AWS::EC2::Volume",
            "AWS::EC2::SecurityGroup",
            "AWS::EC2::VPC",
            "AWS::EC2::Subnet",
            "AWS::EC2::NetworkAcl",
            "AWS::EC2::RouteTable",
        ),
        "collected_properties": (
            "InstanceType",
            "State",
            "VpcId",
            "SubnetId",
            "SecurityGroups",
            "IamInstanceProfile",
            "PublicIpAddress",
            "Monitoring",
            "BlockDeviceMappings",
            "Encrypted",
            "KmsKeyId",
            "IpPermissions",
            "IpPermissionsEgress",
            "MapPublicIpOnLaunch",
            "Entries",
            "Routes",
            "Tags",
        ),
        "unsupported_keywords": (
            r"\bflow_logs?\b",
            r"\bsnapshots?\b",
            r"\bimages?\b",
            r"\bamis?\b",
            r"\btransit_gateway\b",
            r"\bnat_gateway\b",
            r"\binternet_gateway\b",
            r"\buser_data\b",
            r"\bimds\b",
            r"\bmetadata_options\b",
        ),
    },
    "kms": {
        "regional": True,
        "operations": (
            "list_keys",
            "describe_key",
            "get_key_rotation_status",
        ),
        "iam_permissions": (
            "kms:ListKeys",
            "kms:DescribeKey",
            "kms:GetKeyRotationStatus",
        ),
        "resource_types": ("AWS::KMS::Key",),
        "collected_properties": (
            "KeyMetadata",
            "KeyState",
            "KeyManager",
            "Origin",
            "rotation_enabled",
        ),
        "unsupported_keywords": (
            r"\bget_key_policy\b",
            r"\bkey_policy\b",
            r"\bgrants?\b",
        ),
    },
    "logs": {
        "regional": True,
        "operations": ("describe_log_groups",),
        "iam_permissions": ("logs:DescribeLogGroups",),
        "resource_types": ("AWS::Logs::LogGroup",),
        "collected_properties": (
            "retentionInDays",
            "metricFilterCount",
            "storedBytes",
            "kmsKeyId",
            "logGroupClass",
            "dataProtectionStatus",
        ),
        "unsupported_keywords": (
            r"\bmetric_filters?\b",
            r"\bsubscription_filters?\b",
            r"\blog_streams?\b",
        ),
    },
    "lambda": {
        "regional": True,
        "operations": ("list_functions",),
        "iam_permissions": ("lambda:ListFunctions",),
        "resource_types": ("AWS::Lambda::Function",),
        "collected_properties": (
            "Runtime",
            "Role",
            "Handler",
            "Timeout",
            "MemorySize",
            "VpcConfig",
            "TracingConfig",
            "Architectures",
            "PackageType",
            "LoggingConfig",
            "Layers",
        ),
        "unsupported_keywords": (
            r"\bget_policy\b",
            r"\bresource[-_\s]?based\s+policy\b",
            r"\bfunction_url\b",
            r"\benvironment\s+variables\b",
        ),
    },
    "cloudtrail": {
        "regional": True,
        "operations": (
            "describe_trails",
            "get_trail_status",
            "get_event_selectors",
        ),
        "iam_permissions": (
            "cloudtrail:DescribeTrails",
            "cloudtrail:GetTrailStatus",
            "cloudtrail:GetEventSelectors",
        ),
        "resource_types": ("AWS::CloudTrail::Trail",),
        "collected_properties": (
            "S3BucketName",
            "IncludeGlobalServiceEvents",
            "IsMultiRegionTrail",
            "HomeRegion",
            "LogFileValidationEnabled",
            "KmsKeyId",
            "trail_status",
            "event_selectors",
        ),
        "unsupported_keywords": (
            r"\binsight_selectors?\b",
            r"\bevent_data_stores?\b",
        ),
    },
}

# Services AWS fréquents dans Prowler mais absents des collecteurs d'Agent 1
_KNOWN_UNSUPPORTED_AWS_SERVICES: Tuple[str, ...] = (
    "rds",
    "elbv2",
    "elb",
    "apigateway",
    "dynamodb",
    "ecs",
    "eks",
    "ecr",
    "sns",
    "sqs",
    "secretsmanager",
    "ssm",
    "guardduty",
    "securityhub",
    "config",
    "cloudfront",
    "route53",
    "waf",
    "wafv2",
    "redshift",
    "opensearch",
    "es",
    "efs",
    "backup",
    "organizations",
    "acm",
    "glue",
    "athena",
    "sagemaker",
)

# Valeurs neutres indiquant l'absence d'anomalie dans un champ texte
_EMPTY_MARKERS = frozenset(
    {
        "",
        "none",
        "null",
        "n/a",
        "na",
        "ras",
        "aucun",
        "aucune",
        "aucune contradiction",
        "aucune incertitude",
        "no contradiction",
        "no contradictions",
        "no uncertainty",
        "no uncertainties",
        "-",
    }
)

# Motifs identifiant les avertissements de validation Python / ajustements de score
_SCORE_ADJUSTMENT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:ajustement|correction|plafonnement|recalcul|modification|bridage|normalisation)\b"
        r".*\b(?:score|note)\s*[gei]\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:score|note)\s*[gei]\b.*"
        r"(?:\b(?:ajust[eé]|corrig[eé]|plafonn[eé]|modifi[eé]|recalcul[eé]|ramen[eé]|abaiss[eé]|rehauss[eé]|born[eé]|arrondi[e]?)e?s?\b|"
        r"remplac[eé]e?\s+par\s+le\s+fallback|invalide\s+ou\s+absente)",
        re.IGNORECASE,
    ),
    # Formulation exacte d'Agent 3 (_validate_and_clamp_gei) lors du plancher Prowler :
    # "Le G proposé (3.0) est inférieur au plancher associé à la sévérité Prowler CRITICAL. G ajusté à 4."
    re.compile(
        r"\ble\s+[gei]\s+propos[eé]\b.*\bplancher\s+associ[eé]\s+[àa]\s+la\s+s[eé]v[eé]rit[eé]\s+prowler\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b[gei]\s+ajust[eé]\s+[àa]\s+\d+(?:\.\d+)?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b[gei]_score\b.*\b(?:adjusted|clamped|corrected|capped|overridden)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"^\s*\[?(?:validation|warning|avertissement)\s*(?:python)?\]?\s*[:\-]\s*.*\b(?:score|note)\s*[gei]?\b",
        re.IGNORECASE,
    ),
)

# Motifs détectant dans validation_notes que certaines preuves ne sont pas retrouvées
_EVIDENCE_WORD = (
    r"(?:preuve(?:\(s\)|s)?|evidence(?:\(s\)|s)?|[eé]l[eé]ment(?:\(s\)|s)?\s+de\s+preuve)"
)
_NOT_FOUND_EXPR = (
    r"(?:ne\s+sont\s+pas\s+retrouv[eé]e?s?(?:\s+dans\s+le\s+contexte)?|"
    r"n'est\s+pas\s+retrouv[eé]e?(?:\s+dans\s+le\s+contexte)?|"
    r"non\s+retrouv[eé](?:\(e\)|e)?(?:\(s\)|s)?(?:\s+dans\s+le\s+contexte)?|"
    r"pas\s+retrouv[eé](?:\(e\)|e)?(?:\(s\)|s)?(?:\s+dans\s+le\s+contexte)?|"
    r"introuvable(?:\(s\)|s)?|"
    r"absent(?:\(e\)|e)?(?:\(s\)|s)?\s+du\s+contexte|"
    r"non\s+support[eé](?:\(e\)|e)?(?:\(s\)|s)?|"
    r"hors\s+contexte|"
    r"ne\s+figure(?:nt)?\s+pas\s+dans\s+(?:le\s+contexte|les\s+donn[eé]es)|"
    r"non\s+pr[eé]sent(?:\(e\)|e)?(?:\(s\)|s)?\s+dans\s+le\s+contexte|"
    r"non\s+v[eé]rifiable(?:\(s\)|s)?\s+dans\s+le\s+contexte|"
    r"not\s+found\s+in\s+(?:the\s+)?context|"
    r"unsupported\s+by\s+(?:the\s+)?context|"
    r"missing\s+from\s+(?:the\s+)?context)"
)

_UNSUPPORTED_EVIDENCE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:certaines\s+|les\s+)?preuves(?:\s+(?:de|pour|sur)(?:\s+l'axe)?\s+['\"]?[GEI]['\"]?)?\s+"
        r"ne\s+sont\s+pas\s+retrouv[eé]es\s+dans\s+le\s+contexte\b",
        re.IGNORECASE,
    ),
    re.compile(rf"\b{_EVIDENCE_WORD}(?!\w).*{_NOT_FOUND_EXPR}", re.IGNORECASE),
    re.compile(rf"{_NOT_FOUND_EXPR}.*\b{_EVIDENCE_WORD}(?!\w)", re.IGNORECASE),
    re.compile(
        r"\b(?:unsupported\s+evidences?|evidences?\s+(?:not\s+found|unsupported))\b",
        re.IGNORECASE,
    ),
)

# Motifs permettant d'identifier explicitement un ou plusieurs axes (G, E, I) dans une note
_AXIS_LIST_PATTERN = re.compile(
    r"\b(?:axes?|axis|dimensions?)\s*[:=\-]?\s*"
    r"(['\"]?[GEI]['\"]?(?:\s*(?:,|/|&|\bet\b|\band\b)\s*['\"]?[GEI]['\"]?)*)(?!\w)",
    re.IGNORECASE,
)
_SINGLE_AXIS_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        rf"\b{_EVIDENCE_WORD}\s+(?:de|du|pour|sur)(?:\s+l'axe)?\s+['\"]?([GEI])['\"]?(?!\w)",
        re.IGNORECASE,
    ),
    re.compile(r"\[\s*(?:axe\s+|axis\s+)?([GEI])\s*\]", re.IGNORECASE),
    re.compile(r"\b([GEI])\.evidences\b", re.IGNORECASE),
    re.compile(r"^\s*([GEI])\s*[:\-]\s+"),
)

# Motifs détectant des données techniques réellement manquantes
_MISSING_INFO_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\bboto3\b.*\b(?:absente?s?|manquante?s?|indisponibles?|vides?|"
        r"non\s+disponibles?|non\s+fournie?s?|non\s+collect[eé]e?s?|"
        r"introuvables?|aucune?\s+donn[eé]es?|pas\s+de\s+donn[eé]es?|"
        r"missing|unavailable|empty|not\s+found|no\s+data|"
        r"access\s*denied|unauthorized|refus[eé]e?s?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:absente?s?|manquante?s?|absence|faute\s+de|sans|pas\s+de|aucune?|missing|no|lack\s+of)\b.*\bboto3\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:ressources?|resources?|instances?|buckets?|r[oô]les?|roles?|volumes?|"
        r"security\s+groups?|groupes?\s+de\s+s[eé]curit[eé]|utilisateurs?|users?|policy|politiques?|"
        r"cl[eé]s?\s+kms|log\s+groups?|fonctions?\s+lambda|trails?)\b.*"
        r"\b(?:non\s+trouv[eé]e?s?|introuvables?|not\s+found|"
        r"absente?s?\s+de\s+l'inventaire|absente?s?\s+du\s+snapshot|"
        r"non\s+pr[eé]sente?s?\s+dans|non\s+collect[eé]e?s?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:exposition|exposure|visibilit[eé]\s+r[eé]seau|acc[eè]s\s+public)\b.*"
        r"\b(?:inconnue?s?|unknown|ind[eé]termin[eé]e?s?|"
        r"impossible\s+[àa]\s+(?:d[eé]terminer|v[eé]rifier)|non\s+v[eé]rifiables?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:unknown|undetermined)\s+(?:network\s+|public\s+|internet\s+)?exposure\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:donn[eé]es?|informations?|configurations?|m[eé]tadonn[eé]es?|"
        r"politiques?|policy|contexte\s+technique|attributs?|champs?|snapshots?)\b\s+"
        r"(?:r[eé]seau\s+|iam\s+|aws\s+|techniques?\s+)?"
        r"(?:manquante?s?|absente?s?|non\s+collect[eé]e?s?|non\s+fournie?s?|indisponibles?|inaccessibles?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:manque\s+de\s+donn[eé]es|absence\s+de\s+donn[eé]es|faute\s+de\s+donn[eé]es|"
        r"missing\s+(?:technical\s+|aws\s+|network\s+|iam\s+)?(?:data|configuration|metadata|context)|"
        r"access\s*denied|accessdenied(?:exception)?|unauthorizedoperation|"
        r"permissions?\s+(?:aws\s+|iam\s+)?insuffisantes?|"
        r"acc[eè]s\s+refus[eé])\b",
        re.IGNORECASE,
    ),
    # Messages exacts produits par _prepare_context() dans Agent 3 :
    # - "Aucune ressource Boto3 ne correspond à '...'."
    # - "Identifiant de ressource absent dans l'événement."
    # - "Description détaillée du finding absente."
    # - "Détails de la modification (diff) absents ou invalides."
    re.compile(
        r"(?:aucune\s+ressource\s+boto3\s+ne\s+correspond\s+[àa]|"
        r"identifiant\s+de\s+ressource\s+absent\s+dans\s+l'[eé]v[eé]nement|"
        r"description\s+d[eé]taill[eé]e\s+du\s+finding\s+absente|"
        r"d[eé]tails\s+de\s+la\s+modification\s*\(diff\)\s+absents\s+ou\s+invalides)",
        re.IGNORECASE,
    ),
)

# Motifs détectant un refus explicite de permission ou une impossibilité technique dans un texte
_PERMISSION_DENIED_TEXT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:accessdenied(?:exception)?|unauthorized(?:operation|exception)?|"
        r"client\.unauthorizedoperation|forbidden|notauthorized|"
        r"acc[eè]s\s+refus[eé]|refus\s+de\s+permission|permissions?\s+(?:aws\s+|iam\s+)?insuffisantes?|"
        r"insufficient\s+permissions?|permission\s+denied)\b",
        re.IGNORECASE,
    ),
)

_TECHNICAL_IMPOSSIBILITY_TEXT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:missingregionconfiguration|ressource\s+supprim[eé]e|deleted\s+resource|"
        r"hors\s+compte|cross[-_\s]?account|external\s+account|compte\s+externe|"
        r"service\s+non\s+support[eé]|collecte\s+impossible)\b",
        re.IGNORECASE,
    ),
)

# Motifs détectant une incohérence explicite avec la définition officielle d'un contrôle
_CONTROL_MISINTERPRETATION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:mauvaise\s+interpr[eé]tation\s+du\s+contr[oô]le|"
        r"incoh[eé]rence\s+avec\s+la\s+d[eé]finition\s+du\s+contr[oô]le|"
        r"interpr[eé]tation\s+erron[eé]e\s+du\s+contr[oô]le|"
        r"control\s+misinterpretation|"
        r"mismatch\s+with\s+control\s+definition)\b",
        re.IGNORECASE,
    ),
)

# Motifs prudents détectant que le LLM d'Agent 3 qualifie une configuration de conforme / positive / sécurisée
# (utilisés UNIQUEMENT en croisement avec un control_context négatif ou un status_detail d'échec contraire).
_LLM_COMPLIANT_INTERPRETATION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:"
        r"positive\s+security\s+(?:measure|practice|posture|configuration)|"
        r"aligns\s+with\s+best\s+practices(?:\s+for\s+least\s+privilege)?|"
        r"avoids\s+full\s+administrative\s+privileges|"
        r"does\s+not\s+(?:grant|allow)\s+(?:full\s+administrative|\*:\*)|"
        r"configuration\s+(?:est\s+)?(?:conforme|s[eé]curis[eé]e|correcte|bonne\s+pratique)|"
        r"mesure\s+de\s+s[eé]curit[eé]\s+positive|"
        r"respecte\s+(?:la\s+r[eè]gle|le\s+moindre\s+privil[eè]ge|les\s+bonnes\s+pratiques)|"
        r"n'accorde\s+pas\s+de\s+privil[eè]ges\s+administrateur"
        r")\b",
        re.IGNORECASE,
    ),
)

# Motifs indiquant que le titre/la règle Prowler exprime l'absence d'un état dangereux ("no ...", "does not allow ...")
_PROWLER_PROHIBITION_RULE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:\bno_[a-z0-9_]+|"
        r"\bdoes\s+not\s+(?:allow|grant|permit|expose|have)|"
        r"\bdo\s+not\s+(?:allow|grant|permit|expose|have)|"
        r"\bno\s+administrative\s+privileges\b|"
        r"\bne\s+(?:doit\s+pas|permet\s+pas|autorise\s+pas)\b)",
        re.IGNORECASE,
    ),
)

# Motifs indiquant dans status_detail une non-conformité factuelle opposée à une lecture positive
_STATUS_DETAIL_VIOLATION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:"
        r"provides?\s+full\s+administrative\s+privileges|"
        r"grants?\s+(?:full\s+)?admin(?:istrative)?\s+privileges|"
        r"allows?\s+['\"]?\*:\*['\"]?|"
        r"is\s+publicly\s+(?:accessible|exposed)|"
        r"does\s+not\s+(?:enforce|require|have|enable)|"
        r"is\s+not\s+(?:enabled|encrypted|configured|compliant)|"
        r"accorde\s+des\s+privil[eè]ges\s+administrateur|"
        r"n'est\s+pas\s+(?:activ[eé]|chiffr[eé]|conforme)"
        r")\b",
        re.IGNORECASE,
    ),
)


# Besoins que seule la collecte IAM détaillée (facultative) sait satisfaire.
_IAM_DETAILED_NEEDS = (
    (r"\b(?:virtual_)?mfa(?:\b|_)", "list_mfa_devices", "MFADevices"),
    (r"\baccess_?keys?(?:\b|_)", "list_access_keys", "AccessKeys"),
    (r"\binline[\s_]+polic|\bpolitiques?\s+inline\b", "get_account_authorization_details", "InlinePolicies"),
    (r"\bget_policy_version\b|:iam::aws:policy/", "get_policy_version", "PolicyDocument"),
)
_IAM_PERMISSIONS = {
    "list_users": "iam:ListUsers",
    "list_mfa_devices": "iam:ListMFADevices",
    "list_access_keys": "iam:ListAccessKeys",
    "get_account_authorization_details": "iam:GetAccountAuthorizationDetails",
    "get_policy_version": "iam:GetPolicyVersion",
}


def _iam_detailed_enabled() -> bool:
    """Même interrupteur que l'Agent 1 (désactivé par défaut)."""
    return os.getenv("IAM_DETAILED_COLLECTION", "").strip().lower() in {"1", "true", "yes"}


def detect_alerts(agent3_result: Any) -> List[Dict[str, Any]]:
    """Détecte et route les alertes à partir du résultat de l'Agent 3.

    Parcourt ``agent3_result["assessments"]`` (tel que retourné par
    ``evaluate_run_risks()`` de l'Agent 3) et génère pour chaque assessment :
    - son statut d'évaluation (``assessment_status``), séparé du statut de
      chaque alerte (``alert_status``) ;
    - la liste des alertes enrichies avec leur route (``RAG``,
      ``AGENT1_COLLECTION`` ou ``NONE``), l'action recommandée et, le cas
      échéant, une demande de collecte ciblée conforme aux capacités réelles
      des collecteurs Boto3 d'Agent 1.

    Args:
        agent3_result: Dictionnaire produit par ``evaluate_run_risks()``. Peut
            optionnellement contenir le contexte de scan d'Agent 1
            (``service_statuses``, ``errors``, ``scan_metadata``, ``cartography``
            ou ``collection_context``) pour attester explicitement les
            permissions disponibles.

    Returns:
        Liste de dictionnaires structurés par assessment. Retourne ``[]`` si
        l'entrée est absente, ``None`` ou dépourvue d'assessments valides.
    """
    if not isinstance(agent3_result, dict):
        return []

    assessments = agent3_result.get("assessments")
    if not isinstance(assessments, list):
        return []

    run_collection_ctx = _extract_run_collection_context(agent3_result)

    results: List[Dict[str, Any]] = []
    for assessment in assessments:
        if not isinstance(assessment, dict):
            continue
        results.append(_analyze_single_assessment(assessment, run_collection_ctx))

    return results


def _analyze_single_assessment(
    assessment: Dict[str, Any],
    run_collection_ctx: Dict[str, Any],
) -> Dict[str, Any]:
    """Exécute les quatre détecteurs thématiques et calcule le statut de l'évaluation."""
    target_ref = _safe_optional_str(assessment.get("target_ref"))

    raw_factors = assessment.get("factors")
    factors: Dict[str, Any] = dict(raw_factors) if isinstance(raw_factors, dict) else {}

    target_type = _safe_optional_str(
        assessment.get("target_type") or factors.get("target_type")
    )
    if target_type and "target_type" not in factors:
        factors["target_type"] = target_type

    top_resource_type = _safe_optional_str(assessment.get("resource_type"))
    if top_resource_type and "resource_type" not in factors:
        factors["resource_type"] = top_resource_type

    resource_id = _safe_optional_str(
        factors.get("resource_id")
        if factors.get("resource_id") is not None
        else assessment.get("resource_id")
    )
    rule_id = _safe_optional_str(
        factors.get("rule_id")
        if factors.get("rule_id") is not None
        else assessment.get("rule_id")
    )

    raw_proposal = factors.get("llm_proposal")
    llm_proposal: Dict[str, Any] = raw_proposal if isinstance(raw_proposal, dict) else {}

    merged_collection_ctx = _merge_collection_contexts(run_collection_ctx, assessment, factors)

    alerts: List[Dict[str, Any]] = []
    alerts.extend(
        _detect_contradictions(target_ref, resource_id, rule_id, factors, llm_proposal)
    )
    alerts.extend(
        _detect_unsupported_evidence(target_ref, resource_id, rule_id, factors, llm_proposal)
    )
    alerts.extend(
        _detect_insufficient_information(
            target_ref,
            resource_id,
            rule_id,
            factors,
            llm_proposal,
            merged_collection_ctx,
        )
    )
    alerts.extend(
        _detect_control_misinterpretation(
            target_ref, resource_id, rule_id, factors, llm_proposal
        )
    )

    alerts.extend(_detect_rejected_evidence(target_ref, resource_id, rule_id, factors))
    alerts.extend(
        _detect_unverified_data(
            target_ref, resource_id, rule_id, factors, merged_collection_ctx, bool(alerts)
        )
    )

    assessment_status, inconclusive_reasons, requires_human_review = (
        _compute_assessment_outcome(alerts)
    )

    result: Dict[str, Any] = {
        "target_ref": target_ref,
        "resource_id": resource_id,
        "rule_id": rule_id,
        "assessment_status": assessment_status,
        "requires_human_review": requires_human_review,
        "alerts": alerts,
    }
    if inconclusive_reasons:
        result["inconclusive_reason"] = " ; ".join(inconclusive_reasons)

    return result


def _compute_assessment_outcome(
    alerts: Sequence[Dict[str, Any]],
) -> Tuple[str, List[str], bool]:
    """Détermine le statut global de l'assessment indépendamment du statut individuel des alertes.

    - Aucune alerte -> ``VALIDATED`` (aucun RAG ni collecte complémentaire).
    - Si au moins une vérification automatisée est encore en attente
      (``PENDING_COLLECTION`` vers Agent 1 ou ``PENDING_RAG`` vers le RAG)
      -> ``PENDING_VERIFICATION``, tout en préservant intégralement
      ``requires_human_review`` et ``inconclusive_reasons`` si d'autres alertes
      de la même évaluation nécessitent déjà une revue humaine ou signalent un
      blocage technique.
    - Une fois qu'aucune action automatisée n'est en attente, si au moins une
      alerte est ``UNVERIFIABLE_TECHNICAL`` ou ``HUMAN_REVIEW_REQUIRED``
      -> ``INCONCLUSIVE``.
    """
    if not alerts:
        return ASSESSMENT_STATUS_VALIDATED, [], False

    inconclusive_reasons: List[str] = []
    requires_human_review = False
    has_pending_automated = False

    for alert in alerts:
        a_status = alert.get("alert_status")
        a_route = alert.get("verification_route")

        if a_status in (ALERT_STATUS_PENDING_COLLECTION, ALERT_STATUS_PENDING_RAG) or (
            a_route in (ROUTE_AGENT1_COLLECTION, ROUTE_RAG)
            and bool(alert.get("verification_required", True))
        ):
            has_pending_automated = True

        if a_status in (
            ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
            ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
        ):
            reason = _safe_optional_str(alert.get("inconclusive_reason")) or _safe_optional_str(
                alert.get("description")
            )
            if reason and reason not in inconclusive_reasons:
                inconclusive_reasons.append(reason)
            if a_status == ALERT_STATUS_HUMAN_REVIEW_REQUIRED or bool(
                alert.get("human_review_required")
            ):
                requires_human_review = True
        elif bool(alert.get("human_review_required")):
            requires_human_review = True

    if has_pending_automated:
        return ASSESSMENT_STATUS_PENDING_VERIFICATION, inconclusive_reasons, requires_human_review

    if inconclusive_reasons:
        return ASSESSMENT_STATUS_INCONCLUSIVE, inconclusive_reasons, requires_human_review

    return ASSESSMENT_STATUS_PENDING_VERIFICATION, [], False


# ---------------------------------------------------------------------------
# Détecteurs par catégorie (A, B, C, D)
# ---------------------------------------------------------------------------


def _blocking_alert(
    alert_type: str,
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    description: str,
    missing: List[str],
    status: str,
    route: str,
    action: str,
) -> Dict[str, Any]:
    """Alerte d'incertitude non levable automatiquement : elle interdit ``VALIDATED``."""
    return {
        "alert_id": _build_stable_alert_id(
            target_ref=target_ref,
            alert_type=alert_type,
            discriminator=_normalize_for_hash(description),
        ),
        "alert_type": alert_type,
        "target_ref": target_ref,
        "resource_id": resource_id,
        "rule_id": rule_id,
        "description": description,
        "evidence_to_verify": [],
        "missing_information": missing,
        "verification_route": route,
        "alert_status": status,
        "recommended_action": action,
        "verification_required": False,
        "human_review_required": status == ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
        "collection_request": None,
        "inconclusive_reason": description,
    }


def _detect_rejected_evidence(
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Note sans preuve ou contraire à une exposition confirmée : le RAG ne peut pas la lever."""
    axes = {str(a) for a in factors.get("rejected_evidence_axes") or [] if str(a) in AXES_GEI}
    for note in _normalize_text_list(factors.get("validation_notes")):
        match = re.search(r"\bNote ([GEI]) remplacée par le fallback\b", note)
        if match and "aucune preuve littérale vérifiable" in note:
            axes.add(match.group(1))
    mismatch = [
        note for note in _normalize_text_list(factors.get("validation_notes"))
        if note.startswith("Une exposition publique est confirmée localement")
    ]
    alerts = [_blocking_alert(
        ALERT_CONTRADICTION, target_ref, resource_id, rule_id, note, [],
        ALERT_STATUS_HUMAN_REVIEW_REQUIRED, ROUTE_HUMAN_REVIEW,
        ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
    ) for note in mismatch]
    if not axes:
        return alerts
    return alerts + [_blocking_alert(
        ALERT_UNSUPPORTED_EVIDENCE, target_ref, resource_id, rule_id,
        f"Preuve requise non vérifiable pour {', '.join(sorted(axes))} : "
        "la note proposée par le LLM a été remplacée par le calcul de secours.",
        [], ALERT_STATUS_HUMAN_REVIEW_REQUIRED, ROUTE_HUMAN_REVIEW,
        ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
    )]


def _detect_unverified_data(
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
    collection_ctx: Dict[str, Any],
    has_alerts: bool,
) -> List[Dict[str, Any]]:
    """
    Signale une absence de preuve (données non collectées), pas une vulnérabilité.

    Lit le champ structuré ``unverified_data`` d'Agent 3. Pour une évaluation
    antérieure à ce champ, se rabat sur la note de non-revérification puis sur
    le statut de collecte du service.
    """
    parts = factors.get("unverified_data")
    if parts is None:
        parts = [
            note for note in _normalize_text_list(factors.get("missing_data"))
            if note.startswith("Données non revérifiées")
        ]
        if not parts and not has_alerts:
            arn = str(resource_id or "").split(":")
            service = str(
                factors.get("service")
                or (arn[2] if len(arn) > 5 and arn[0] == "arn" else str(rule_id or "").split("_")[0])
            ).lower()
            record = (collection_ctx.get("service_statuses") or {}).get(service)
            status = record.get("status") if isinstance(record, dict) else record
            if str(status).upper() in ("DENIED", "ERROR"):
                parts = [f"collecte {service} en échec"]
    parts = [str(part) for part in parts or []]
    if not parts:
        return []
    return [_blocking_alert(
        ALERT_INSUFFICIENT_INFORMATION, target_ref, resource_id, rule_id,
        "Conclusion non vérifiable, données non vérifiées lors de la collecte : "
        + " ; ".join(parts) + ".",
        parts, ALERT_STATUS_UNVERIFIABLE_TECHNICAL, ROUTE_NONE,
        ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER,
    )]


def _detect_contradictions(
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
    llm_proposal: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Cas A — Détecte les contradictions explicites du LLM et les oriente vers le RAG."""
    _ = factors
    entries = _normalize_entry_list(llm_proposal.get("contradictions"))

    alerts: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()

    for description, attached_evidences in entries:
        if _is_empty_or_neutral(description):
            continue
        if _is_score_adjustment_warning(description):
            continue

        norm_key = _normalize_for_hash(description)
        if norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)

        alert_id = _build_stable_alert_id(
            target_ref=target_ref,
            alert_type=ALERT_CONTRADICTION,
            discriminator=norm_key,
        )
        alerts.append(
            {
                "alert_id": alert_id,
                "alert_type": ALERT_CONTRADICTION,
                "target_ref": target_ref,
                "resource_id": resource_id,
                "rule_id": rule_id,
                "description": description,
                "evidence_to_verify": attached_evidences,
                "missing_information": [],
                "verification_route": ROUTE_RAG,
                "alert_status": ALERT_STATUS_PENDING_RAG,
                "recommended_action": ACTION_VERIFY_CONTRADICTION_WITH_RAG,
                "verification_required": True,
                "human_review_required": False,
            }
        )

    return alerts


def _detect_unsupported_evidence(
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
    llm_proposal: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Cas B — Détecte les preuves non retrouvées dans le contexte et les oriente vers le RAG."""
    notes = _normalize_text_list(factors.get("validation_notes"))
    alerts: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()

    for note in notes:
        if _is_empty_or_neutral(note):
            continue
        if _is_score_adjustment_warning(note):
            continue
        if not _matches_any(note, _UNSUPPORTED_EVIDENCE_PATTERNS):
            continue

        norm_key = _normalize_for_hash(note)
        if norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)

        referenced_axes = _extract_referenced_axes(note)
        target_axes: Sequence[str] = referenced_axes if referenced_axes else AXES_GEI
        candidates = _collect_candidate_evidences(llm_proposal, target_axes)

        explicitly_named = _match_explicitly_quoted_evidences(note, candidates)
        evidence_to_verify = explicitly_named if explicitly_named else candidates

        discriminator = f"{','.join(target_axes)}|{norm_key}"
        alert_id = _build_stable_alert_id(
            target_ref=target_ref,
            alert_type=ALERT_UNSUPPORTED_EVIDENCE,
            discriminator=discriminator,
        )
        alerts.append(
            {
                "alert_id": alert_id,
                "alert_type": ALERT_UNSUPPORTED_EVIDENCE,
                "target_ref": target_ref,
                "resource_id": resource_id,
                "rule_id": rule_id,
                "description": note,
                "evidence_to_verify": evidence_to_verify,
                "evidence_context": {
                    "target_ref": target_ref,
                    "resource_id": resource_id,
                    "rule_id": rule_id,
                    "axes_concerned": list(target_axes),
                    "treat_as_unverified_not_false": True,
                },
                "missing_information": [],
                "verification_route": ROUTE_RAG,
                "alert_status": ALERT_STATUS_PENDING_RAG,
                "recommended_action": ACTION_VERIFY_EVIDENCE_WITH_RAG,
                "verification_required": True,
                "human_review_required": False,
            }
        )

    return alerts


def _extract_llm_claim_from_mismatch(
    mismatch_message: str,
    control_name: Optional[str],
    llm_summary: Optional[str],
) -> Optional[str]:
    """Extrait l'hypothèse erronée attribuée au LLM depuis un constat de mauvaise interprétation.

    Lorsque ``mismatch_message`` est un méta-constat de type :
    ``"Le LLM interprète le contrôle comme X alors que la définition Prowler porte sur Y"``
    (ou ``"The LLM interprets the control as X whereas..."``), retourne une affirmation
    directe portant sur le contrôle (``"Le contrôle <control_name> vérifie X."``) afin que
    le module RAG évalue la proposition du LLM face à la documentation officielle (qui la
    réfutera), au lieu de confirmer la phrase décrivant l'erreur.

    Si ``mismatch_message`` est déjà une affirmation directe sur le contrôle (sans marqueur
    méta de mauvaise interprétation), retourne ``None`` pour laisser l'énoncé tel quel.
    """
    ctrl_label = control_name or "Prowler"

    fr_match = re.search(
        r"\b(?:le\s+llm|l'[eé]valuation|la\s+proposition)\s+"
        r"(?:interpr[eè]te(?:\s+[àa]\s+tort)?|confond|consid[eè]re|traite)\s+"
        r"(?:le\s+contr[oô]le(?:\s+[^\s]+)?\s+)?(?:comme\s+)?(?:une\s+v[eé]rification\s+(?:de\s+l'|du\s+|de\s+|d')?)?"
        r"(.+?)\s+(?:alors\s+que|tandis\s+que|au\s+lieu\s+de|contrairement\s+[àa])\b",
        mismatch_message,
        flags=re.IGNORECASE,
    )
    if fr_match:
        wrong_topic = fr_match.group(1).strip(" .,:;'\"")
        if wrong_topic:
            prefix = "l'" if re.match(r"^[aeiouyéèêàâîïôûh]", wrong_topic, re.IGNORECASE) else ""
            if re.match(r"^(?:le|la|les|l'|un|une|des)\b", wrong_topic, re.IGNORECASE):
                prefix = ""
            return f"Le contrôle Prowler {ctrl_label} vérifie {prefix}{wrong_topic}."

    en_match = re.search(
        r"\b(?:the\s+llm|llm|proposal)\s+"
        r"(?:misinterprets|interprets|treats|considers)\s+"
        r"(?:the\s+(?:control|check)(?:\s+[^\s]+)?\s+)?as\s+(?:checking\s+|verifying\s+|a\s+check\s+for\s+)?"
        r"(.+?)\s+(?:whereas|while|instead\s+of|contrary\s+to)\b",
        mismatch_message,
        flags=re.IGNORECASE,
    )
    if en_match:
        wrong_topic = en_match.group(1).strip(" .,:;'\"")
        if wrong_topic:
            return f"Prowler check {ctrl_label} verifies {wrong_topic}."

    if re.search(
        r"\b(?:mauvaise\s+interpr[eé]tation|interpr[eé]tation\s+erron[eé]e|interpr[eè]te\s+[àa]\s+tort|"
        r"control\s+misinterpretation|misinterprets)\b",
        mismatch_message,
        flags=re.IGNORECASE,
    ):
        if llm_summary and not _is_empty_or_neutral(llm_summary):
            return llm_summary

    return None


def _detect_contextual_control_misinterpretation(
    *,
    rule_id: Optional[str],
    control_name: Optional[str],
    control_ctx: Mapping[str, Any],
    factors: Mapping[str, Any],
    llm_proposal: Mapping[str, Any],
) -> List[Tuple[str, str]]:
    """Détecte prudemment une contradiction réelle entre ``llm_proposal`` et ``control_context``.

    Règles de prudence strictes :
    - Un statut ``FAIL`` (ou la seule présence de ``control_context``) ne déclenche JAMAIS
      automatiquement d'alerte ``CONTROL_MISINTERPRETATION``.
    - L'alerte n'est émise que lorsqu'il existe une preuve textuelle croisée montrant que le LLM
      interprète l'objectif normatif du contrôle Prowler (``title`` / ``check_id``) à contresens
      de l'échec constaté :
      Cas 1 : ``status_detail`` établit explicitement une violation technique (ex. privilèges
      administrateur complets ``*:*``, ressource non chiffrée/publique), tandis que le LLM
      affirme dans ses justifications ou son résumé que la ressource évite ce risque ou constitue
      une mesure de sécurité conforme/positive.
      Cas 2 : Le contrôle Prowler est une règle d'interdiction (``no_...`` / ``does not allow ...``
      dans ``title`` ou ``rule_id``), le LLM cite le ``title`` comme constat réel positif ET
      déclare lui-même une contradiction entre la sévérité d'échec Prowler et cette lecture positive
      (cas typique ``finding:4`` du ``run1`` où le LLM confond ``title`` attendu et ``status_detail`` observé).

    Returns:
        Liste de paires ``(mismatch_description, llm_claim_to_verify)``.
    """
    target_type = (_safe_optional_str(factors.get("target_type")) or "FINDING").upper()
    if target_type == "DRIFT":
        return []

    title = _safe_optional_str(control_ctx.get("title")) or ""
    description = _safe_optional_str(control_ctx.get("description") or control_ctx.get("definition")) or ""
    status_detail = _safe_optional_str(control_ctx.get("status_detail")) or ""
    ctrl_label = control_name or rule_id or "inconnu"

    llm_statements: List[str] = []
    for axis in AXES_GEI:
        axis_block = llm_proposal.get(axis)
        if isinstance(axis_block, Mapping):
            justif = _safe_optional_str(axis_block.get("justification"))
            if justif:
                llm_statements.append(justif)
    global_summary = _safe_optional_str(llm_proposal.get("global_summary"))
    if global_summary:
        llm_statements.append(global_summary)

    if not llm_statements:
        return []

    compliant_claims = [
        stmt for stmt in llm_statements if _matches_any(stmt, _LLM_COMPLIANT_INTERPRETATION_PATTERNS)
    ]
    if not compliant_claims:
        return []

    primary_llm_claim = compliant_claims[0]

    # Cas 1 : contradiction directe entre status_detail (violation explicite) et l'affirmation
    # de conformité / mesure positive avancée par le LLM.

    # Cas 1 : contradiction directe entre status_detail (violation explicite) et l'affirmation
    # de conformité / mesure positive avancée par le LLM.
    if status_detail and _matches_any(status_detail, _STATUS_DETAIL_VIOLATION_PATTERNS):
        mismatch_desc = (
            f"Incohérence entre l'interprétation du LLM et le contrôle Prowler '{ctrl_label}' : "
            f"le LLM présente la configuration comme conforme ou positive "
            f"(\"{primary_llm_claim}\") "
            f"alors que le constat du contrôle en échec indique "
            f"\"{status_detail}\"."
        )
        return [(mismatch_desc, primary_llm_claim)]

    # Cas 2 : règle d'interdiction Prowler ("no_..." / "does not allow...")
    # dont le LLM interprète le titre normatif comme un état réellement sécurisé.
    rule_and_title = f"{rule_id or ''} {title} {description}".strip()
    is_prohibition_rule = _matches_any(rule_and_title, _PROWLER_PROHIBITION_RULE_PATTERNS)
    llm_contradictions = _normalize_text_list(llm_proposal.get("contradictions"))
    has_severity_vs_positive_confusion = any(
        _matches_any(c, _LLM_COMPLIANT_INTERPRETATION_PATTERNS)
        or bool(re.search(r"\b(?:positive\s+security|does\s+not\s+allow|bonne\s+pratique)\b", c, re.IGNORECASE))
        for c in llm_contradictions
    )

    if is_prohibition_rule and has_severity_vs_positive_confusion:
        mismatch_desc = (
            f"Mauvaise interprétation probable du contrôle Prowler '{ctrl_label}' : "
            "pour un finding Prowler en échec (FAIL), le titre décrit la règle attendue et non "
            "l'état observé, mais le LLM conclut que la configuration est positive "
            f"(\"{primary_llm_claim}\")."
        )
        return [(mismatch_desc, primary_llm_claim)]

    return []


def _detect_control_misinterpretation(
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
    llm_proposal: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Cas C — Détecte une mauvaise interprétation d'un contrôle Prowler (-> RAG)."""
    control_ctx_raw = (
        factors.get("control_context")
        or factors.get("prowler_control")
        or factors.get("control_definition")
    )
    if not control_ctx_raw:
        return []

    control_ctx: Dict[str, Any] = (
        dict(control_ctx_raw)
        if isinstance(control_ctx_raw, Mapping)
        else {"definition": str(control_ctx_raw)}
    )
    control_name = (
        _safe_optional_str(control_ctx.get("check_id"))
        or _safe_optional_str(control_ctx.get("control_name"))
        or _safe_optional_str(control_ctx.get("title"))
        or rule_id
    )

    llm_summary = _safe_optional_str(llm_proposal.get("global_summary"))
    detected_mismatches: List[Tuple[str, Optional[str]]] = []

    for msg in _normalize_text_list(factors.get("control_misinterpretations")):
        detected_mismatches.append(
            (msg, _extract_llm_claim_from_mismatch(msg, control_name, llm_summary))
        )

    for note in _normalize_text_list(factors.get("validation_notes")):
        if _matches_any(note, _CONTROL_MISINTERPRETATION_PATTERNS):
            detected_mismatches.append(
                (note, _extract_llm_claim_from_mismatch(note, control_name, llm_summary))
            )

    if not detected_mismatches:
        for ctx_msg, ctx_llm_claim in _detect_contextual_control_misinterpretation(
            rule_id=rule_id,
            control_name=control_name,
            control_ctx=control_ctx,
            factors=factors,
            llm_proposal=llm_proposal,
        ):
            detected_mismatches.append((ctx_msg, ctx_llm_claim))

    alerts: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()

    control_definition = (
        control_ctx.get("description")
        or control_ctx.get("definition")
        or control_ctx.get("title")
    )

    for message, extracted_llm_claim in detected_mismatches:
        if _is_empty_or_neutral(message):
            continue

        norm_key = _normalize_for_hash(message)
        if norm_key in seen_keys:
            continue
        seen_keys.add(norm_key)

        element_entry: Dict[str, Any] = {
            "control_id": rule_id,
            "control_name": control_name,
            "reported_mismatch": message,
            "control_definition": control_definition,
            "control_title": control_ctx.get("title"),
            "control_status_detail": control_ctx.get("status_detail"),
            "llm_global_summary": llm_summary,
        }
        if extracted_llm_claim:
            element_entry["llm_claim"] = extracted_llm_claim

        elements_to_verify: List[Dict[str, Any]] = [element_entry]

        alert_id = _build_stable_alert_id(
            target_ref=target_ref,
            alert_type=ALERT_CONTROL_MISINTERPRETATION,
            discriminator=norm_key,
        )
        alerts.append(
            {
                "alert_id": alert_id,
                "alert_type": ALERT_CONTROL_MISINTERPRETATION,
                "target_ref": target_ref,
                "resource_id": resource_id,
                "rule_id": rule_id,
                "control_name": control_name,
                "description": message,
                "evidence_to_verify": elements_to_verify,
                "missing_information": [],
                "verification_route": ROUTE_RAG,
                "alert_status": ALERT_STATUS_PENDING_RAG,
                "recommended_action": ACTION_VERIFY_CONTROL_WITH_RAG,
                "verification_required": True,
                "human_review_required": False,
            }
        )

    return alerts


def _detect_insufficient_information(
    target_ref: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
    llm_proposal: Dict[str, Any],
    collection_ctx: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Cas D — Détecte les données AWS manquantes, regroupe les doublons fonctionnels et route sans RAG."""
    raw_messages: List[str] = []
    raw_messages.extend(_normalize_text_list(llm_proposal.get("uncertainties")))
    raw_messages.extend(_normalize_text_list(factors.get("uncertainties")))
    raw_messages.extend(_normalize_text_list(factors.get("missing_data")))
    raw_messages.extend(_normalize_text_list(factors.get("missing_information")))

    for note in _normalize_text_list(factors.get("validation_notes")):
        if (
            not _matches_any(note, _UNSUPPORTED_EVIDENCE_PATTERNS)
            and not _is_score_adjustment_warning(note)
            and not _matches_any(note, _CONTROL_MISINTERPRETATION_PATTERNS)
        ):
            raw_messages.append(note)

    seen_message_keys: set[str] = set()
    grouped_entries: Dict[Tuple[Optional[str], Optional[str], str, str], Dict[str, Any]] = {}

    for message in raw_messages:
        if _is_empty_or_neutral(message):
            continue
        if not _matches_any(message, _MISSING_INFO_PATTERNS):
            continue

        norm_key = _normalize_for_hash(message)
        if norm_key in seen_message_keys:
            continue
        seen_message_keys.add(norm_key)

        routing = _evaluate_agent1_collection_feasibility(
            message=message,
            resource_id=resource_id,
            rule_id=rule_id,
            factors=factors,
            collection_ctx=collection_ctx,
        )

        req = routing["collection_request"]
        effective_resource = (
            req["target_resource"]
            if isinstance(req, dict) and req.get("target_resource")
            else resource_id
        )
        group_key = (
            routing["service"],
            effective_resource,
            routing["verification_route"],
            routing["alert_status"],
        )

        if group_key not in grouped_entries:
            grouped_entries[group_key] = {
                "descriptions": [message],
                "norm_keys": [norm_key],
                "missing_information": list(routing["missing_information"]),
                "verification_route": routing["verification_route"],
                "alert_status": routing["alert_status"],
                "recommended_action": routing["recommended_action"],
                "verification_required": routing["verification_required"],
                "human_review_required": routing["human_review_required"],
                "collection_request": dict(req) if isinstance(req, dict) else None,
                "inconclusive_reasons": (
                    [routing["inconclusive_reason"]]
                    if routing.get("inconclusive_reason")
                    else []
                ),
            }
            if isinstance(grouped_entries[group_key]["collection_request"], dict):
                grouped_req = grouped_entries[group_key]["collection_request"]
                grouped_req["permission_constraints"] = dict(
                    grouped_req["permission_constraints"]
                )
                if isinstance(grouped_req.get("run_cartography_args"), dict):
                    grouped_req["run_cartography_args"] = {
                        k: (list(v) if isinstance(v, list) else v)
                        for k, v in grouped_req["run_cartography_args"].items()
                    }
        else:
            entry = grouped_entries[group_key]
            if message not in entry["descriptions"]:
                entry["descriptions"].append(message)
            entry["norm_keys"].append(norm_key)
            entry["missing_information"] = list(
                dict.fromkeys(entry["missing_information"] + list(routing["missing_information"]))
            )
            reason_val = routing.get("inconclusive_reason")
            if reason_val and reason_val not in entry["inconclusive_reasons"]:
                entry["inconclusive_reasons"].append(reason_val)

            if isinstance(entry["collection_request"], dict) and isinstance(req, dict):
                existing_req = entry["collection_request"]
                existing_req["boto3_operations"] = list(
                    dict.fromkeys(existing_req["boto3_operations"] + list(req["boto3_operations"]))
                )
                existing_req["requested_information"] = list(
                    dict.fromkeys(
                        existing_req["requested_information"] + list(req["requested_information"])
                    )
                )
                existing_req["expected_properties"] = list(
                    dict.fromkeys(
                        existing_req["expected_properties"] + list(req["expected_properties"])
                    )
                )
                existing_req["reason"] = " ; ".join(entry["descriptions"])

                existing_perms = existing_req["permission_constraints"]
                new_perms = req["permission_constraints"]
                existing_perms["required_iam_permissions"] = list(
                    dict.fromkeys(
                        list(existing_perms["required_iam_permissions"])
                        + list(new_perms["required_iam_permissions"])
                    )
                )
                if new_perms.get("verification_basis") and new_perms["verification_basis"] not in str(
                    existing_perms.get("verification_basis", "")
                ):
                    bases = [
                        b
                        for b in (
                            existing_perms.get("verification_basis"),
                            new_perms.get("verification_basis"),
                        )
                        if b
                    ]
                    existing_perms["verification_basis"] = ", ".join(dict.fromkeys(bases))

                if req.get("known_collector_limitations"):
                    existing_limits = list(existing_req.get("known_collector_limitations", []))
                    existing_req["known_collector_limitations"] = list(
                        dict.fromkeys(existing_limits + list(req["known_collector_limitations"]))
                    )

    alerts: List[Dict[str, Any]] = []
    for entry in grouped_entries.values():
        combined_description = " ; ".join(entry["descriptions"])
        discriminator = (
            entry["norm_keys"][0]
            if len(entry["norm_keys"]) == 1
            else "|".join(sorted(entry["norm_keys"]))
        )
        alert_id = _build_stable_alert_id(
            target_ref=target_ref,
            alert_type=ALERT_INSUFFICIENT_INFORMATION,
            discriminator=discriminator,
        )

        alert_payload: Dict[str, Any] = {
            "alert_id": alert_id,
            "alert_type": ALERT_INSUFFICIENT_INFORMATION,
            "target_ref": target_ref,
            "resource_id": resource_id,
            "rule_id": rule_id,
            "description": combined_description,
            "evidence_to_verify": [],
            "missing_information": entry["missing_information"],
            "verification_route": entry["verification_route"],
            "alert_status": entry["alert_status"],
            "recommended_action": entry["recommended_action"],
            "verification_required": entry["verification_required"],
            "human_review_required": entry["human_review_required"],
            "collection_request": entry["collection_request"],
        }
        if entry["inconclusive_reasons"]:
            alert_payload["inconclusive_reason"] = " ; ".join(entry["inconclusive_reasons"])

        alerts.append(alert_payload)

    return alerts


# ---------------------------------------------------------------------------
# Évaluation stricte de la faisabilité d'une collecte ciblée par Agent 1
# ---------------------------------------------------------------------------


def _evaluate_agent1_collection_feasibility(
    *,
    message: str,
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
    collection_ctx: Dict[str, Any],
) -> Dict[str, Any]:
    """Détermine si Agent 1 peut réellement collecter la donnée manquante.

    Principes appliqués :
    1. Ne jamais déclencher le RAG.
    2. Vérifier d'abord les refus de permissions ou erreurs techniques déjà
       enregistrés (codes ``ACCESS_DENIED_CODES``, ``status == "DENIED"`` ou
       ``"ERROR"`` dans ``service_statuses`` / ``errors`` d'Agent 1) -> blocage
       technique ``UNVERIFIABLE_TECHNICAL`` (``ROUTE_NONE``,
       ``verification_required=False``, ``human_review_required=False``).
    3. Identifier le service AWS et les opérations Boto3 précises requises, puis
       vérifier qu'ils figurent dans ``AGENT1_COLLECTOR_CAPABILITIES`` (les 7
       collecteurs réels d'Agent 1). Si le service ou l'attribut n'est pas
       collecté par Agent 1 -> ``HUMAN_REVIEW_REQUIRED`` (``ROUTE_HUMAN_REVIEW``,
       ``verification_required=True``, ``human_review_required=True``).
    4. Ne JAMAIS supposer une permission disponible par défaut parce qu'aucune
       erreur n'a été signalée : la collecte ciblée n'est demandée que si la
       disponibilité des permissions est explicitement attestée dans le contexte
       (ex. opération ou service pertinent déjà ``COMPLETED`` dans
       ``service_statuses``, ou permissions explicitement accordées dans
       ``granted_permissions`` / ``permissions_confirmed``) ET qu'une ressource
       ciblable ou opération de compte est identifiée. À défaut d'attestation
       explicite -> ``HUMAN_REVIEW_REQUIRED`` (``ROUTE_HUMAN_REVIEW``,
       statut d'évaluation ``INCONCLUSIVE``).
    """
    service = _infer_aws_service(resource_id=resource_id, rule_id=rule_id, message=message, factors=factors)
    inferred_specs = _infer_target_operations_and_fields(
        service=service,
        resource_id=resource_id,
        rule_id=rule_id,
        message=message,
    )
    missing_items = inferred_specs["missing_information"]

    # 1. Refus de permission explicite dans le message ou dans les erreurs/statuts d'Agent 1
    permission_denial = _find_permission_denial(
        service=service,
        operations=inferred_specs["operations"],
        message=message,
        collection_ctx=collection_ctx,
    )
    if permission_denial is not None:
        return {
            "service": service,
            "verification_route": ROUTE_NONE,
            "alert_status": ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER,
            "verification_required": False,
            "human_review_required": False,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": permission_denial,
        }

    # 2. Impossibilité technique explicite (erreur technique AWS/région, ressource supprimée ou hors compte)
    technical_blocker = _find_technical_blocker(
        service=service,
        operations=inferred_specs["operations"],
        message=message,
        collection_ctx=collection_ctx,
    )
    if technical_blocker is not None:
        return {
            "service": service,
            "verification_route": ROUTE_NONE,
            "alert_status": ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER,
            "verification_required": False,
            "human_review_required": False,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": technical_blocker,
        }

    # 3. Vérification des capacités réelles des collecteurs existants d'Agent 1
    if not service:
        return {
            "service": None,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": (
                "Impossible d'identifier avec certitude le service AWS concerné pour "
                "formuler une collecte ciblée Agent 1 ; vérification humaine requise."
            ),
        }

    if service not in AGENT1_COLLECTOR_CAPABILITIES:
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": (
                f"Le service AWS '{service}' n'est pas pris en charge par les collecteurs "
                f"Boto3 existants d'Agent 1 ({', '.join(AGENT1_SUPPORTED_SERVICES)}) ; "
                "vérification humaine requise."
            ),
        }

    if inferred_specs["unsupported_by_agent1_reason"]:
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": inferred_specs["unsupported_by_agent1_reason"],
        }

    # Pour éviter tout rescan complet de l'inventaire AWS, une ressource cible (ou politique globale de compte) doit être connue
    is_account_singleton = "get_account_password_policy" in inferred_specs["operations"]
    if not resource_id and not is_account_singleton:
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": (
                "Aucun identifiant de ressource précis (resource_id) n'est disponible "
                "pour cibler la collecte sans relancer tout l'inventaire AWS ; vérification humaine requise."
            ),
        }

    # 3-bis. Données internes à Agent 2 (diff de DRIFT ou description Prowler manquants)
    # qu'un nouveau scan Boto3 d'Agent 1 ne peut pas reconstituer.
    if re.search(
        r"(?:description\s+d[eé]taill[eé]e\s+du\s+finding\s+absente|"
        r"d[eé]tails\s+de\s+la\s+modification\s*\(diff\)\s+absents\s+ou\s+invalides)",
        message,
        flags=re.IGNORECASE,
    ):
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": [message],
            "collection_request": None,
            "inconclusive_reason": (
                f"Donnée d'analyse Agent 2 manquante ou invalide ({message}) : "
                "une collecte Boto3 d'Agent 1 ne peut pas reconstituer un export Prowler "
                "incomplet ni l'historique de diff d'une baseline ; vérification humaine requise."
            ),
        }

    # 3-ter. Limite structurelle d'Agent 1 sur les politiques IAM gérées par AWS :
    # _collect_iam_resources() appelle list_policies(Scope="Local"). Relancer Agent 1
    # sur 'iam' ne collectera jamais arn:aws:iam::aws:policy/... -> revue humaine directe.
    is_aws_managed_policy = (
        service == "iam"
        and "list_policies" in inferred_specs["operations"]
        and isinstance(resource_id, str)
        and resource_id.strip().lower().startswith("arn:aws:iam::aws:policy/")
    )
    if is_aws_managed_policy and not _iam_detailed_enabled():
        aws_managed_policy_limit = (
            "Limite connue d'Agent 1 (non modifié) : list_policies() utilise Scope='Local', "
            f"donc la politique gérée par AWS '{resource_id.strip()}' n'est pas collectée ; "
            "vérification humaine requise."
        )
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": aws_managed_policy_limit,
        }

    # Vérification de la région si le collecteur d'Agent 1 est régional
    capability = AGENT1_COLLECTOR_CAPABILITIES[service]
    target_region = _resolve_target_region(resource_id, factors, collection_ctx)
    if capability["regional"] and not target_region and collection_ctx.get("regions_explicitly_empty"):
        return {
            "service": service,
            "verification_route": ROUTE_NONE,
            "alert_status": ALERT_STATUS_UNVERIFIABLE_TECHNICAL,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_TECHNICAL_BLOCKER,
            "verification_required": False,
            "human_review_required": False,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": (
                f"Aucune région AWS n'est configurée pour le collecteur régional '{service}'."
            ),
        }

    # 3-quater. Détection d'une collecte déjà exécutée avec succès (COMPLETED) dans le même run
    # sur le même service et la même région alors que la ressource est explicitement absente
    # du snapshot ("Aucune ressource Boto3 ne correspond à...") -> évite une boucle infinie.
    already_scanned_reason = _check_already_scanned_but_missing(
        service=service,
        is_regional=bool(capability["regional"]),
        target_region=target_region,
        operations=inferred_specs["operations"],
        message=message,
        collection_ctx=collection_ctx,
    )
    if already_scanned_reason is not None:
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": already_scanned_reason,
        }

    # 4. Vérification STRICTE des permissions : ne jamais présumer qu'une permission est disponible
    # simplement parce qu'aucune erreur n'a été signalée.
    required_permissions = inferred_specs["required_permissions"]
    perm_confirmed, perm_evidence = _are_permissions_explicitly_confirmed(
        service=service,
        operations=inferred_specs["operations"],
        required_permissions=required_permissions,
        collection_ctx=collection_ctx,
    )
    if not perm_confirmed:
        return {
            "service": service,
            "verification_route": ROUTE_HUMAN_REVIEW,
            "alert_status": ALERT_STATUS_HUMAN_REVIEW_REQUIRED,
            "recommended_action": ACTION_MARK_INCONCLUSIVE_MANUAL_REVIEW,
            "verification_required": True,
            "human_review_required": True,
            "missing_information": missing_items,
            "collection_request": None,
            "inconclusive_reason": (
                f"Disponibilité des permissions IAM ({', '.join(required_permissions)}) "
                f"non confirmée dans les statuts de collecte pour le service '{service}' "
                "(aucune supposition de permission autorisée sans attestation explicite) ; "
                "vérification humaine requise."
            ),
        }

    # Situation 1 validée : collecte complémentaire par Agent 1 possible.
    # Aligné sur la signature réelle de run_cartography(services=..., regions=...) d'Agent 1
    # tout en précisant target_resource pour le filtrage post-collecte.
    target_resource = resource_id or "account-password-policy"
    cartography_regions = (
        [target_region] if capability["regional"] and target_region else None
    )
    collection_request: Dict[str, Any] = {
        "target_resource": target_resource,
        "aws_service": service,
        "region": target_region,
        "run_cartography_args": {
            "services": [service],
            "regions": cartography_regions,
        },
        "boto3_operations": list(inferred_specs["operations"]),
        "requested_information": list(missing_items),
        "expected_properties": list(inferred_specs["properties"]),
        "reason": message,
        "permission_constraints": {
            "required_iam_permissions": list(required_permissions),
            "permissions_verified": True,
            "verification_basis": perm_evidence,
        },
        "scope": "TARGETED_SERVICE_AND_REGION",
        "full_inventory_rescan": False,
        "next_step_after_collection": "AGENT3_REEVALUATION",
    }

    return {
        "service": service,
        "verification_route": ROUTE_AGENT1_COLLECTION,
        "alert_status": ALERT_STATUS_PENDING_COLLECTION,
        "recommended_action": ACTION_REQUEST_AGENT1_TARGETED_COLLECTION,
        "verification_required": True,
        "human_review_required": False,
        "missing_information": missing_items,
        "collection_request": collection_request,
        "inconclusive_reason": None,
    }


def _extract_run_collection_context(agent3_result: Dict[str, Any]) -> Dict[str, Any]:
    """Extrait les métadonnées de collecte d'Agent 1 éventuellement attachées au résultat global."""
    cartography = (
        agent3_result.get("cartography")
        if isinstance(agent3_result.get("cartography"), dict)
        else agent3_result.get("collection_context")
        if isinstance(agent3_result.get("collection_context"), dict)
        else {}
    )

    service_statuses = (
        agent3_result.get("service_statuses")
        if isinstance(agent3_result.get("service_statuses"), dict)
        else cartography.get("service_statuses")
        if isinstance(cartography.get("service_statuses"), dict)
        else {}
    )
    errors = (
        agent3_result.get("errors")
        if isinstance(agent3_result.get("errors"), list)
        else agent3_result.get("collection_errors")
        if isinstance(agent3_result.get("collection_errors"), list)
        else cartography.get("errors")
        if isinstance(cartography.get("errors"), list)
        else []
    )
    scan_metadata = (
        agent3_result.get("scan_metadata")
        if isinstance(agent3_result.get("scan_metadata"), dict)
        else cartography.get("scan_metadata")
        if isinstance(cartography.get("scan_metadata"), dict)
        else {}
    )
    granted_permissions = _normalize_permission_set(
        agent3_result.get("granted_permissions") or cartography.get("granted_permissions")
    )
    denied_permissions = _normalize_permission_set(
        agent3_result.get("denied_permissions") or cartography.get("denied_permissions")
    )

    regions_val = scan_metadata.get("regions")
    regions_explicitly_empty = isinstance(regions_val, list) and len(regions_val) == 0

    return {
        "service_statuses": service_statuses,
        "errors": [e for e in errors if isinstance(e, dict)],
        "scan_metadata": scan_metadata,
        "granted_permissions": granted_permissions,
        "denied_permissions": denied_permissions,
        "permissions_status": {},
        "regions_explicitly_empty": regions_explicitly_empty,
    }


def _merge_collection_contexts(
    run_ctx: Dict[str, Any],
    assessment: Dict[str, Any],
    factors: Dict[str, Any],
) -> Dict[str, Any]:
    """Fusionne le contexte de collecte du run avec celui propre à l'assessment/factors."""
    local_ctx = (
        factors.get("collection_context")
        if isinstance(factors.get("collection_context"), dict)
        else assessment.get("collection_context")
        if isinstance(assessment.get("collection_context"), dict)
        else {}
    )

    service_statuses: Dict[str, Any] = dict(run_ctx.get("service_statuses", {}))
    for candidate in (
        local_ctx.get("service_statuses"),
        factors.get("service_statuses"),
    ):
        if isinstance(candidate, dict):
            service_statuses.update(candidate)

    # Support d'un statut unitaire factors["collection_status"] (ex. {"service": "ec2", "status": "COMPLETED", ...})
    single_status = factors.get("collection_status") or local_ctx.get("collection_status")
    if isinstance(single_status, dict):
        svc = _safe_optional_str(single_status.get("service"))
        if svc:
            service_statuses[svc.lower()] = single_status

    errors: List[Dict[str, Any]] = list(run_ctx.get("errors", []))
    for err_source in (
        local_ctx.get("errors"),
        local_ctx.get("collection_errors"),
        factors.get("collection_errors"),
        factors.get("errors"),
    ):
        if isinstance(err_source, list):
            errors.extend(e for e in err_source if isinstance(e, dict))

    single_err = factors.get("boto3_error") or local_ctx.get("boto3_error")
    if isinstance(single_err, dict):
        errors.append(single_err)

    granted = set(run_ctx.get("granted_permissions", set()))
    granted |= _normalize_permission_set(local_ctx.get("granted_permissions"))
    granted |= _normalize_permission_set(factors.get("granted_permissions"))

    denied = set(run_ctx.get("denied_permissions", set()))
    denied |= _normalize_permission_set(local_ctx.get("denied_permissions"))
    denied |= _normalize_permission_set(factors.get("denied_permissions"))

    permissions_status: Dict[str, Any] = {}
    for perm_map in (
        local_ctx.get("permissions_status"),
        factors.get("permissions_status"),
    ):
        if isinstance(perm_map, dict):
            permissions_status.update(perm_map)

    scan_metadata = dict(run_ctx.get("scan_metadata", {}))
    if isinstance(local_ctx.get("scan_metadata"), dict):
        scan_metadata.update(local_ctx["scan_metadata"])

    regions_val = scan_metadata.get("regions")
    regions_explicitly_empty = (
        isinstance(regions_val, list) and len(regions_val) == 0
    ) or bool(run_ctx.get("regions_explicitly_empty"))

    return {
        "service_statuses": service_statuses,
        "errors": errors,
        "scan_metadata": scan_metadata,
        "granted_permissions": granted,
        "denied_permissions": denied,
        "permissions_status": permissions_status,
        "regions_explicitly_empty": regions_explicitly_empty,
    }


def _find_permission_denial(
    *,
    service: Optional[str],
    operations: Sequence[str],
    message: str,
    collection_ctx: Dict[str, Any],
) -> Optional[str]:
    """Vérifie si un refus de permission AWS est établi dans le message ou dans les erreurs/statuts Agent 1."""
    if _matches_any(message, _PERMISSION_DENIED_TEXT_PATTERNS):
        return f"Accès AWS refusé signalé dans l'évaluation : {message}"

    # Permissions explicitement refusées
    denied_perms: Set[str] = collection_ctx.get("denied_permissions", set())
    if service and service in AGENT1_COLLECTOR_CAPABILITIES and denied_perms:
        cap_perms = {p.lower() for p in AGENT1_COLLECTOR_CAPABILITIES[service]["iam_permissions"]}
        blocked = sorted(denied_perms & (cap_perms | {f"{service}:*", "*"}))
        if blocked:
            return f"Permissions IAM refusées pour '{service}' : {', '.join(blocked)}."

    perm_status_map: Dict[str, Any] = collection_ctx.get("permissions_status", {})
    if service and perm_status_map:
        svc_perm_state = perm_status_map.get(service)
        if isinstance(svc_perm_state, str) and svc_perm_state.strip().upper() in {
            "DENIED",
            "FORBIDDEN",
            "UNAUTHORIZED",
            "INSUFFICIENT",
        }:
            return f"Statut de permission '{svc_perm_state}' pour le service AWS '{service}'."
        if svc_perm_state is False:
            return f"Permissions marquées indisponibles pour le service AWS '{service}'."

    # Inspection des erreurs normalisées d'Agent 1 (_record_error)
    for err in collection_ctx.get("errors", []):
        err_service = (_safe_optional_str(err.get("service")) or "").lower()
        if service and err_service and err_service != service:
            continue
        err_op = _safe_optional_str(err.get("operation"))
        if operations and err_op and err_op not in operations and err_op != "collector":
            # Si l'erreur DENIED porte sur l'opération de listing parente (ex. list_buckets, describe_instances), elle bloque aussi
            parent_ops = {"list_buckets", "list_keys", "describe_trails", "describe_instances"}
            if err_op not in parent_ops:
                continue
        err_status = (_safe_optional_str(err.get("status")) or "").upper()
        err_code = _safe_optional_str(err.get("error_code")) or ""
        err_msg = _safe_optional_str(err.get("message")) or ""
        if (
            err_status == "DENIED"
            or err_code in AGENT1_ACCESS_DENIED_CODES
            or _matches_any(f"{err_code} {err_msg}", _PERMISSION_DENIED_TEXT_PATTERNS)
        ):
            detail = f"{err_service or service}.{err_op or 'unknown'} ({err_code or 'DENIED'})"
            return f"Refus de permission AWS enregistré par Agent 1 sur {detail} : {err_msg or 'accès refusé'}."

    # Inspection de service_statuses d'Agent 1
    if service:
        svc_record = collection_ctx.get("service_statuses", {}).get(service)
        if isinstance(svc_record, dict):
            for op_rec in svc_record.get("operations", []) if isinstance(svc_record.get("operations"), list) else []:
                if not isinstance(op_rec, dict):
                    continue
                op_name = _safe_optional_str(op_rec.get("operation"))
                op_status = (_safe_optional_str(op_rec.get("status")) or "").upper()
                if op_status == "DENIED" and (not operations or not op_name or op_name in operations):
                    return (
                        f"L'opération Boto3 '{service}.{op_name}' a échoué avec le statut DENIED lors du scan Agent 1."
                    )
            svc_status = (_safe_optional_str(svc_record.get("status")) or "").upper()
            if svc_status == "DENIED" and not svc_record.get("operations"):
                return f"Le collecteur Agent 1 pour le service '{service}' a le statut DENIED."
        elif isinstance(svc_record, str) and svc_record.strip().upper() == "DENIED":
            return f"Le service '{service}' a le statut DENIED dans la cartographie Agent 1."

    return None


def _find_technical_blocker(
    *,
    service: Optional[str],
    operations: Sequence[str],
    message: str,
    collection_ctx: Dict[str, Any],
) -> Optional[str]:
    """Détecte une erreur technique non liée aux permissions (ex. erreur réseau/région, ressource supprimée)."""
    if _matches_any(message, _TECHNICAL_IMPOSSIBILITY_TEXT_PATTERNS):
        return f"Impossibilité technique identifiée : {message}"

    for err in collection_ctx.get("errors", []):
        err_service = (_safe_optional_str(err.get("service")) or "").lower()
        if service and err_service and err_service != service:
            continue
        err_op = _safe_optional_str(err.get("operation"))
        if operations and err_op and err_op not in operations and err_op not in {"resolve_region", "collector"}:
            continue
        err_status = (_safe_optional_str(err.get("status")) or "").upper()
        err_code = _safe_optional_str(err.get("error_code")) or "ERROR"
        err_msg = _safe_optional_str(err.get("message")) or "échec technique lors de la collecte"
        if err_status == "ERROR":
            return (
                f"Erreur technique enregistrée par Agent 1 sur "
                f"{err_service or service or 'aws'}.{err_op or 'operation'} ({err_code}) : {err_msg}."
            )

    if service:
        svc_record = collection_ctx.get("service_statuses", {}).get(service)
        if isinstance(svc_record, dict):
            for op_rec in svc_record.get("operations", []) if isinstance(svc_record.get("operations"), list) else []:
                if not isinstance(op_rec, dict):
                    continue
                op_name = _safe_optional_str(op_rec.get("operation"))
                op_status = (_safe_optional_str(op_rec.get("status")) or "").upper()
                if op_status == "ERROR" and (not operations or not op_name or op_name in operations):
                    return (
                        f"L'opération Boto3 '{service}.{op_name}' est en statut ERROR dans Agent 1."
                    )
            svc_status = (_safe_optional_str(svc_record.get("status")) or "").upper()
            if svc_status in {"ERROR", "NOT_APPLICABLE"} and not svc_record.get("operations"):
                return f"Le service '{service}' est en statut {svc_status} dans Agent 1."

    return None


def _are_permissions_explicitly_confirmed(
    *,
    service: str,
    operations: Sequence[str],
    required_permissions: Sequence[str],
    collection_ctx: Dict[str, Any],
) -> Tuple[bool, str]:
    """Vérifie que les permissions nécessaires sont EXPLICITEMENT confirmées disponibles.

    L'absence d'erreur ne vaut JAMAIS confirmation de permission : en l'absence
    de preuve positive dans ``granted_permissions``, ``permissions_status`` ou
    ``service_statuses`` (opération(s) ``COMPLETED``), retourne ``(False, "")``.
    """
    # 1. Permissions IAM explicitement listées comme accordées
    granted: Set[str] = collection_ctx.get("granted_permissions", set())
    if granted and required_permissions:
        if "*" in granted or f"{service}:*" in granted or all(
            perm.lower() in granted for perm in required_permissions
        ):
            return True, "granted_permissions"

    # 2. Attestation explicite dans permissions_status
    perm_status_map: Dict[str, Any] = collection_ctx.get("permissions_status", {})
    if service in perm_status_map:
        state = perm_status_map[service]
        if state is True or (
            isinstance(state, str)
            and state.strip().upper() in {"GRANTED", "ALLOWED", "AVAILABLE", "OK", "CONFIRMED"}
        ):
            return True, f"permissions_status[{service}]={state}"

    # 3. Preuve d'exécution réussie (COMPLETED) dans service_statuses d'Agent 1
    svc_record = collection_ctx.get("service_statuses", {}).get(service)
    if isinstance(svc_record, dict):
        op_records = (
            [op for op in svc_record.get("operations", []) if isinstance(op, dict)]
            if isinstance(svc_record.get("operations"), list)
            else []
        )
        if op_records and operations:
            completed_ops = {
                _safe_optional_str(op.get("operation"))
                for op in op_records
                if (_safe_optional_str(op.get("status")) or "").upper() == "COMPLETED"
            }
            if all(req_op in completed_ops for req_op in operations):
                return True, f"service_statuses.{service}.operations COMPLETED"
            # Si une liste d'opérations explicite est présente et ne confirme pas toutes
            # les opérations requises, ne jamais retomber sur svc_status == "COMPLETED".
            return False, ""

        svc_status = (_safe_optional_str(svc_record.get("status")) or "").upper()
        if svc_status == "COMPLETED":
            return True, f"service_statuses.{service}.status=COMPLETED"
    elif isinstance(svc_record, str) and svc_record.strip().upper() == "COMPLETED":
        return True, f"service_statuses.{service}=COMPLETED"

    return False, ""


def _check_already_scanned_but_missing(
    *,
    service: str,
    is_regional: bool,
    target_region: Optional[str],
    operations: Sequence[str],
    message: str,
    collection_ctx: Dict[str, Any],
) -> Optional[str]:
    """Détecte si Agent 1 a déjà scanné avec succès ce service/région alors que la ressource reste introuvable.

    Ne déclenche un blocage vers ``HUMAN_REVIEW`` que lorsque :
    1. Le message signale explicitement que la ressource entière n'a pas été trouvée
       dans le snapshot Boto3 d'Agent 1 (ex. ``"Aucune ressource Boto3 ne correspond à '...'"``) ;
    2. ``scan_metadata`` est renseigné pour ce run (indiquant un vrai contexte de run Agent 1/Agent 3) ;
    3. Le collecteur ``service`` est déjà ``COMPLETED`` (y compris les opérations requises) ;
    4. Pour un service régional, ``target_region`` fait déjà partie des régions effectivement
       scannées dans ``scan_metadata["regions"]`` (ou ``scan_metadata["region"]``). Si la
       ressource se trouve dans une région non encore scannée (ex. ``us-east-1`` alors que
       seul ``eu-west-3`` a été scanné), retourne ``None`` pour autoriser la collecte sur
       cette nouvelle région.
    """
    is_whole_resource_not_found = bool(
        re.search(
            r"(?:aucune\s+ressource\s+boto3\s+ne\s+correspond\s+[àa]|"
            r"absente?s?\s+du\s+snapshot\s+boto3|"
            r"ressource\s+boto3\s+introuvable)",
            message,
            flags=re.IGNORECASE,
        )
    )
    if not is_whole_resource_not_found:
        return None

    scan_meta = collection_ctx.get("scan_metadata")
    if not isinstance(scan_meta, dict) or not scan_meta:
        return None

    svc_record = collection_ctx.get("service_statuses", {}).get(service)
    if not isinstance(svc_record, dict):
        return None

    svc_status = (_safe_optional_str(svc_record.get("status")) or "").upper()
    if svc_status != "COMPLETED":
        return None

    op_records = (
        [op for op in svc_record.get("operations", []) if isinstance(op, dict)]
        if isinstance(svc_record.get("operations"), list)
        else []
    )
    if op_records and operations:
        completed_ops = {
            _safe_optional_str(op.get("operation"))
            for op in op_records
            if (_safe_optional_str(op.get("status")) or "").upper() == "COMPLETED"
        }
        if not all(req_op in completed_ops for req_op in operations):
            return None

    if is_regional:
        scanned_regions: Set[str] = set()
        raw_regions = scan_meta.get("regions")
        if isinstance(raw_regions, list):
            for r in raw_regions:
                r_str = _safe_optional_str(r)
                if r_str:
                    scanned_regions.add(r_str.lower())
        single_reg = _safe_optional_str(scan_meta.get("region"))
        if single_reg:
            scanned_regions.add(single_reg.lower())

        # Si aucune région scannée n'est documentée ou si la ressource est dans une autre région,
        # une collecte ciblée sur target_region reste pertinente.
        if not scanned_regions or not target_region or target_region.lower() not in scanned_regions:
            return None

    region_info = f" (région '{target_region}')" if is_regional and target_region else ""
    return (
        f"Le collecteur Agent 1 pour le service '{service}'{region_info} a déjà été exécuté "
        "avec le statut COMPLETED lors de ce run sans trouver la ressource correspondante "
        "(ressource potentiellement supprimée, hors périmètre du collecteur ou identifiant divergent) ; "
        "relancer la même collecte serait redondant, vérification humaine requise."
    )


def _infer_primary_resource_service(
    *,
    resource_id: Optional[str],
    rule_id: Optional[str],
    factors: Dict[str, Any],
) -> Optional[str]:
    """Identifie le service AWS principal de la ressource évaluée (FINDING ou DRIFT)."""
    explicit_svc = _safe_optional_str(factors.get("service") or factors.get("aws_service"))
    if explicit_svc:
        return explicit_svc.lower()

    # Support des DRIFTs d'Agent 2 / Agent 3 : resource_type de la forme "AWS::S3::Bucket", "AWS::Logs::LogGroup", etc.
    resource_type = _safe_optional_str(factors.get("resource_type"))
    if resource_type and "::" in resource_type:
        parts = resource_type.split("::")
        if len(parts) >= 2 and parts[0].upper() == "AWS" and parts[1].strip():
            rt_svc = parts[1].strip().lower()
            rt_alias = {"cloudwatch": "logs", "awslambda": "lambda", "vpc": "ec2"}
            return rt_alias.get(rt_svc, rt_svc)

    # Depuis un ARN AWS standard : arn:partition:service:region:account:resource
    if resource_id and resource_id.startswith("arn:"):
        parts = resource_id.split(":")
        if len(parts) >= 3 and parts[2].strip():
            return parts[2].strip().lower()

    # Depuis les préfixes d'identifiants AWS typiques (EC2)
    if resource_id and re.match(r"^(?:i|vol|sg|vpc|subnet|acl|rtb)-[0-9a-fA-F]+$", resource_id):
        return "ec2"

    # Depuis le rule_id Prowler
    if rule_id:
        lowered_rule = rule_id.lower()
        normalized_rule = re.sub(r"^(?:prowler[-_])?(?:aws[-_])?", "", lowered_rule)
        prefix = re.split(r"[-_]", normalized_rule)[0]
        alias_map = {
            "cloudwatch": "logs",
            "awslambda": "lambda",
            "vpc": "ec2",
        }
        mapped_prefix = alias_map.get(prefix, prefix)
        if mapped_prefix in AGENT1_SUPPORTED_SERVICES or mapped_prefix in _KNOWN_UNSUPPORTED_AWS_SERVICES:
            return mapped_prefix

    return None


def _infer_aws_service(
    *,
    resource_id: Optional[str],
    rule_id: Optional[str],
    message: str,
    factors: Dict[str, Any],
) -> Optional[str]:
    """Déduit le service AWS à collecter sans détourner une ressource primaire vers un service cité en adjectif.

    Règle de priorité :
    1. Déterminer d'abord le service principal de la ressource (``factors['service']``,
       ``factors['resource_type']`` d'un DRIFT, ARN ``resource_id``, préfixe EC2, ``rule_id``).
    2. Si le message mentionne explicitement l'absence d'une ressource d'un *autre* service
       secondaire (ex. ``"Rôle IAM non trouvé..."`` ou ``"sur la clé de chiffrement KMS associée"``
       sur un volume EC2), cibler ce service secondaire — MAIS ne jamais détourner un bucket S3
       vers ``kms`` simplement parce que le message parle de ``"chiffrement KMS du bucket S3"``.
    3. À défaut de service principal (ex. DRIFT sans ``resource_type`` ni ARN), utiliser les
       indices lexicaux du message.
    """
    msg_lower = message.lower()
    primary_svc = _infer_primary_resource_service(
        resource_id=resource_id,
        rule_id=rule_id,
        factors=factors,
    )

    # Si un service non supporté par Agent 1 est explicitement nommé dans le message
    for unsupported_svc in _KNOWN_UNSUPPORTED_AWS_SERVICES:
        if re.search(rf"\b{re.escape(unsupported_svc)}\b", msg_lower):
            if primary_svc is None or primary_svc == unsupported_svc:
                return unsupported_svc

    # Détection stricte d'une ressource secondaire d'un autre service explicitement visée par le message
    # (ex. sur un finding EC2 : "Rôle IAM non trouvé..." -> iam ; "clé KMS associée..." -> kms).
    secondary_resource_patterns: Tuple[Tuple[str, str], ...] = (
        (
            r"\b(?:r[oô]les?\s+iam|utilisateurs?\s+iam|politiques?\s+iam|inventaire\s+iam|"
            r"iam\s+(?:role|user|policy|inventory)|password\s+policy)\b",
            "iam",
        ),
        (
            r"\b(?:cl[eé]s?\s+(?:de\s+chiffrement\s+)?kms|kms\s+keys?|rotation\s+de\s+la\s+cl[eé]\s+kms|key\s+rotation)\b",
            "kms",
        ),
        (r"\b(?:trails?\s+cloudtrail|cloudtrail\s+trails?)\b", "cloudtrail"),
        (r"\b(?:cloudwatch\s+logs?|log\s+groups?|groupes?\s+de\s+logs?)\b", "logs"),
        (r"\b(?:fonctions?\s+lambda|lambda\s+functions?)\b", "lambda"),
        (
            r"\b(?:security\s+groups?|groupes?\s+de\s+s[eé]curit[eé]|sg-[0-9a-f]+|"
            r"instances?\s+ec2|volumes?\s+ebs|nacls?|network\s+acls?|route\s+tables?)\b",
            "ec2",
        ),
        (r"\b(?:buckets?\s+s3|s3\s+buckets?|public_access_block|publicaccessblock)\b", "s3"),
    )

    if primary_svc is not None:
        # Si le message mentionne explicitement le service primaire (ex. "bucket S3 ... chiffrement KMS"),
        # on conserve le service primaire !
        primary_mentioned = bool(
            (primary_svc == "s3" and re.search(r"\b(?:s3|buckets?)\b", msg_lower))
            or (primary_svc == "ec2" and re.search(r"\b(?:ec2|instances?|i-[0-9a-f]+|vol-[0-9a-f]+|sg-[0-9a-f]+|security\s+groups?)\b", msg_lower))
            or (primary_svc == "iam" and re.search(r"\b(?:iam|password[\s_-]?policy)\b", msg_lower))
            or (primary_svc == "kms" and re.search(r"\bkms\b", msg_lower))
            or (primary_svc == "logs" and re.search(r"\b(?:logs?|cloudwatch)\b", msg_lower))
            or (primary_svc == "lambda" and re.search(r"\blambda\b", msg_lower))
            or (primary_svc == "cloudtrail" and re.search(r"\b(?:cloudtrail|trails?)\b", msg_lower))
        )
        if not primary_mentioned:
            for pattern, candidate_svc in secondary_resource_patterns:
                if candidate_svc != primary_svc and re.search(pattern, msg_lower, flags=re.IGNORECASE):
                    return candidate_svc
        return primary_svc

    # Aucun service primaire déductible des métadonnées : inférence lexicale complète depuis le message
    explicit_message_services: Tuple[Tuple[str, str], ...] = (
        (r"\b(?:iam|password\s+policy|r[oô]les?|utilisateurs?|users?|groups?|managed\s+polic(?:y|ies))\b", "iam"),
        (r"\b(?:s3|buckets?|public_access_block|publicaccessblock)\b", "s3"),
        (
            r"\b(?:ec2|instances?|volumes?|security\s+groups?|sg-[0-9a-f]+|i-[0-9a-f]+|"
            r"vol-[0-9a-f]+|vpc|subnets?|nacls?|network\s+acls?|route\s+tables?)\b",
            "ec2",
        ),
        (r"\b(?:kms|key\s+rotation|cl[eé]s?\s+de\s+chiffrement)\b", "kms"),
        (r"\b(?:cloudwatch\s+logs?|log\s+groups?)\b", "logs"),
        (r"\b(?:lambda|fonctions?\s+lambda)\b", "lambda"),
        (r"\b(?:cloudtrail|trails?|event\s+selectors?)\b", "cloudtrail"),
    )
    for pattern, svc in explicit_message_services:
        if re.search(pattern, msg_lower, flags=re.IGNORECASE):
            return svc

    return None


def _infer_target_operations_and_fields(
    *,
    service: Optional[str],
    resource_id: Optional[str],
    rule_id: Optional[str],
    message: str,
) -> Dict[str, Any]:
    """Associe le besoin exprimé aux opérations Boto3 et permissions exactes d'Agent 1."""
    combined = f"{rule_id or ''} {resource_id or ''} {message}".lower()

    if not service or service not in AGENT1_COLLECTOR_CAPABILITIES:
        return {
            "operations": (),
            "required_permissions": (),
            "properties": (),
            "missing_information": [message],
            "unsupported_by_agent1_reason": None,
        }

    cap = AGENT1_COLLECTOR_CAPABILITIES[service]
    if service == "iam" and _iam_detailed_enabled():
        for pattern, operation, prop in _IAM_DETAILED_NEEDS:
            if re.search(pattern, combined, flags=re.IGNORECASE):
                listing = "list_users" if operation in ("list_mfa_devices", "list_access_keys") else operation
                ops_needed = tuple(dict.fromkeys((listing, operation)))
                return {
                    "operations": ops_needed,
                    "required_permissions": tuple(_IAM_PERMISSIONS[op] for op in ops_needed),
                    "properties": (prop,),
                    "missing_information": [prop],
                    "unsupported_by_agent1_reason": None,
                }
    for unsup_pat in cap["unsupported_keywords"]:
        if re.search(unsup_pat, combined, flags=re.IGNORECASE):
            return {
                "operations": (),
                "required_permissions": (),
                "properties": (),
                "missing_information": [message],
                "unsupported_by_agent1_reason": (
                    f"La donnée demandée pour le service '{service}' dépasse le périmètre "
                    f"des opérations Boto3 implémentées dans Agent 1 ({', '.join(cap['operations'])}) ; "
                    "vérification humaine requise."
                ),
            }

    # Sélection ciblée des opérations au sein du collecteur d'Agent 1
    if service == "ec2":
        ops: List[str] = []
        props: List[str] = []
        perms: List[str] = []
        if re.search(r"\b(?:instance|i-[0-9a-f]+|public[_\s]?ip)\b", combined):
            ops.append("describe_instances")
            perms.append("ec2:DescribeInstances")
            props.extend(["PublicIpAddress", "SecurityGroups", "SubnetId", "VpcId", "State"])
        if re.search(r"\b(?:security\s*group|sg-[0-9a-f]+|exposition|exposure|r[eé]seau|network|ingress|egress|port)\b", combined):
            if "describe_security_groups" not in ops:
                ops.append("describe_security_groups")
                perms.append("ec2:DescribeSecurityGroups")
                props.extend(["IpPermissions", "IpPermissionsEgress"])
            if re.search(r"\b(?:exposition|exposure|r[eé]seau|network)\b", combined) and "describe_subnets" not in ops:
                ops.extend(["describe_subnets", "describe_route_tables", "describe_network_acls"])
                perms.extend(["ec2:DescribeSubnets", "ec2:DescribeRouteTables", "ec2:DescribeNetworkAcls"])
                props.extend(["MapPublicIpOnLaunch", "Routes", "Entries"])
        if re.search(r"\b(?:volume|vol-[0-9a-f]+|ebs|encrypted|chiffrement)\b", combined):
            ops.append("describe_volumes")
            perms.append("ec2:DescribeVolumes")
            props.extend(["Encrypted", "KmsKeyId", "Attachments"])
        if not ops:
            ops = ["describe_instances", "describe_security_groups"]
            perms = ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups"]
            props = ["PublicIpAddress", "SecurityGroups", "IpPermissions"]

        return {
            "operations": tuple(dict.fromkeys(ops)),
            "required_permissions": tuple(dict.fromkeys(perms)),
            "properties": tuple(dict.fromkeys(props)),
            "missing_information": list(dict.fromkeys(props)) or [message],
            "unsupported_by_agent1_reason": None,
        }

    if service == "s3":
        ops = ["get_bucket_location"]
        perms = ["s3:GetBucketLocation"]
        props = ["location"]
        if re.search(r"(?:^|[^a-z0-9])(?:public|public_access_block|exposition|exposure|policy|policy_status)(?:$|[^a-z0-9_])", combined):
            ops.extend(["get_public_access_block", "get_bucket_policy_status"])
            perms.extend(["s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus"])
            props.extend(["public_access_block", "policy_status"])
        if re.search(r"(?:^|[^a-z0-9])(?:encrypt\w*|chiffrement|sse|kms)(?:$|[^a-z0-9])", combined):
            ops.append("get_bucket_encryption")
            perms.append("s3:GetEncryptionConfiguration")
            props.append("encryption")
        if re.search(r"(?:^|[^a-z0-9])(?:version\w*)(?:$|[^a-z0-9])", combined):
            ops.append("get_bucket_versioning")
            perms.append("s3:GetBucketVersioning")
            props.append("versioning")
        if re.search(r"(?:^|[^a-z0-9])(?:logging|access[_\s-]?logs?|journalisation)(?:$|[^a-z0-9])", combined):
            ops.append("get_bucket_logging")
            perms.append("s3:GetBucketLogging")
            props.append("logging")
        if len(ops) == 1:
            ops.extend(
                [
                    "get_public_access_block",
                    "get_bucket_policy_status",
                    "get_bucket_encryption",
                    "get_bucket_versioning",
                    "get_bucket_logging",
                ]
            )
            perms.extend(
                [
                    "s3:GetBucketPublicAccessBlock",
                    "s3:GetBucketPolicyStatus",
                    "s3:GetEncryptionConfiguration",
                    "s3:GetBucketVersioning",
                    "s3:GetBucketLogging",
                ]
            )
            props.extend(["public_access_block", "policy_status", "encryption", "versioning", "logging"])

        return {
            "operations": tuple(dict.fromkeys(ops)),
            "required_permissions": tuple(dict.fromkeys(perms)),
            "properties": tuple(dict.fromkeys(props)),
            "missing_information": list(dict.fromkeys(props)),
            "unsupported_by_agent1_reason": None,
        }

    if service == "iam":
        if re.search(r"\bpassword[_\s-]?policy\b", combined):
            ops = ["get_account_password_policy"]
            perms = ["iam:GetAccountPasswordPolicy"]
            props = ["PasswordPolicy"]
        elif re.search(r"\b(?:r[oô]le|role)\b", combined):
            ops = ["list_roles"]
            perms = ["iam:ListRoles"]
            props = ["RoleName", "AssumeRolePolicyDocument", "AttachedPolicies", "Tags"]
        elif re.search(r"\b(?:group|groupe)\b", combined):
            ops = ["list_groups"]
            perms = ["iam:ListGroups"]
            props = ["GroupName", "Path"]
        elif re.search(r"\b(?:policy|politique)\b", combined):
            ops = ["list_policies"]
            perms = ["iam:ListPolicies"]
            props = ["PolicyName", "AttachmentCount", "DefaultVersionId"]
        else:
            ops = ["list_users", "list_roles", "list_policies"]
            perms = ["iam:ListUsers", "iam:ListRoles", "iam:ListPolicies"]
            props = ["UserName", "RoleName", "AttachedPolicies", "AssumeRolePolicyDocument"]

        return {
            "operations": tuple(ops),
            "required_permissions": tuple(perms),
            "properties": tuple(props),
            "missing_information": list(props),
            "unsupported_by_agent1_reason": None,
        }

    # kms, logs, lambda, cloudtrail : opérations ciblées du collecteur
    return {
        "operations": tuple(cap["operations"]),
        "required_permissions": tuple(cap["iam_permissions"]),
        "properties": tuple(cap["collected_properties"]),
        "missing_information": list(cap["collected_properties"]),
        "unsupported_by_agent1_reason": None,
    }


def _resolve_target_region(
    resource_id: Optional[str],
    factors: Dict[str, Any],
    collection_ctx: Dict[str, Any],
) -> Optional[str]:
    """Extrait la région AWS cible depuis factors, l'ARN de la ressource ou scan_metadata."""
    explicit_region = _safe_optional_str(factors.get("region"))
    if explicit_region:
        return explicit_region

    if resource_id and resource_id.startswith("arn:"):
        parts = resource_id.split(":")
        if len(parts) >= 4 and parts[3].strip():
            return parts[3].strip()

    scan_meta = collection_ctx.get("scan_metadata", {})
    if isinstance(scan_meta, dict):
        meta_region = _safe_optional_str(scan_meta.get("region"))
        if meta_region:
            return meta_region
        regions = scan_meta.get("regions")
        if isinstance(regions, list) and len(regions) == 1:
            return _safe_optional_str(regions[0])

    return None


def _normalize_permission_set(value: Any) -> Set[str]:
    """Normalise une liste ou un ensemble de permissions IAM en minuscules."""
    if isinstance(value, (list, tuple, set, frozenset)):
        return {
            item.strip().lower()
            for item in value
            if isinstance(item, str) and item.strip()
        }
    return set()


# ---------------------------------------------------------------------------
# Fonctions utilitaires privées existantes (préservées)
# ---------------------------------------------------------------------------


def _build_stable_alert_id(
    target_ref: Optional[str],
    alert_type: str,
    discriminator: str = "",
) -> str:
    """Génère un identifiant d'alerte déterministe via SHA-256."""
    raw_ref = target_ref or "unknown"
    safe_ref = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw_ref).strip("_").lower() or "unknown"
    payload = f"{raw_ref}|{alert_type}|{discriminator}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]
    return f"alert_{safe_ref}_{alert_type.lower()}_{digest}"


def _extract_referenced_axes(note: str) -> List[str]:
    """Identifie les axes G, E ou I explicitement mentionnés dans une note."""
    found: List[str] = []

    for list_match in _AXIS_LIST_PATTERN.finditer(note):
        axes_chunk = list_match.group(1)
        for token in re.findall(r"[GEI]", axes_chunk, flags=re.IGNORECASE):
            axis = token.upper()
            if axis in AXES_GEI and axis not in found:
                found.append(axis)

    for pattern in _SINGLE_AXIS_PATTERNS:
        for match in pattern.finditer(note):
            axis = match.group(1).upper()
            if axis in AXES_GEI and axis not in found:
                found.append(axis)

    return found


def _collect_candidate_evidences(
    llm_proposal: Dict[str, Any],
    axes: Sequence[str],
) -> List[Dict[str, str]]:
    """Extrait les preuves candidates des axes demandés en conservant leur axe."""
    candidates: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    for axis in axes:
        axis_block = llm_proposal.get(axis)
        if not isinstance(axis_block, dict):
            continue

        for evidence_text in _normalize_text_list(axis_block.get("evidences")):
            if _is_empty_or_neutral(evidence_text):
                continue
            key = (axis, evidence_text)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(
                {
                    "axis": axis,
                    "evidence": evidence_text,
                }
            )

    return candidates


def _match_explicitly_quoted_evidences(
    note: str,
    candidates: List[Dict[str, str]],
) -> List[Dict[str, str]]:
    """Filtre les preuves uniquement si la note les désigne littéralement entre guillemets."""
    if not candidates:
        return []

    quoted_segments = [
        segment.strip()
        for group in re.findall(r'"([^"]+)"|\'([^\']+)\'|«\s*([^»]+?)\s*»', note)
        for segment in group
        if segment and segment.strip()
    ]
    if not quoted_segments:
        return []

    return [
        item
        for item in candidates
        if any(item.get("evidence") == quoted for quoted in quoted_segments)
    ]


def _normalize_entry_list(value: Any) -> List[Tuple[str, List[Any]]]:
    """Normalise une valeur (liste, str ou dict) en paires ``(texte, evidences)``."""
    if value is None:
        return []

    raw_items: Iterable[Any]
    if isinstance(value, (str, dict)):
        raw_items = [value]
    elif isinstance(value, list):
        raw_items = value
    else:
        return []

    normalized: List[Tuple[str, List[Any]]] = []
    for item in raw_items:
        if isinstance(item, str):
            clean = item.strip()
            if clean:
                normalized.append((clean, []))
        elif isinstance(item, dict):
            text = (
                item.get("description")
                or item.get("message")
                or item.get("text")
                or item.get("contradiction")
            )
            if isinstance(text, str) and text.strip():
                evidences = _normalize_text_list(
                    item.get("evidences")
                    if item.get("evidences") is not None
                    else item.get("evidence")
                )
                normalized.append((text.strip(), evidences))

    return normalized


def _normalize_text_list(value: Any) -> List[str]:
    """Convertit de façon défensive une entrée quelconque en liste de chaînes non vides."""
    if value is None:
        return []
    if isinstance(value, str):
        clean = value.strip()
        return [clean] if clean else []
    if isinstance(value, list):
        output: List[str] = []
        for elem in value:
            if isinstance(elem, str):
                clean = elem.strip()
                if clean:
                    output.append(clean)
            elif isinstance(elem, dict):
                for key in ("description", "message", "text", "evidence", "note"):
                    candidate = elem.get(key)
                    if isinstance(candidate, str) and candidate.strip():
                        output.append(candidate.strip())
                        break
        return output
    return []


def _safe_optional_str(value: Any) -> Optional[str]:
    """Convertit une valeur scalaire en chaîne nettoyée ou retourne ``None``."""
    if value is None:
        return None
    if isinstance(value, str):
        clean = value.strip()
        return clean if clean else None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def _is_empty_or_neutral(text: str) -> bool:
    """Retourne ``True`` si la chaîne est vide ou représente une absence d'élément."""
    cleaned = text.strip().rstrip(".!?;:").strip().lower()
    return cleaned in _EMPTY_MARKERS


def _is_score_adjustment_warning(text: str) -> bool:
    """Détecte les messages de validation Python relatifs à l'ajustement d'un score GEI."""
    return _matches_any(text, _SCORE_ADJUSTMENT_PATTERNS)


def _matches_any(text: str, patterns: Sequence[re.Pattern[str]]) -> bool:
    """Teste si ``text`` correspond à au moins un motif compilé."""
    return any(pattern.search(text) is not None for pattern in patterns)


def _normalize_for_hash(text: str) -> str:
    """Normalise la casse et les espaces pour la déduplication et les IDs stables."""
    return re.sub(r"\s+", " ", text.strip().lower())
