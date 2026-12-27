"""Read-only AWS asset discovery for the cloud-security-auditor MVP."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import unquote
from uuid import uuid4

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

LOGGER = logging.getLogger(__name__)

SERVICE_NAMES = ("iam", "s3", "ec2", "kms", "logs", "lambda", "cloudtrail")
ACCESS_DENIED_CODES = {
	"AccessDenied",
	"AccessDeniedException",
	"Client.UnauthorizedOperation",
	"Forbidden",
	"NotAuthorized",
	"UnauthorizedException",
	"UnauthorizedOperation",
}
# Marque une propriété dont la collecte a échoué (à distinguer d'une configuration absente).
UNAVAILABLE_PROPERTY = {"_collection_status": "UNAVAILABLE"}
# États stables de get_trail_status, sans horodatage de livraison ni ResponseMetadata.
STABLE_TRAIL_STATUS_KEYS = (
	"IsLogging",
	"LatestDeliveryError",
	"LatestNotificationError",
	"LatestCloudWatchLogsDeliveryError",
	"LatestDigestDeliveryError",
)


def _utc_now() -> datetime:
	return datetime.now(timezone.utc)


def _iso_utc(value: datetime | None = None) -> str:
	current = value or _utc_now()
	if current.tzinfo is None:
		current = current.replace(tzinfo=timezone.utc)
	return current.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _json_safe(value: Any) -> Any:
	"""Convert common AWS SDK values to JSON-compatible values."""
	if isinstance(value, datetime):
		return _iso_utc(value)
	if isinstance(value, date):
		return value.isoformat()
	if isinstance(value, Decimal):
		return int(value) if value == value.to_integral_value() else float(value)
	if isinstance(value, Mapping):
		return {str(key): _json_safe(item) for key, item in value.items()}
	if isinstance(value, (list, tuple)):
		return [_json_safe(item) for item in value]
	if isinstance(value, (set, frozenset)):
		return sorted((_json_safe(item) for item in value), key=str)
	if isinstance(value, bytes):
		return "<binary omitted>"
	return value


def normalize_resource(
	*,
	service: str,
	resource_type: str,
	resource: Mapping[str, Any],
	region: str | None,
	account_id: str | None,
	resource_id: str,
	properties: Mapping[str, Any],
	arn: str | None = None,
	collected_at: str | None = None,
) -> dict[str, Any]:
	"""Return a stable, JSON-safe resource record shared by all collectors."""
	if not resource_id:
		raise ValueError("resource_id must be a non-empty stable identifier")
	return {
		"resource_id": str(resource_id),
		"arn": str(arn) if arn else None,
		"resource_type": resource_type,
		"service": service,
		"region": region,
		"account_id": account_id,
		"source": "boto3",
		"collected_at": collected_at or _iso_utc(),
		"properties": _json_safe(properties),
	}


class _ScanContext:
	def __init__(self, session: Any, account_id: str | None, scan_id: str, started_at: str) -> None:
		self.session = session
		self.account_id = account_id
		self.scan_id = scan_id
		self.started_at = started_at
		self.resources: list[dict[str, Any]] = []
		self.errors: list[dict[str, Any]] = []
		self.service_statuses: dict[str, dict[str, Any]] = {}
		self._clients: dict[tuple[str, str | None], Any] = {}
		self._resource_keys: set[tuple[str, str | None, str]] = set()

	def client(self, service: str, region: str | None = None) -> Any:
		key = (service, region)
		if key not in self._clients:
			if region:
				self._clients[key] = self.session.client(service, region_name=region)
			else:
				self._clients[key] = self.session.client(service)
		return self._clients[key]

	def _service_record(self, service: str) -> dict[str, Any]:
		return self.service_statuses.setdefault(
			service,
			{"status": "COMPLETED", "resources_collected": 0, "operations_attempted": 0, "operations": []},
		)

	def call(
		self,
		service: str,
		operation: str,
		callback: Callable[[], Any],
		*,
		region: str | None = None,
		absent_codes: Iterable[str] = (),
	) -> tuple[Any, bool]:
		"""Run one AWS operation and capture its result or its isolated error."""
		record = self._service_record(service)
		record["operations_attempted"] += 1
		operation_record = {"operation": operation, "region": region, "status": "ERROR", "resources_collected": 0}
		record["operations"].append(operation_record)
		try:
			result = callback()
			operation_record["status"] = "COMPLETED"
			return result, True
		except ClientError as exc:
			response_error = exc.response.get("Error", {})
			code = str(response_error.get("Code", "UnknownClientError"))
			if code in set(absent_codes):
				operation_record["status"] = "COMPLETED"
				return None, True
			status = "DENIED" if code in ACCESS_DENIED_CODES else "ERROR"
			message = str(response_error.get("Message", "AWS request failed"))
			self._record_error(service, operation, code, message, status, region)
			operation_record["status"] = status
			LOGGER.warning("AWS %s.%s failed with %s", service, operation, code)
			return None, False
		except Exception as exc:
			code = type(exc).__name__
			self._record_error(service, operation, code, str(exc), "ERROR", region)
			operation_record["status"] = "ERROR"
			LOGGER.warning("AWS %s.%s failed with %s", service, operation, code)
			return None, False

	def _record_error(
		self,
		service: str,
		operation: str,
		code: str,
		message: str,
		status: str,
		region: str | None,
	) -> None:
		error = {
			"service": service,
			"operation": operation,
			"error_code": code,
			"message": message,
			"occurred_at": _iso_utc(),
			"status": status,
		}
		if region:
			error["region"] = region
		self.errors.append(error)
		self._service_record(service)

	def add_resource(self, resource: dict[str, Any]) -> None:
		resource_key = (resource["service"], resource["region"], resource["resource_id"])
		if resource_key in self._resource_keys:
			return
		self._resource_keys.add(resource_key)
		self.resources.append(resource)
		service_record = self._service_record(resource["service"])
		service_record["resources_collected"] += 1

	def set_operation_count(self, service: str, operation: str, count: int) -> None:
		record = self._service_record(service)
		for operation_record in reversed(record["operations"]):
			if operation_record["operation"] == operation and operation_record["resources_collected"] == 0:
				operation_record["resources_collected"] = count
				return

	def finish_service(self, service: str) -> None:
		record = self._service_record(service)
		statuses = [operation["status"] for operation in record["operations"]]
		if not statuses:
			record["status"] = "ERROR"
			return
		applicable_statuses = [status for status in statuses if status != "NOT_APPLICABLE"]
		if not applicable_statuses:
			record["status"] = "NOT_APPLICABLE"
		elif "ERROR" in applicable_statuses:
			record["status"] = "ERROR"
		elif "DENIED" in applicable_statuses:
			record["status"] = "DENIED"
		elif all(status == "COMPLETED" for status in applicable_statuses):
			record["status"] = "COMPLETED"
		else:
			record["status"] = "ERROR"

	def configuration_error(self, service: str, operation: str, message: str) -> None:
		record = self._service_record(service)
		self._record_error(service, operation, "MissingRegionConfiguration", message, "ERROR", None)
		record["status"] = "ERROR"


def _fetch_all(
	client: Any,
	operation: str,
	result_key: str,
	**kwargs: Any,
) -> list[dict[str, Any]]:
	"""Use a Boto3 paginator when available, otherwise follow API next tokens."""
	if client.can_paginate(operation):
		paginator = client.get_paginator(operation)
		return [item for page in paginator.paginate(**kwargs) for item in page.get(result_key, [])]

	rows: list[dict[str, Any]] = []
	request = dict(kwargs)
	seen_tokens: set[str] = set()
	while True:
		response = getattr(client, operation)(**request)
		rows.extend(response.get(result_key, []))
		token_pair = next(
			(
				(output_key, input_key, response.get(output_key))
				for output_key, input_key in (
					("NextToken", "NextToken"),
					("Marker", "Marker"),
					("NextContinuationToken", "ContinuationToken"),
				)
				if response.get(output_key)
			),
			None,
		)
		if not token_pair:
			break
		_, input_key, token = token_pair
		if token in seen_tokens:
			break
		seen_tokens.add(token)
		request[input_key] = token
	return rows


def _collect_rows(
	context: _ScanContext,
	service: str,
	operation: str,
	result_key: str,
	callback: Callable[[], list[dict[str, Any]]],
	*,
	region: str | None = None,
	absent_codes: Iterable[str] = (),
) -> list[dict[str, Any]]:
	rows, succeeded = context.call(service, operation, callback, region=region, absent_codes=absent_codes)
	if not succeeded or rows is None:
		return []
	items = list(rows)
	context.set_operation_count(service, operation, len(items))
	return items


def _add_resource(
	context: _ScanContext,
	*,
	service: str,
	resource_type: str,
	raw: Mapping[str, Any],
	resource_id: str,
	properties: Mapping[str, Any],
	region: str | None,
	arn: str | None = None,
) -> dict[str, Any]:
	resource = normalize_resource(
		service=service,
		resource_type=resource_type,
		resource=raw,
		region=region,
		account_id=context.account_id,
		resource_id=resource_id,
		arn=arn,
		properties=properties,
	)
	context.add_resource(resource)
	return resource


def _configured_regions(regions: Sequence[str] | None, session: Any) -> list[str]:
	if regions is not None:
		return list(dict.fromkeys(region for region in regions if region))
	configured_region = getattr(session, "region_name", None)
	return [configured_region] if configured_region else []


# Type IAM -> (liste de la réponse, liste des politiques inline, propriétés de relation).
_IAM_DETAIL_LAYOUT = {
	"AWS::IAM::User": (
		"UserDetailList", "UserPolicyList",
		("AttachedPolicies", "InlinePolicies", "PermissionsBoundary", "GroupNames"),
	),
	"AWS::IAM::Role": (
		"RoleDetailList", "RolePolicyList",
		("AttachedPolicies", "InlinePolicies", "PermissionsBoundary"),
	),
	"AWS::IAM::Group": ("GroupDetailList", "GroupPolicyList", ("AttachedPolicies", "InlinePolicies")),
}


def _iam_detailed_collection_enabled() -> bool:
	"""Collecte facultative, désactivée tant qu'elle n'est pas demandée explicitement."""
	return os.getenv("IAM_DETAILED_COLLECTION", "").strip().lower() in {"1", "true", "yes"}


# Clés de condition dont la valeur peut être un secret (partie située après « : »).
_SENSITIVE_CONDITION_NAMES = ("referer", "externalid", "secret", "token", "password")
_NO_KEY_MARKER = "[masqué : IAM_FINGERPRINT_KEY absente]"
_FINGERPRINT_FORMAT = re.compile(r"hmac-sha256:[0-9a-f]{64}")
_DOCUMENT_KEYS = frozenset({"AssumeRolePolicyDocument", "PolicyDocument"})


# Clé acceptée : 32 caractères ASCII imprimables au moins, sans espace, non répétitive.
_MIN_KEY_LENGTH = 32
_MIN_KEY_DISTINCT_CHARACTERS = 10


def _fingerprint_key() -> bytes | None:
	"""Clé HMAC locale ; absente ou refusée, les valeurs sensibles sont supprimées."""
	value = os.getenv("IAM_FINGERPRINT_KEY", "").strip()
	if not value:
		return None
	if (
		len(value) < _MIN_KEY_LENGTH
		or len(set(value)) < _MIN_KEY_DISTINCT_CHARACTERS
		or any(not "!" <= character <= "~" for character in value)
	):
		# Ni la clé ni sa longueur ne sont journalisées.
		LOGGER.warning("IAM_FINGERPRINT_KEY refusée (trop courte ou invalide) : valeurs sensibles masquées")
		return None
	return value.encode("utf-8")


def _is_sensitive_condition_key(key: Any) -> bool:
	_, separator, name = str(key).partition(":")
	return bool(separator) and any(part in name.lower() for part in _SENSITIVE_CONDITION_NAMES)


def _fingerprint(value: Any, key: bytes | None) -> Any:
	"""HMAC-SHA256 de chaque valeur ; sans clé, la valeur est simplement supprimée."""
	if isinstance(value, list):
		return [_fingerprint(item, key) for item in value]
	if isinstance(value, dict):
		return {name: _fingerprint(item, key) for name, item in value.items()}
	# Valeur déjà protégée : jamais d'empreinte d'empreinte.
	if isinstance(value, str) and (value == _NO_KEY_MARKER or _FINGERPRINT_FORMAT.fullmatch(value)):
		return value
	if key is None:
		return _NO_KEY_MARKER
	text = value if isinstance(value, str) else json.dumps(value, default=str)
	return "hmac-sha256:" + hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def _redact_sensitive(node: Any, key: bytes | None) -> Any:
	if isinstance(node, dict):
		return {
			name: _fingerprint(value, key) if _is_sensitive_condition_key(name) else _redact_sensitive(value, key)
			for name, value in node.items()
		}
	if isinstance(node, list):
		return [_redact_sensitive(item, key) for item in node]
	return node


def _decode_document(document: Any) -> dict[str, Any] | None:
	"""Boto3 décode les documents IAM ; une chaîne encodée est aussi acceptée."""
	if isinstance(document, str):
		try:
			document = json.loads(unquote(document))
		except ValueError:
			return None
	return document if isinstance(document, dict) else None


def _canonical(node: Any) -> Any:
	"""Trie les listes : leur ordre n'a pas de sens dans une politique IAM."""
	if isinstance(node, dict):
		return {name: _canonical(value) for name, value in node.items()}
	if isinstance(node, list):
		return sorted((_canonical(item) for item in node), key=lambda item: json.dumps(item, sort_keys=True, default=str))
	return node


def _decode_embedded_documents(node: Any) -> Any:
	"""Un document stocké sous forme de chaîne est décodé ; illisible, il n'est pas conservé."""
	if isinstance(node, list):
		return [_decode_embedded_documents(item) for item in node]
	if not isinstance(node, dict):
		return node
	result = {}
	for name, value in node.items():
		if name in _DOCUMENT_KEYS and isinstance(value, str):
			decoded = _decode_document(value)
			value = decoded if decoded is not None else dict(UNAVAILABLE_PROPERTY)
		result[name] = _decode_embedded_documents(value)
	return result


def protect_sensitive_values(value: Any) -> Any:
	"""Copie de ``value`` sans valeur de condition sensible en clair (même clé que la collecte)."""
	return _redact_sensitive(_decode_embedded_documents(value), _fingerprint_key())


def contains_masked_value(value: Any) -> bool:
	"""Vrai si une valeur a été supprimée faute de clé : ses changements sont invisibles."""
	return _NO_KEY_MARKER in json.dumps(value, ensure_ascii=False, default=str)


def _protected_policy_document(document: Any, key: bytes | None) -> dict[str, Any] | None:
	"""Document prêt à être conservé : sans Sid ni Id, secrets remplacés, ordre stable."""
	decoded = _decode_document(document)
	if decoded is None:
		return None
	decoded = {name: value for name, value in decoded.items() if name != "Id"}
	statements = decoded.get("Statement")
	strip = lambda s: {n: v for n, v in s.items() if n != "Sid"} if isinstance(s, dict) else s
	if statements is not None:
		decoded["Statement"] = [strip(s) for s in statements] if isinstance(statements, list) else strip(statements)
	return _canonical(_redact_sensitive(decoded, key))


def _protected_trust_document(document: Any, key: bytes | None) -> Any:
	"""Document de confiance inchangé, sauf s'il contient une valeur sensible."""
	decoded = _decode_document(document)
	if decoded is None:
		return dict(UNAVAILABLE_PROPERTY)
	protected = _redact_sensitive(decoded, key)
	return document if protected == decoded else protected


def _sanitized(callback: Callable[[], Any]) -> Any:
	"""Une erreur hors AWS est réduite à son type : aucun extrait de réponse n'est journalisé."""
	try:
		return callback()
	except ClientError:
		raise
	except Exception as exc:
		raise RuntimeError(f"IAM policy data unreadable ({type(exc).__name__})") from None


def _iam_relations(
	raw: Mapping[str, Any], inline_key: str, keys: Sequence[str], fingerprint_key: bytes | None
) -> dict[str, Any]:
	"""Relations d'une identité, avec ses politiques inline protégées."""
	inline = [
		{"PolicyName": policy["PolicyName"],
		 "PolicyDocument": _protected_policy_document(policy.get("PolicyDocument"), fingerprint_key)}
		for policy in sorted(raw.get(inline_key, []), key=lambda item: item["PolicyName"])
	]
	# Un seul document illisible rend toute la liste inconnue : pas de comparaison partielle.
	if any(policy["PolicyDocument"] is None for policy in inline):
		inline = dict(UNAVAILABLE_PROPERTY)
	relations = {
		"AttachedPolicies": sorted(policy["PolicyArn"] for policy in raw.get("AttachedManagedPolicies", [])),
		"InlinePolicies": inline,
		"PermissionsBoundary": (raw.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
		"GroupNames": sorted(raw.get("GroupList", [])),
	}
	return {key: relations[key] for key in keys}


def _fetch_iam_details(
	client: Any, fingerprint_key: bytes | None
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
	"""Relations et documents des politiques locales, par ARN.

	Une pagination incomplète lève une erreur : rien n'est conservé. Chaque page est
	protégée dès réception.
	"""
	relations: dict[str, dict[str, Any]] = {}
	documents: dict[str, Any] = {}
	request: dict[str, Any] = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]}
	seen_markers: set[str] = set()
	while True:
		page = client.get_account_authorization_details(**request)
		for list_key, inline_key, keys in _IAM_DETAIL_LAYOUT.values():
			for raw in page.get(list_key, []):
				relations[raw["Arn"]] = _iam_relations(raw, inline_key, keys, fingerprint_key)
		for raw in page.get("Policies", []):
			for version in raw.get("PolicyVersionList", []):
				if version.get("IsDefaultVersion"):
					documents[raw["Arn"]] = _protected_policy_document(version.get("Document"), fingerprint_key)
		if not page.get("IsTruncated"):
			return relations, documents
		marker = page.get("Marker")
		if not marker or marker in seen_markers:
			raise ValueError("incomplete pagination")
		seen_markers.add(marker)
		request["Marker"] = marker


def _collect_aws_managed_policies(
	context: _ScanContext, client: Any, relations: Mapping[str, Mapping[str, Any]], fingerprint_key: bytes | None
) -> None:
	"""Lit la version par défaut des seules politiques AWS utilisées par une identité."""
	arns: set[str] = set()
	for relation in relations.values():
		boundary = relation.get("PermissionsBoundary")
		arns.update(relation.get("AttachedPolicies", []))
		if boundary:
			arns.add(boundary)

	for arn in sorted(a for a in arns if ":iam::aws:policy/" in a):
		properties: dict[str, Any] = {"PolicyName": arn.rsplit("/", 1)[-1]}
		metadata, read = context.call(
			"iam", "get_policy", lambda arn=arn: _sanitized(lambda: client.get_policy(PolicyArn=arn)["Policy"])
		)
		document = None
		if read:
			properties.update({k: metadata[k] for k in ("Path", "DefaultVersionId", "UpdateDate") if k in metadata})
			document, _ = context.call(
				"iam",
				"get_policy_version",
				lambda arn=arn, metadata=metadata: _sanitized(lambda: _protected_policy_document(
					client.get_policy_version(PolicyArn=arn, VersionId=metadata["DefaultVersionId"])
					["PolicyVersion"]["Document"],
					fingerprint_key,
				)),
			)
		else:
			# Chaque propriété non lue est inconnue, jamais supprimée.
			properties.update({k: dict(UNAVAILABLE_PROPERTY) for k in ("Path", "DefaultVersionId", "UpdateDate")})
		properties["PolicyDocument"] = document if document is not None else dict(UNAVAILABLE_PROPERTY)
		_mark_unverified(properties)
		_add_resource(
			context,
			service="iam",
			resource_type="AWS::IAM::ManagedPolicy",
			raw={},
			resource_id=arn,
			properties=properties,
			region=None,
			arn=arn,
		)


def _user_credentials(context: _ScanContext, client: Any, user_name: str | None) -> dict[str, Any]:
	"""MFA et clés d'accès d'un utilisateur, sans numéro de série ni identifiant de clé.

	Les deux lectures sont indépendantes. Une lecture en échec, même en cours de
	pagination, vaut UNAVAILABLE et jamais une liste vide.
	"""
	reads = (
		("MFADevices", "list_mfa_devices", "MFADevices", lambda row: {"EnableDate": _json_safe(row["EnableDate"])}),
		("AccessKeys", "list_access_keys", "AccessKeyMetadata",
		 lambda row: {"Status": row["Status"], "CreateDate": _json_safe(row["CreateDate"])}),
	)
	properties: dict[str, Any] = {}
	for key, operation, result_key, keep in reads:
		rows, succeeded = context.call(
			"iam",
			operation,
			lambda operation=operation, result_key=result_key, keep=keep: _sanitized(lambda: sorted(
				(keep(row) for row in _fetch_all(client, operation, result_key, UserName=user_name)),
				key=lambda item: json.dumps(item, sort_keys=True),
			)),
		)
		properties[key] = rows if succeeded else dict(UNAVAILABLE_PROPERTY)
		if succeeded:
			context.set_operation_count("iam", operation, len(rows))
	return properties


def _mark_unverified(properties: dict[str, Any]) -> None:
	"""Signale les propriétés non lues pendant ce scan.

	La fusion d'une relance conserve leurs anciennes valeurs : sans cette marque, elles
	paraîtraient fraîchement vérifiées. Agent 2 ne compare pas ``_collection_status``.
	"""
	unread = sorted(
		key for key, value in properties.items()
		if isinstance(value, dict) and value.get("_collection_status") == "UNAVAILABLE"
	)
	if unread:
		properties["_collection_status"] = _UNVERIFIED_PREFIX + ", ".join(unread)


_UNVERIFIED_PREFIX = "PARTIAL: non vérifié pendant ce scan : "


def unverified_property_names(properties: Any) -> list[str]:
	"""Propriétés marquées non vérifiées : leur valeur peut dater d'un passage précédent."""
	status = properties.get("_collection_status") if isinstance(properties, dict) else None
	if not isinstance(status, str) or not status.startswith(_UNVERIFIED_PREFIX):
		return []
	return status[len(_UNVERIFIED_PREFIX):].split(", ")


def _collect_iam_resources(context: _ScanContext) -> None:
	client = context.client("iam")
	detailed = _iam_detailed_collection_enabled()
	fingerprint_key = _fingerprint_key()
	relations: dict[str, dict[str, Any]] = {}
	documents: dict[str, Any] = {}
	if detailed:
		result, succeeded = context.call(
			"iam",
			"get_account_authorization_details",
			lambda: _sanitized(lambda: _fetch_iam_details(client, fingerprint_key)),
		)
		if succeeded:
			relations, documents = result
			context.set_operation_count("iam", "get_account_authorization_details", len(relations))
	collections = (
		("list_users", "Users", "AWS::IAM::User", "UserId", "Arn"),
		("list_roles", "Roles", "AWS::IAM::Role", "RoleId", "Arn"),
		("list_groups", "Groups", "AWS::IAM::Group", "GroupId", "Arn"),
		("list_policies", "Policies", "AWS::IAM::ManagedPolicy", "PolicyId", "Arn"),
	)
	for operation, result_key, resource_type, id_key, arn_key in collections:
		kwargs = {"Scope": "Local"} if operation == "list_policies" else {}
		rows = _collect_rows(
			context,
			"iam",
			operation,
			result_key,
			lambda operation=operation, result_key=result_key, kwargs=kwargs: _fetch_all(
				client, operation, result_key, **kwargs
			),
		)
		for raw in rows:
			resource_id = raw.get(id_key) or raw.get(arn_key) or raw.get("UserName") or raw.get("RoleName")
			if not resource_id:
				continue
			properties = {
				key: raw[key]
				for key in (
					"UserName", "RoleName", "GroupName", "PolicyName", "Path", "CreateDate", "UpdateDate",
					"DefaultVersionId", "AttachmentCount", "PermissionsBoundaryUsageCount", "IsAttachable",
					"PasswordLastUsed", "AssumeRolePolicyDocument", "AttachedPolicies", "Tags",
				)
				if key in raw
			}
			# Toujours appliqué : un ExternalId ne doit jamais être conservé en clair.
			if "AssumeRolePolicyDocument" in properties:
				properties["AssumeRolePolicyDocument"] = _protected_trust_document(
					properties["AssumeRolePolicyDocument"], fingerprint_key
				)
			if detailed and resource_type == "AWS::IAM::ManagedPolicy":
				document = documents.get(raw.get(arn_key))
				properties["PolicyDocument"] = document if document is not None else dict(UNAVAILABLE_PROPERTY)
			if detailed and resource_type in _IAM_DETAIL_LAYOUT:
				found = relations.get(raw.get(arn_key))
				# Lecture refusée ou entité absente : inconnu, jamais « aucune politique ».
				properties.update(
					found if found is not None
					else {key: dict(UNAVAILABLE_PROPERTY) for key in _IAM_DETAIL_LAYOUT[resource_type][2]}
				)
			if detailed and resource_type == "AWS::IAM::User":
				properties.update(_user_credentials(context, client, raw.get("UserName")))
			if detailed:
				_mark_unverified(properties)
			_add_resource(
				context,
				service="iam",
				resource_type=resource_type,
				raw=raw,
				resource_id=str(resource_id),
				properties=properties,
				region=None,
				arn=raw.get(arn_key),
			)

	if detailed:
		_collect_aws_managed_policies(context, client, relations, fingerprint_key)

	password_policy, succeeded = context.call(
		"iam",
		"get_account_password_policy",
		lambda: client.get_account_password_policy()["PasswordPolicy"],
		absent_codes={"NoSuchEntity"},
	)
	if succeeded:
		policy_properties = {"configured": bool(password_policy)}
		if password_policy:
			policy_properties.update(password_policy)
		_add_resource(
			context,
			service="iam",
			resource_type="AWS::IAM::AccountPasswordPolicy",
			raw=password_policy or {},
			resource_id=context.account_id or "account-password-policy",
			properties=policy_properties,
			region=None,
		)


def _collect_s3_resources(context: _ScanContext) -> None:
	client = context.client("s3")
	buckets = _collect_rows(
		context,
		"s3",
		"list_buckets",
		"Buckets",
		lambda: _fetch_all(client, "list_buckets", "Buckets"),
	)
	for bucket in buckets:
		name = bucket.get("Name")
		if not name:
			continue
		properties: dict[str, Any] = {
			key: bucket[key] for key in ("CreationDate", "BucketRegion", "BucketArn") if key in bucket
		}
		bucket_region = bucket.get("BucketRegion")
		location, location_ok = context.call(
			"s3", "get_bucket_location", lambda name=name: client.get_bucket_location(Bucket=name)
		)
		if location_ok and location:
			bucket_region = location.get("LocationConstraint") or "us-east-1"
			if bucket_region == "EU":
				bucket_region = "eu-west-1"
		properties["location"] = bucket_region if location_ok or bucket_region else dict(UNAVAILABLE_PROPERTY)
		for operation, output_key, property_key, absent_codes in (
			("get_public_access_block", "PublicAccessBlockConfiguration", "public_access_block", {"NoSuchPublicAccessBlockConfiguration"}),
			("get_bucket_encryption", "ServerSideEncryptionConfiguration", "encryption", {"ServerSideEncryptionConfigurationNotFoundError"}),
			("get_bucket_versioning", "Status", "versioning", set()),
			("get_bucket_logging", "LoggingEnabled", "logging", {"NoSuchBucketLogging"}),
			("get_bucket_policy_status", "PolicyStatus", "policy_status", {"NoSuchBucketPolicy"}),
		):
			result, succeeded = context.call(
				"s3",
				operation,
				lambda operation=operation, name=name: getattr(client, operation)(Bucket=name),
				absent_codes=absent_codes,
			)
			if succeeded:
				properties[property_key] = result.get(output_key) if result else None
			else:
				properties[property_key] = dict(UNAVAILABLE_PROPERTY)
		_add_resource(
			context,
			service="s3",
			resource_type="AWS::S3::Bucket",
			raw=bucket,
			resource_id=str(name),
			properties=properties,
			region=bucket_region,
			arn=bucket.get("BucketArn"),
		)


def _collect_ec2_resources(context: _ScanContext, regions: Sequence[str]) -> None:
	definitions = (
		("describe_instances", "Reservations", "AWS::EC2::Instance", "InstanceId", ("InstanceType", "State", "VpcId", "SubnetId", "SecurityGroups", "IamInstanceProfile", "PublicIpAddress", "Monitoring", "BlockDeviceMappings", "Tags")),
		("describe_volumes", "Volumes", "AWS::EC2::Volume", "VolumeId", ("AvailabilityZone", "Encrypted", "KmsKeyId", "Size", "State", "VolumeType", "Attachments", "Tags")),
		("describe_security_groups", "SecurityGroups", "AWS::EC2::SecurityGroup", "GroupId", ("GroupName", "Description", "VpcId", "IpPermissions", "IpPermissionsEgress", "Tags")),
		("describe_vpcs", "Vpcs", "AWS::EC2::VPC", "VpcId", ("CidrBlock", "State", "IsDefault", "InstanceTenancy", "Tags")),
		("describe_subnets", "Subnets", "AWS::EC2::Subnet", "SubnetId", ("VpcId", "CidrBlock", "AvailabilityZone", "MapPublicIpOnLaunch", "State", "Tags")),
		("describe_network_acls", "NetworkAcls", "AWS::EC2::NetworkAcl", "NetworkAclId", ("VpcId", "Entries", "Associations", "IsDefault", "Tags")),
		("describe_route_tables", "RouteTables", "AWS::EC2::RouteTable", "RouteTableId", ("VpcId", "Routes", "Associations", "PropagatingVgws", "Tags")),
	)
	for region in regions:
		client = context.client("ec2", region)
		for operation, result_key, resource_type, id_key, property_keys in definitions:
			rows = _collect_rows(
				context,
				"ec2",
				operation,
				result_key,
				lambda operation=operation, result_key=result_key, client=client: _fetch_all(
					client, operation, result_key
				),
				region=region,
			)
			if operation == "describe_instances":
				rows = [instance for reservation in rows for instance in reservation.get("Instances", [])]
			for raw in rows:
				resource_id = raw.get(id_key)
				if not resource_id:
					continue
				properties = {key: raw[key] for key in property_keys if key in raw}
				_add_resource(
					context,
					service="ec2",
					resource_type=resource_type,
					raw=raw,
					resource_id=str(resource_id),
					properties=properties,
					region=region,
				)


def _collect_kms_resources(context: _ScanContext, regions: Sequence[str]) -> None:
	for region in regions:
		client = context.client("kms", region)
		keys = _collect_rows(
			context,
			"kms",
			"list_keys",
			"Keys",
			lambda client=client: _fetch_all(client, "list_keys", "Keys"),
			region=region,
		)
		for key in keys:
			key_id = key.get("KeyId")
			if not key_id:
				continue
			metadata, described = context.call(
				"kms", "describe_key", lambda key_id=key_id: client.describe_key(KeyId=key_id), region=region
			)
			properties: dict[str, Any] = dict(metadata.get("KeyMetadata", {}) if described and metadata else key)
			if not described:
				properties.update(UNAVAILABLE_PROPERTY)
			rotation, rotation_ok = context.call(
				"kms",
				"get_key_rotation_status",
				lambda key_id=key_id: client.get_key_rotation_status(KeyId=key_id),
				region=region,
				absent_codes={"UnsupportedOperationException", "NotFoundException"},
			)
			if rotation_ok and rotation:
				properties["rotation_enabled"] = rotation.get("KeyRotationEnabled")
			elif not rotation_ok:
				properties["rotation_enabled"] = dict(UNAVAILABLE_PROPERTY)
			arn = properties.get("Arn") or key.get("KeyArn")
			_add_resource(
				context,
				service="kms",
				resource_type="AWS::KMS::Key",
				raw=key,
				resource_id=str(key_id),
				properties=properties,
				region=region,
				arn=arn,
			)


def _collect_logs_resources(context: _ScanContext, regions: Sequence[str]) -> None:
	for region in regions:
		client = context.client("logs", region)
		groups = _collect_rows(
			context,
			"logs",
			"describe_log_groups",
			"logGroups",
			lambda client=client: _fetch_all(client, "describe_log_groups", "logGroups"),
			region=region,
		)
		for raw in groups:
			name = raw.get("logGroupName")
			if not name:
				continue
			properties = {
				key: raw[key]
				for key in ("creationTime", "retentionInDays", "metricFilterCount", "storedBytes", "kmsKeyId", "logGroupClass", "dataProtectionStatus")
				if key in raw
			}
			_add_resource(
				context,
				service="logs",
				resource_type="AWS::Logs::LogGroup",
				raw=raw,
				resource_id=str(name),
				properties=properties,
				region=region,
				arn=raw.get("arn"),
			)


def _collect_lambda_resources(context: _ScanContext, regions: Sequence[str]) -> None:
	for region in regions:
		client = context.client("lambda", region)
		functions = _collect_rows(
			context,
			"lambda",
			"list_functions",
			"Functions",
			lambda client=client: _fetch_all(client, "list_functions", "Functions"),
			region=region,
		)
		for raw in functions:
			name = raw.get("FunctionName")
			if not name:
				continue
			properties = {
				key: raw[key]
				for key in (
					"Runtime", "Role", "Handler", "Description", "Timeout", "MemorySize", "LastModified",
					"Version", "VpcConfig", "TracingConfig", "Architectures", "PackageType",
					"LoggingConfig", "Layers",
				)
				if key in raw
			}
			_add_resource(
				context,
				service="lambda",
				resource_type="AWS::Lambda::Function",
				raw=raw,
				resource_id=str(name),
				properties=properties,
				region=region,
				arn=raw.get("FunctionArn"),
			)


def _collect_cloudtrail_resources(context: _ScanContext, regions: Sequence[str]) -> None:
	for region in regions:
		client = context.client("cloudtrail", region)
		trails = _collect_rows(
			context,
			"cloudtrail",
			"describe_trails",
			"trailList",
			lambda client=client: _fetch_all(client, "describe_trails", "trailList", includeShadowTrails=False),
			region=region,
		)
		for raw in trails:
			arn = raw.get("TrailARN")
			name = raw.get("Name") or arn
			if not name:
				continue
			properties: dict[str, Any] = {
				key: raw[key]
				for key in (
					"Name", "S3BucketName", "S3KeyPrefix", "IncludeGlobalServiceEvents", "IsMultiRegionTrail",
					"HomeRegion", "LogFileValidationEnabled", "KmsKeyId", "HasCustomEventSelectors", "HasInsightSelectors",
				)
				if key in raw
			}
			status, status_ok = context.call(
				"cloudtrail", "get_trail_status", lambda name=name: client.get_trail_status(Name=name), region=region
			)
			if status_ok and status:
				properties["trail_status"] = {key: status[key] for key in STABLE_TRAIL_STATUS_KEYS if key in status}
			elif not status_ok:
				properties["trail_status"] = dict(UNAVAILABLE_PROPERTY)
			selectors, selectors_ok = context.call(
				"cloudtrail", "get_event_selectors", lambda name=name: client.get_event_selectors(TrailName=name), region=region
			)
			if selectors_ok and selectors:
				properties["event_selectors"] = {
					key: value for key, value in selectors.items() if key != "ResponseMetadata"
				}
			elif not selectors_ok:
				properties["event_selectors"] = dict(UNAVAILABLE_PROPERTY)
			_add_resource(
				context,
				service="cloudtrail",
				resource_type="AWS::CloudTrail::Trail",
				raw=raw,
				resource_id=str(arn or name),
				properties=properties,
				region=raw.get("HomeRegion") or region,
				arn=arn,
			)


_COLLECTORS: dict[str, Callable[[_ScanContext, Sequence[str]], None]] = {
	"iam": lambda context, regions: _collect_iam_resources(context),
	"s3": lambda context, regions: _collect_s3_resources(context),
	"ec2": _collect_ec2_resources,
	"kms": _collect_kms_resources,
	"logs": _collect_logs_resources,
	"lambda": _collect_lambda_resources,
	"cloudtrail": _collect_cloudtrail_resources,
}


def get_aws_identity(context: _ScanContext) -> dict[str, str] | None:
	"""Return non-secret AWS caller identity fields, or None after a recorded error."""
	response, succeeded = context.call(
		"sts", "get_caller_identity", lambda: context.client("sts").get_caller_identity()
	)
	if not succeeded or not response:
		return None
	identity = {
		key: str(response[key])
		for key in ("Account", "Arn", "UserId")
		if response.get(key) is not None
	}
	context.account_id = identity.get("Account")
	context.finish_service("sts")
	return identity


def aggregate_scan_status(service_statuses: Mapping[str, Mapping[str, Any]]) -> str:
	"""Aggregate outcomes while excluding disabled services from the result."""
	configured = {
		name: detail
		for name, detail in service_statuses.items()
		if detail.get("status") not in {"NOT_CONFIGURED", "NOT_APPLICABLE"}
	}
	resource_services = {name: detail for name, detail in configured.items() if name != "sts"}
	successful = any(
		operation.get("status") == "COMPLETED"
		for detail in resource_services.values()
		for operation in detail.get("operations", [])
	) or any(detail.get("status") == "COMPLETED" for detail in resource_services.values())
	failed_statuses = [
		operation.get("status")
		for detail in configured.values()
		for operation in detail.get("operations", [])
		if operation.get("status") in {"DENIED", "ERROR"}
	]
	failed_statuses.extend(
		detail.get("status")
		for detail in configured.values()
		if detail.get("status") in {"DENIED", "ERROR"} and not detail.get("operations")
	)
	if successful and failed_statuses:
		return "PARTIAL"
	if successful:
		return "COMPLETED"
	if failed_statuses and all(status == "DENIED" for status in failed_statuses):
		return "DENIED"
	return "ERROR"


def _finalize_service_statuses(context: _ScanContext, selected: set[str]) -> None:
	for service in SERVICE_NAMES:
		if service not in selected:
			context.service_statuses[service] = {
				"status": "NOT_CONFIGURED",
				"resources_collected": 0,
				"operations_attempted": 0,
				"operations": [],
			}
		else:
			context.finish_service(service)


def run_cartography(
	*,
	session: Any | None = None,
	services: Sequence[str] | None = None,
	regions: Sequence[str] | None = None,
) -> dict[str, Any]:
	"""Collect a read-only AWS inventory and return a JSON-serializable snapshot.

	The default Boto3 session uses the normal credential chain. When called without
	an injected session, the project .env file is loaded without logging its values.
	Regional services use the supplied regions, or the session's configured region.
	"""
	if services is None:
		selected = set(SERVICE_NAMES)
	else:
		requested = list(dict.fromkeys(services))
		unknown = set(requested) - set(SERVICE_NAMES)
		if unknown:
			raise ValueError(f"Unsupported AWS services: {', '.join(sorted(unknown))}")
		if not requested:
			raise ValueError("At least one AWS service must be selected")
		selected = set(requested)

	if session is None:
		project_env = Path(__file__).resolve().parents[1] / ".env"
		load_dotenv(dotenv_path=project_env, override=False)
		session = boto3.Session()

	started_datetime = _utc_now()
	started_at = _iso_utc(started_datetime)
	scan_id = str(uuid4())
	resolved_regions = _configured_regions(regions, session)
	context = _ScanContext(session, None, scan_id, started_at)
	identity = get_aws_identity(context)
	if not identity:
		context.finish_service("sts")

	regional_services = {"ec2", "kms", "logs", "lambda", "cloudtrail"}
	for service in SERVICE_NAMES:
		if service not in selected:
			continue
		if service in regional_services and not resolved_regions:
			context.configuration_error(service, "resolve_region", "No AWS region is configured for this regional service")
			continue
		try:
			_COLLECTORS[service](context, resolved_regions)
		except Exception as exc:
			operation = "collector"
			code = type(exc).__name__
			context._record_error(service, operation, code, str(exc), "ERROR", None)
			LOGGER.error("Unexpected collector failure for %s (%s)", service, code)

	_finalize_service_statuses(context, selected)
	finished_at = _iso_utc()
	global_status = aggregate_scan_status(context.service_statuses)
	resource_counts: dict[str, int] = {}
	type_counts: dict[str, int] = {}
	for resource in context.resources:
		resource_counts[resource["service"]] = resource_counts.get(resource["service"], 0) + 1
		type_counts[resource["resource_type"]] = type_counts.get(resource["resource_type"], 0) + 1
	successful_count = sum(
		1 for name, detail in context.service_statuses.items() if name != "sts" and detail["status"] == "COMPLETED"
	)
	denied_count = sum(
		1 for name, detail in context.service_statuses.items() if name != "sts" and detail["status"] == "DENIED"
	)
	technical_error_count = sum(1 for error in context.errors if error["status"] == "ERROR")

	return {
		"scan_metadata": {
			"scan_id": scan_id,
			"started_at": started_at,
			"finished_at": finished_at,
			"account_id": context.account_id,
			"region": resolved_regions[0] if len(resolved_regions) == 1 else None,
			"regions": resolved_regions,
			"identity": {key: value for key, value in (identity or {}).items() if key != "Account"},
			"status": global_status,
			"visibility_summary": {
				"resources_by_service": resource_counts,
				"resources_by_type": type_counts,
				"service_statuses": {name: record["status"] for name, record in context.service_statuses.items()},
			},
		},
		"service_statuses": context.service_statuses,
		"resources": context.resources,
		"errors": context.errors,
		"collection_summary": {
			"resources_collected": len(context.resources),
			"services_succeeded": successful_count,
			"services_denied": denied_count,
			"technical_errors": technical_error_count,
		},
	}


if __name__ == "__main__":
	print(json.dumps(run_cartography(), indent=2, ensure_ascii=False))
