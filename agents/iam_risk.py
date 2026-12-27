"""Signaux IAM de l'identité évaluée, traduits en planchers G, E et I (local, sans LLM).

Règles (un plancher relève une note, il ne s'additionne jamais à une autre) :

* I, impact d'une compromission, dépend des droits :
  administrateur -> 5 ; actions sensibles ou ``service:*`` sur ``*`` -> 4.
* E, facilité de compromission, dépend des moyens d'authentification (utilisateurs) :
  MFA vérifiée absente, si l'identité est privilégiée ou a déjà utilisé la console -> 4 ;
  clé d'accès active de plus de 90 jours -> 4.
* G, gravité, ne bouge que pour le cumul « droits élevés + authentification faible » :
  administrateur -> 5 ; droits sensibles -> 4.

Une information non collectée ou indisponible ne relève jamais une note.
Les permissions effectives ne sont pas calculées : en présence d'une limite de
permissions ou d'un refus global, les droits élevés ne sont pas affirmés.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from collection_status import is_unavailable, unverified_property_names

STALE_KEY_DAYS = 90  # seuil du contrôle Prowler iam_rotate_access_key_90_days
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
SENSITIVE_ACTIONS = frozenset({
    "iam:passrole", "iam:createaccesskey", "iam:createpolicyversion",
    "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:putuserpolicy",
    "iam:putrolepolicy", "iam:updateassumerolepolicy", "sts:assumerole",
})

ADMIN, SENSITIVE, STANDARD, UNKNOWN = "ADMIN", "SENSITIVE", "STANDARD", "UNKNOWN"
USER, ROLE, GROUP, POLICY = (
    "AWS::IAM::User", "AWS::IAM::Role", "AWS::IAM::Group", "AWS::IAM::ManagedPolicy")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _missing(properties: dict[str, Any], key: str) -> str | None:
    """``None`` si la propriété a été observée, sinon la raison de l'inconnu."""
    if key not in properties:
        return "non collecté"
    if is_unavailable(properties[key]):
        return "indisponible (permission ou erreur de collecte)"
    return None


class _Rights:
    """Droits observés dans les documents d'une identité."""

    def __init__(self) -> None:
        self.admin = False
        self.sensitive = False
        self.blanket_deny = False
        self.gaps: list[str] = []

    def read_document(self, document: Any, label: str) -> None:
        if not isinstance(document, dict) or is_unavailable(document):
            self.gaps.append(f"{label} : document non lu")
            return
        for statement in _as_list(document.get("Statement")):
            if not isinstance(statement, dict):
                continue
            actions = {str(a).lower() for a in _as_list(statement.get("Action"))}
            everywhere = "*" in _as_list(statement.get("Resource"))
            effect = str(statement.get("Effect") or "").lower()
            if effect == "deny" and everywhere and ("*" in actions or "NotAction" in statement):
                self.blanket_deny = True
            # Un accès conditionné n'est pas affirmé : la condition peut le restreindre.
            if effect != "allow" or not everywhere or statement.get("Condition"):
                continue
            if actions & {"*", "iam:*"}:
                self.admin = True
            elif actions & SENSITIVE_ACTIONS or any(a.endswith(":*") for a in actions):
                self.sensitive = True

    def read_holder(self, properties: dict[str, Any], by_arn: dict[str, dict], label: str) -> None:
        """Politiques rattachées et inline d'un utilisateur, rôle ou groupe."""
        reason = _missing(properties, "AttachedPolicies")
        if reason:
            self.gaps.append(f"politiques rattachées {label} : {reason}")
        else:
            for arn in _as_list(properties["AttachedPolicies"]):
                if arn == ADMIN_POLICY_ARN:
                    self.admin = True
                    continue
                policy = by_arn.get(str(arn)) or {}
                self.read_document(
                    (policy.get("properties") or {}).get("PolicyDocument"), f"politique rattachée {label}")
        reason = _missing(properties, "InlinePolicies")
        if reason:
            self.gaps.append(f"politiques inline {label} : {reason}")
        else:
            for policy in _as_list(properties["InlinePolicies"]):
                self.read_document(
                    policy.get("PolicyDocument") if isinstance(policy, dict) else None,
                    f"politique inline {label}")


def _privilege(
    kind: str, properties: dict[str, Any], resources: list[dict[str, Any]]
) -> tuple[str, list[str]]:
    by_arn = {str(r.get("arn")): r for r in resources if r.get("arn")}
    rights = _Rights()
    if kind == POLICY:
        rights.read_document(properties.get("PolicyDocument"), "politique")
    else:
        rights.read_holder(properties, by_arn, "de l'identité")
    if kind == USER:
        reason = _missing(properties, "GroupNames")
        if reason:
            rights.gaps.append(f"groupes : {reason}")
        groups = {
            (r.get("properties") or {}).get("GroupName"): r.get("properties") or {}
            for r in resources if r.get("resource_type") == GROUP
        }
        for name in _as_list(None if reason else properties["GroupNames"]):
            if name in groups:
                rights.read_holder(groups[name], by_arn, "d'un groupe")
            else:
                rights.gaps.append("un groupe de l'identité n'a pas été collecté")

    level = ADMIN if rights.admin else SENSITIVE if rights.sensitive else None
    if level is None:
        return (UNKNOWN, rights.gaps) if rights.gaps else (STANDARD, [])

    # Un droit observé n'est pas affirmé si une restriction peut le neutraliser.
    if kind in (USER, ROLE):
        reason = _missing(properties, "PermissionsBoundary")
        if reason:
            return UNKNOWN, rights.gaps + [f"limite de permissions : {reason}"]
        if properties["PermissionsBoundary"]:
            return UNKNOWN, rights.gaps + ["limite de permissions présente : droits effectifs non calculés"]
    if rights.blanket_deny:
        return UNKNOWN, rights.gaps + ["refus global présent : droits effectifs non calculés"]
    return level, rights.gaps


def _age_in_days(created: Any, reference: Any) -> int | None:
    try:
        first = datetime.fromisoformat(str(created).replace("Z", "+00:00"))
        last = datetime.fromisoformat(str(reference).replace("Z", "+00:00"))
        return (last - first).days
    except (TypeError, ValueError):
        return None


def assess_iam_identity(
    resource: dict[str, Any] | None, resources: Iterable[dict[str, Any]]
) -> dict[str, Any] | None:
    """Planchers G/E/I de la ressource IAM évaluée ; ``None`` si elle n'est pas concernée.

    Aucune relation n'est supposée : seule la ressource corrélée à l'événement est lue,
    avec ses groupes et politiques désignés par le snapshot. Aucun nom, ARN ni
    identifiant n'apparaît dans les raisons retournées.
    """
    kind = (resource or {}).get("resource_type")
    if kind not in (USER, ROLE, GROUP, POLICY):
        return None
    resources = list(resources)
    properties = resource.get("properties")
    properties = properties if isinstance(properties, dict) else {}

    result: dict[str, Any] = {
        "privilege": UNKNOWN, "mfa": None, "stale_active_keys": None,
        "floors": {}, "reasons": [], "unknown": [],
    }
    reasons, unknown, floors = result["reasons"], result["unknown"], result["floors"]

    if kind == ROLE and str(properties.get("Path") or "").startswith("/aws-service-role/"):
        reasons.append("Rôle de service géré par AWS : aucun ajustement.")
        return result
    if kind == POLICY and ":iam::aws:policy/" not in str(resource.get("arn")) \
            and not properties.get("AttachmentCount"):
        reasons.append("Politique sans rattachement observé : aucun ajustement.")
        return result

    privilege, gaps = _privilege(kind, properties, resources)
    result["privilege"] = privilege
    unknown.extend(dict.fromkeys(gaps))

    def floor(axis: str, value: int, reason: str) -> None:
        floors[axis] = max(floors.get(axis, 0), value)
        reasons.append(f"{axis} ≥ {value} : {reason}.")

    if privilege == ADMIN:
        floor("I", 5, "droits administrateur sur toutes les ressources")
    elif privilege == SENSITIVE:
        floor("I", 4, "actions sensibles ou service entier autorisés sur toutes les ressources")

    if kind == USER:
        weak = False
        reason = _missing(properties, "MFADevices")
        if reason:
            result["mfa"] = "UNKNOWN"
            unknown.append(f"MFA : {reason}")
        elif properties["MFADevices"]:
            result["mfa"] = "ENABLED"
            reasons.append("MFA activée : aucun ajustement sur ce point.")
        else:
            result["mfa"] = "ABSENT"
            console = bool(properties.get("PasswordLastUsed"))
            if console or privilege in (ADMIN, SENSITIVE):
                weak = True
                floor("E", 4, "MFA vérifiée absente")
            else:
                reasons.append(
                    "MFA absente, sans usage console observé ni droits élevés établis : aucun ajustement.")

        reason = _missing(properties, "AccessKeys")
        if reason:
            unknown.append(f"clés d'accès : {reason}")
        else:
            ages = [
                _age_in_days(key.get("CreateDate"), resource.get("collected_at"))
                for key in _as_list(properties["AccessKeys"])
                if isinstance(key, dict) and key.get("Status") == "Active"
            ]
            stale = sum(1 for age in ages if age is not None and age > STALE_KEY_DAYS)
            result["stale_active_keys"] = stale
            if None in ages:
                unknown.append("âge d'une clé d'accès active : date illisible")
            if stale:
                weak = True
                floor("E", 4, f"clé d'accès active de plus de {STALE_KEY_DAYS} jours")

        if weak and privilege == ADMIN:
            floor("G", 5, "cumul de droits administrateur et d'une authentification faible")
        elif weak and privilege == SENSITIVE:
            floor("G", 4, "cumul de droits sensibles et d'une authentification faible")

    stale_names = sorted(set(unverified_property_names(properties)))
    if stale_names:
        unknown.append(
            "non revérifié à la dernière collecte (dernière valeur observée utilisée) : "
            + ", ".join(stale_names))
    return result


def apply_floors(scores: dict[str, float], assessment: dict[str, Any]) -> dict[str, float]:
    """Nouvelles notes : le maximum entre la note validée et le plancher IAM."""
    return {axis: max(value, float(assessment["floors"].get(axis, 0))) for axis, value in scores.items()}
