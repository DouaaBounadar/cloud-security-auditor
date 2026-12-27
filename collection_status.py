"""Marquage commun des données de collecte non vérifiées (Agent 1, base, Agent 3)."""

from __future__ import annotations

from typing import Any, Iterable

# Marque une propriété dont la collecte a échoué (à distinguer d'une configuration absente).
UNAVAILABLE_PROPERTY = {"_collection_status": "UNAVAILABLE"}
UNVERIFIED_PREFIX = "PARTIAL: non vérifié pendant ce scan : "


def is_unavailable(value: Any) -> bool:
    return isinstance(value, dict) and value.get("_collection_status") == "UNAVAILABLE"


def mark_unverified(properties: dict[str, Any], stale: Iterable[str] = ()) -> None:
    """Liste les propriétés illisibles ou reprises d'un passage précédent (``stale``)."""
    names = {key for key, value in properties.items() if is_unavailable(value)} | set(stale)
    if names:
        properties["_collection_status"] = UNVERIFIED_PREFIX + ", ".join(sorted(names))


def unverified_property_names(properties: Any) -> list[str]:
    """Propriétés marquées non vérifiées : leur valeur peut dater d'un passage précédent."""
    status = properties.get("_collection_status") if isinstance(properties, dict) else None
    if not isinstance(status, str) or not status.startswith(UNVERIFIED_PREFIX):
        return []
    return status[len(UNVERIFIED_PREFIX):].split(", ")
