import json
from pathlib import Path
from functools import lru_cache

ATTACK_DATA_PATH = Path(__file__).resolve().parents[1] / "data" / "attack" / "enterprise-attack.json"


@lru_cache(maxsize=1)
def _load_bundle() -> dict:
    with open(ATTACK_DATA_PATH, "r") as f:
        return json.load(f)


@lru_cache(maxsize=1)
def _techniques() -> list[dict]:
    """Returns all attack-pattern objects (techniques) from the STIX bundle,
    excluding deprecated/revoked ones."""
    bundle = _load_bundle()
    return [
        obj for obj in bundle["objects"]
        if obj.get("type") == "attack-pattern"
        and not obj.get("revoked", False)
        and not obj.get("x_mitre_deprecated", False)
    ]


def _external_id(obj: dict) -> str | None:
    """Extracts the ATT&CK technique ID (e.g. T1110) from a STIX object's
    external_references."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def _stix_url(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url")
    return None


def search_techniques_by_keyword(keyword: str) -> list[dict]:
    """Searches technique names and descriptions for a keyword. Returns a
    simplified list of matches with ID, name, tactic, and provenance URL."""
    keyword_lower = keyword.lower()
    matches = []

    for tech in _techniques():
        name = tech.get("name", "")
        description = tech.get("description", "")
        if keyword_lower in name.lower() or keyword_lower in description.lower():
            tactics = [
                phase["phase_name"]
                for phase in tech.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ]
            matches.append({
                "technique_id": _external_id(tech),
                "name": name,
                "tactics": tactics,
                "stix_url": _stix_url(tech),
            })

    return matches


def get_technique_by_id(technique_id: str) -> dict | None:
    """Looks up a single technique by its ATT&CK ID (e.g. 'T1110')."""
    for tech in _techniques():
        if _external_id(tech) == technique_id:
            tactics = [
                phase["phase_name"]
                for phase in tech.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            ]
            return {
                "technique_id": technique_id,
                "name": tech.get("name"),
                "tactics": tactics,
                "stix_url": _stix_url(tech),
                "description": tech.get("description"),
            }
    return None
