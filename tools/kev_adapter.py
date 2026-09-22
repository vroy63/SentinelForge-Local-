import requests
from functools import lru_cache

KEV_CATALOG_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@lru_cache(maxsize=1)
def _load_kev_catalog() -> set[str]:
    """Downloads and caches the full set of CVE IDs in CISA's Known
    Exploited Vulnerabilities catalog. Cached for the process lifetime
    since this changes infrequently and we don't want to re-download
    on every lookup."""
    response = requests.get(KEV_CATALOG_URL, timeout=30)
    response.raise_for_status()
    data = response.json()

    return {entry["cveID"] for entry in data.get("vulnerabilities", [])}


def is_actively_exploited(cve_id: str) -> bool:
    """Returns True if the given CVE appears in CISA's KEV catalog,
    meaning it has confirmed evidence of active exploitation in the wild."""
    catalog = _load_kev_catalog()
    return cve_id in catalog