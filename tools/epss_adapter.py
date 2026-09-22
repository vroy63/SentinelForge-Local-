import requests


def fetch_epss_score(cve_id: str) -> float:
    """Fetches the EPSS (Exploit Prediction Scoring System) probability
    for a given CVE from the FIRST.org API. Returns a float 0.0-1.0.
    """
    response = requests.get(
        "https://api.first.org/data/v1/epss",
        params={"cve": cve_id},
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()

    results = data.get("data", [])
    if not results:
        # Not every CVE has an EPSS score (e.g. very new or very old entries)
        return 0.0

    return float(results[0]["epss"])