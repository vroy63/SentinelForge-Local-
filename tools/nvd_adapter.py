import requests

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cve_details(cve_id: str) -> dict:
    """Fetches CVSS score and severity for a given CVE ID from the NVD API.

    Returns a dict with cve_id, cvss_score, cvss_severity.
    Raises ValueError if the CVE is not found or has no CVSS data.
    """
    response = requests.get(
        NVD_BASE_URL,
        params={"cveId": cve_id},
        headers={"Accept": "application/json"},
        timeout=30,
    )
    response.raise_for_status()
    data = response.json()

    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        raise ValueError(f"CVE {cve_id} not found in NVD")

    cve_data = vulnerabilities[0]["cve"]
    metrics = cve_data.get("metrics", {})

    # Prefer CVSS v3.1, fall back to v3.0, then v2
    cvss_score = None
    cvss_severity = None

    for key in ("cvssMetricV31", "cvssMetricV30"):
        if key in metrics and metrics[key]:
            cvss_data = metrics[key][0]["cvssData"]
            cvss_score = cvss_data["baseScore"]
            cvss_severity = cvss_data["baseSeverity"]
            break

    if cvss_score is None and "cvssMetricV2" in metrics and metrics["cvssMetricV2"]:
        cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
        cvss_score = cvss_data["baseScore"]
        cvss_severity = metrics["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")

    if cvss_score is None:
        raise ValueError(f"CVE {cve_id} has no CVSS data available in NVD")

    return {
        "cve_id": cve_id,
        "cvss_score": cvss_score,
        "cvss_severity": cvss_severity,
    }