import os
from urllib.parse import urlparse


def extract_domain(target: str) -> str:
    raw = (target or "").strip().lower()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "http://" + raw
    host = (urlparse(raw).hostname or "").strip(".")
    return host


def search_threat_context(query_or_url: str) -> dict:
    """
    AI Searcher katmani:
    Dis arama/LLM API anahtari tanimliysa genisletilebilir;
    anahtar yoksa sistemin kirilmadan calismasi icin guvenli yerelde durum doner.
    """
    domain = extract_domain(query_or_url)
    api_key = os.getenv("AI_SEARCHER_API_KEY", "").strip()

    if not api_key:
        return {
            "query": query_or_url,
            "domain": domain,
            "mode": "offline_fallback",
            "context_risk_delta": 0,
            "findings": [
                "Harici AI Searcher API anahtari (AI_SEARCHER_API_KEY) tanimli degil; yerel hibrit analiz aktif."
            ],
        }

    # Buraya istenen harici Search / LLM API cagrisi eklenebilir
    return {
        "query": query_or_url,
        "domain": domain,
        "mode": "api_ready",
        "context_risk_delta": 0,
        "findings": [f"'{domain or query_or_url}' icin AI Searcher sorgusu hazir."],
    }