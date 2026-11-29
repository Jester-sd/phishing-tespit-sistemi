import ipaddress
import os
import re
from urllib.parse import urlparse
import joblib

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".icu", ".shop", ".cfd", ".online", ".site",
    ".click", ".link", ".work", ".support", ".rest", ".tk", ".ml", ".ga", ".cf",
    ".vip", ".pro", ".pw", ".cc", ".buzz", ".monster"
}

PHISHING_KEYWORDS = [
    "giris", "login", "verify", "dogrulama", "sifre", "parola", "odeme",
    "fatura", "ceza", "kargo", "teslimat", "iade", "kampanya", "hediye",
    "burs", "randevu", "panel", "auth", "account", "security", "guvenlik",
    "e-devlet", "edevlet", "ptt", "mhrs", "gib", "turkiye-gov"
]

HIGH_RISK_FILE_KEYWORDS = [
    "crack", "patch", "keygen", "torrent", "hile", "mod",
    "oyunindir", "fullprogramlarindir", "programindir", "oyun-indir"
]

SOFT_DOWNLOAD_KEYWORDS = [
    "indir", "download", "setup", "apk", "full"
]

TRUSTED_DOMAINS = {
    "microsoft.com", "apple.com", "google.com", "github.com", "docs.python.org",
    "python.org", "nodejs.org", "ubuntu.com", "mozilla.org", "videolan.org",
    "steampowered.com", "store.steampowered.com", "steamcommunity.com",
    "turkiye.gov.tr", "munzur.edu.tr", "tubitak.gov.tr", "resmigazete.gov.tr",
    "saglik.gov.tr", "mhrs.gov.tr", "ptt.gov.tr", "gib.gov.tr", "yok.gov.tr",
    "aa.com.tr", "btkakademi.gov.tr", "mevzuat.gov.tr"
}

BRAND_TARGETS = {
    "steam": "steampowered.com",
    "edevlet": "turkiye.gov.tr",
    "e-devlet": "turkiye.gov.tr",
    "turkiye": "turkiye.gov.tr",
    "ptt": "ptt.gov.tr",
    "mhrs": "mhrs.gov.tr",
    "gib": "gib.gov.tr",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "google": "google.com",
    "github": "github.com",
}

LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
})


def is_ip_host(host: str) -> bool:
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def is_trusted_domain(host: str) -> bool:
    if not host:
        return False
    return any(host == td or host.endswith("." + td) for td in TRUSTED_DOMAINS)


def analyze_url(raw_url: str, model=None) -> dict:
    url = (raw_url or "").strip()
    parse_target = url if url.startswith(("http://", "https://")) else "http://" + url

    parsed = urlparse(parse_target)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    full_lower = parse_target.lower()

    score = 0
    reasons = []
    structural_signals = 0
    trusted_host = is_trusted_domain(host)

    if scheme != "https":
        score += 15
        structural_signals += 1
        reasons.append("HTTPS yerine şifresiz HTTP kullanılıyor")

    if not host:
        score += 40
        structural_signals += 1
        reasons.append("Geçerli bir alan adı (host) bulunamadı")
    elif is_ip_host(host):
        score += 45
        structural_signals += 1
        reasons.append("Alan adı yerine doğrudan IP adresi kullanılmış")

    if "@" in parse_target:
        score += 35
        structural_signals += 1
        reasons.append("URL içinde '@' yönlendirme/kimlik gizleme karakteri var")

    if not trusted_host and len(parse_target) > 85:
        score += 10
        structural_signals += 1
        reasons.append(f"URL uzunluğu oldukça fazla ({len(parse_target)} karakter)")

    hyphen_count = host.count("-")
    if not trusted_host and hyphen_count >= 2:
        score += 15
        structural_signals += 1
        reasons.append(f"Alan adında çok sayıda tire ('-') var ({hyphen_count} adet)")

    parts = [p for p in host.split(".") if p]
    if not trusted_host and len(parts) >= 4:
        score += 15
        structural_signals += 1
        reasons.append(f"Alt alan adı derinliği yüksek ({len(parts) - 2} seviye)")

    matched_tld = next((tld for tld in SUSPICIOUS_TLDS if host.endswith(tld)), None)
    if matched_tld and not trusted_host:
        score += 25
        structural_signals += 1
        reasons.append(f"Yüksek riskli/sık kullanılan şüpheli TLD tespit edildi ({matched_tld})")

    matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in full_lower]
    if matched_kw and not trusted_host:
        kw_points = min(25, 10 * len(matched_kw))
        score += kw_points
        reasons.append(f"Oltalama anahtar ifadeleri bulundu: {', '.join(matched_kw[:5])}")

    matched_hr = [kw for kw in HIGH_RISK_FILE_KEYWORDS if kw in full_lower]
    if matched_hr and not trusted_host:
        hr_points = min(35, 25 + 5 * (len(matched_hr) - 1))
        score += hr_points
        reasons.append(f"Yüksek riskli dosya/oyun indirme ifadesi bulundu: {', '.join(matched_hr[:5])}")

    matched_soft = [kw for kw in SOFT_DOWNLOAD_KEYWORDS if kw in full_lower]
    if matched_soft and not trusted_host and not matched_hr:
        if structural_signals > 0 or matched_kw:
            soft_points = min(20, 12 + 4 * (len(matched_soft) - 1))
            score += soft_points
            reasons.append(f"Şüpheli bağlamda indirme/kurulum ifadesi bulundu: {', '.join(matched_soft[:5])}")
        else:
            score += 5
            reasons.append(f"İndirme/kurulum ifadesi var (tek başına düşük risk): {', '.join(matched_soft[:5])}")

    if any(re.search(r"[^a-z0-9.-]", ch) for ch in host):
        score += 20
        structural_signals += 1
        reasons.append("Alan adında ASCII dışı veya homograph riski taşıyan karakter var")

    model_prob_phishing = None
    if model is not None:
        sample = f"[TUR:URL] [TEMA:baglanti_analizi] {parse_target}"
        try:
            probs = model.predict_proba([sample])[0]
            classes = list(model.classes_)
            if "Oltalama" in classes:
                idx = classes.index("Oltalama")
                model_prob_phishing = float(probs[idx])
                if trusted_host and score < 25:
                    score = int(min(15, round(score * 0.5 + model_prob_phishing * 100 * 0.15)))
                else:
                    score = int(min(100, round(score * 0.75 + model_prob_phishing * 100 * 0.25)))
        except Exception:
            pass

    if trusted_host:
        reasons.insert(0, "Bilinen güvenilir alan adı listesinde yer alıyor")

    score = max(0, min(100, score))
    if score >= 60:
        risk_level = "Yüksek Risk (Oltalama)"
    elif score >= 25:
        risk_level = "Orta Risk (Şüpheli)"
    else:
        risk_level = "Düşük Risk (Güvenilir)"

    return {
        "url": raw_url,
        "host": host,
        "risk_skoru": score,
        "durum": risk_level,
        "model_olasiligi": round(model_prob_phishing, 4) if model_prob_phishing is not None else None,
        "nedenler": reasons,
    }


def analyze_novel_url(raw_url: str) -> dict:
    url = (raw_url or "").strip()
    parse_target = url if url.startswith(("http://", "https://")) else "http://" + url
    host = (urlparse(parse_target).hostname or "").lower()

    if not host or is_trusted_domain(host):
        return {"novel_url_score": 0, "reasons": []}

    normalized_host = host.translate(LEET_MAP)
    compact_host = re.sub(r"[^a-z0-9]", "", normalized_host)

    score = 0
    reasons = []

    for brand, official_domain in BRAND_TARGETS.items():
        clean_brand = re.sub(r"[^a-z0-9]", "", brand)
        if clean_brand and clean_brand in compact_host and not host.endswith(official_domain):
            if normalized_host != host:
                score += 35
                reasons.append(f"'{brand}' markası sayı/karakter dönüşümü (leet-speak) ile taklit ediliyor ({official_domain} değil)")
            else:
                score += 25
                reasons.append(f"Resmi alan adı '{official_domain}' olmayan bir adreste '{brand}' ifadesi geçiyor")
            break

    return {
        "novel_url_score": min(100, score),
        "reasons": reasons,
    }


def main():
    model = joblib.load("phishing_model.joblib") if os.path.exists("phishing_model.joblib") else None
    test_urls = [
        "https://www.fullprogramlarindir.net/kategori/pc-oyunlari-indiriniz",
        "https://store.steampowered.com/",
        "https://nodejs.org/en/download/",
        "https://www.oyunindir.vip/kategori/pc-oyun-indir",
        "http://st3am-destek.xyz/login",
    ]
    for u in test_urls:
        res = analyze_url(u, model=model)
        novel = analyze_novel_url(u)
        print(f"\nURL       : {res['url']}")
        print(f"Risk Skoru: {res['risk_skoru']}/100 -> {res['durum']}")
        if novel["novel_url_score"]:
            print(f"Taklit Sk : +{novel['novel_url_score']} ({', '.join(novel['reasons'])})")
        if res["model_olasiligi"] is not None:
            print(f"Model Olas: {res['model_olasiligi']}")
        print(f"Nedenler  : {', '.join(res['nedenler']) if res['nedenler'] else 'Belirgin risk bulunamadı'}")


if __name__ == "__main__":
    main()