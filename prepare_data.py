import re
import pandas as pd

V2_PATH = r"C:\Users\Serdar\Downloads\turkphish_v2.csv"
SMS_PATH = r"C:\Users\Serdar\Downloads\spam.csv"
LOCAL_URL_FILE = "usom_url_list.txt"

FALLBACK_MALICIOUS_URLS = [
    "http://e-sahibinden.ile-sepet-islemleri.info.tr/",
    "http://giris-mobilde.online/login",
    "http://kasim-ozel.online/odeme",
    "http://tuvturkklakskfa.xyz/randevu",
    "http://vakifbank.vercel.app/giris",
    "http://hzmdosya.com/indir",
    "http://ksrsxdcsad.giize.com/verify",
    "http://poadvnave.giize.com/auth",
    "http://olycywumuhu.online/claim",
    "http://mhyklerdnvusm.cfd/panel",
    "http://ptt-kargo-takip.top/teslimat",
    "http://e-devlet-giris.icu/dogrulama",
    "http://ziraat-mobil-guvenlik.shop/giris",
    "http://mhrs-randevu-iptal.xyz/panel",
    "http://turkiye-gov-tr.site/kimlik",
]

TRUSTED_URLS = [
    "https://www.turkiye.gov.tr/",
    "https://www.munzur.edu.tr/",
    "https://www.tubitak.gov.tr/",
    "https://www.resmigazete.gov.tr/",
    "https://www.saglik.gov.tr/",
    "https://mhrs.gov.tr/",
    "https://www.ptt.gov.tr/",
    "https://www.gib.gov.tr/",
    "https://www.yok.gov.tr/",
    "https://www.aa.com.tr/",
    "https://github.com/",
    "https://docs.python.org/",
    "https://www.btkakademi.gov.tr/",
    "https://www.yoksis.gov.tr/",
    "https://www.mevzuat.gov.tr/",
]

def clean_text(t):
    return re.sub(r"\s+", " ", str(t).replace("\r\n", " ").replace("\n", " ").strip())

def normalize_url(u):
    u = clean_text(u).replace("[.]", ".")
    if not u or u.startswith("#"):
        return None
    if not u.startswith(("http://", "https://")):
        u = "http://" + u
    return u

def load_urls():
    mal_urls = []
    try:
        with open(LOCAL_URL_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                nu = normalize_url(line)
                if nu:
                    mal_urls.append(nu)
    except FileNotFoundError:
        pass

    kaynak = "local_url_list"
    if not mal_urls:
        mal_urls = FALLBACK_MALICIOUS_URLS
        kaynak = "sgb_usom_seed_urls"

    rows = []
    for u in mal_urls:
        rows.append({
            "tur": "URL",
            "kaynak_veri": kaynak,
            "tema": "zararli_baglanti",
            "metin": u,
            "kategori": "Oltalama",
        })

    rep = max(1, len(rows) // len(TRUSTED_URLS))
    for _ in range(rep):
        for tu in TRUSTED_URLS:
            rows.append({
                "tur": "URL",
                "kaynak_veri": "trusted_tr_ref",
                "tema": "resmi_site",
                "metin": tu,
                "kategori": "Güvenilir",
            })

    return pd.DataFrame(rows)

def main():
    df_v2 = pd.read_csv(V2_PATH)
    v2_rows = [{
        "tur": "Email",
        "kaynak_veri": "turkphish_v2",
        "tema": clean_text(r.get("tema", "genel")),
        "metin": f"{clean_text(r.get('konu', ''))} | {clean_text(r.get('icerik', ''))}".strip(" |"),
        "kategori": "Oltalama" if str(r.get("kategori", "")).strip().lower().startswith("o") else "Güvenilir"
    } for _, r in df_v2.iterrows()]

    df_sms = pd.read_csv(SMS_PATH)
    sms_rows = [{
        "tur": "SMS",
        "kaynak_veri": "tr_sms_spam",
        "tema": clean_text(r.get("kategori", "sms")),
        "metin": clean_text(r.get("metin", "")),
        "kategori": "Oltalama" if str(r.get("label", "")).strip().lower() in ("spam", "oltalama", "1", "phishing") else "Güvenilir"
    } for _, r in df_sms.iterrows()]

    df_url = load_urls()

    unified = pd.concat([pd.DataFrame(v2_rows), pd.DataFrame(sms_rows), df_url], ignore_index=True)
    unified = unified[unified["metin"].str.len() > 2].drop_duplicates(subset=["tur", "metin"]).reset_index(drop=True)
    unified.to_csv("unified_dataset.csv", index=False, encoding="utf-8-sig")

    print("TAMAMLANDI -> unified_dataset.csv")
    print("Toplam satir:", len(unified))
    print(unified["tur"].value_counts())
    print(unified["kategori"].value_counts())

if __name__ == "__main__":
    main()
