import os
import sys
import joblib
from url_analyzer import analyze_url


def predict_text(text: str, model, channel: str = "SMS") -> dict:
    ch = (channel or "SMS").strip().upper()
    if ch not in {"SMS", "EMAIL", "E-POSTA"}:
        ch = "SMS"
    tag_channel = "EMAIL" if ch in {"EMAIL", "E-POSTA"} else "SMS"
    formatted = f"[TUR:{tag_channel}] [TEMA:genel] {text.strip()}"

    pred = model.predict([formatted])[0]
    prob_phishing = None
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba([formatted])[0]
        classes = list(model.classes_)
        if "Oltalama" in classes:
            prob_phishing = float(probs[classes.index("Oltalama")])

    return {
        "tur": tag_channel,
        "tahmin": str(pred),
        "oltalama_olasiligi": round(prob_phishing, 4) if prob_phishing is not None else None,
    }


def run_interactive(model):
    print("\n--- Türkçe Oltalama Tespit CLI (Çıkmak için 'q' yaz) ---")
    while True:
        mode = input("\nTür seç [1: URL, 2: SMS, 3: EMAIL, q: Çıkış]: ").strip().lower()
        if mode in {"q", "quit", "exit"}:
            break
        if mode not in {"1", "2", "3"}:
            print("Geçersiz seçim. 1, 2, 3 veya q gir.")
            continue

        content = input("İçerik / URL gir: ").strip()
        if not content:
            print("Boş içerik girilemez.")
            continue

        if mode == "1":
            res = analyze_url(content, model=model)
            print(f"\n[URL] {res['url']}")
            print(f"Skor  : {res['risk_skoru']}/100 -> {res['durum']}")
            if res["model_olasiligi"] is not None:
                print(f"Model : {res['model_olasiligi']}")
            print(f"Neden : {', '.join(res['nedenler']) if res['nedenler'] else 'Belirgin risk bulunamadı'}")
        else:
            channel = "SMS" if mode == "2" else "EMAIL"
            res = predict_text(content, model=model, channel=channel)
            print(f"\n[{res['tur']}] Tahmin: {res['tahmin']}")
            if res["oltalama_olasiligi"] is not None:
                print(f"Oltalama Olasılığı: {res['oltalama_olasiligi']}")


def main():
    model_path = "phishing_model.joblib"
    if not os.path.exists(model_path):
        print(f"Hata: '{model_path}' bulunamadı. Önce 'python train.py' çalıştır.")
        sys.exit(1)

    model = joblib.load(model_path)

    if len(sys.argv) >= 2:
        arg1 = sys.argv[1].lower()
        if arg1 == "url" and len(sys.argv) >= 3:
            target = " ".join(sys.argv[2:])
            res = analyze_url(target, model=model)
            print(f"URL   : {res['url']}")
            print(f"Skor  : {res['risk_skoru']}/100 -> {res['durum']}")
            print(f"Neden : {', '.join(res['nedenler']) if res['nedenler'] else 'Belirgin risk bulunamadı'}")
            return
        elif arg1 in {"sms", "email"} and len(sys.argv) >= 3:
            target = " ".join(sys.argv[2:])
            res = predict_text(target, model=model, channel=arg1)
            print(f"[{res['tur']}] Tahmin: {res['tahmin']} (Olasılık: {res['oltalama_olasiligi']})")
            return

    run_interactive(model)


if __name__ == "__main__":
    main()
