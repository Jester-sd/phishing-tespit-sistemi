import os
import re
import traceback
import joblib
from flask import Flask, render_template_string, request

import url_analyzer
import ai_searcher

app = Flask(__name__)

MODEL_PATH = "phishing_model.joblib"
model = joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None

URL_PATTERN = re.compile(r"(https?://\S+|www\.\S+)", re.IGNORECASE)

HTML_PAGE = """
<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <title>Türkçe Oltalama Tespit Sistemi</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 880px; margin: 40px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }
    .card { background: #1e293b; padding: 24px; border-radius: 12px; border: 1px solid #334155; }
    select, textarea, button { width: 100%; margin-top: 10px; padding: 10px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; box-sizing: border-box; }
    textarea { min-height: 120px; resize: vertical; }
    button { background: #2563eb; border: none; font-weight: bold; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    .result { margin-top: 20px; padding: 16px; border-radius: 10px; background: #0f172a; border-left: 5px solid #38bdf8; }
    .meta { color: #94a3b8; font-size: 14px; margin-top: 6px; }
    .breakdown { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 14px; }
    .box { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 10px; }
    .box-title { font-size: 12px; color: #94a3b8; }
    .box-val { font-size: 18px; font-weight: bold; margin-top: 4px; color: #f8fafc; }
    ul { margin: 12px 0 0 18px; }
    @media (max-width: 640px) { .breakdown { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="card">
    <h2>Türkçe Oltalama Tespit Sistemi (Email / SMS / URL)</h2>
    <form method="post">
      <label>Girdi Türü</label>
      <select name="tur">
        <option value="Email" {% if tur == 'Email' %}selected{% endif %}>Email</option>
        <option value="SMS" {% if tur == 'SMS' %}selected{% endif %}>SMS</option>
        <option value="URL" {% if tur == 'URL' %}selected{% endif %}>URL</option>
      </select>

      <label style="display:block; margin-top:12px;">İçerik / Bağlantı</label>
      <textarea name="metin" placeholder="Analiz etmek istediğin e-posta metnini, SMS mesajını veya URL'yi buraya yapıştır...">{{ metin }}</textarea>

      <button type="submit">Analiz Et</button>
    </form>

    {% if sonuc %}
    <div class="result">
      <div><strong>Sonuç:</strong> {{ sonuc.karar }}</div>
      <div class="meta">Tür: {{ sonuc.tur }} | Toplam Skor: {{ sonuc.skor }}</div>

      <div class="breakdown">
        <div class="box">
          <div class="box-title">ML Model Skoru</div>
          <div class="box-val">{{ sonuc.kirilim.ml }}</div>
        </div>
        <div class="box">
          <div class="box-title">URL / Taklit Skoru</div>
          <div class="box-val">{{ sonuc.kirilim.url }}</div>
        </div>
        <div class="box">
          <div class="box-title">AI Searcher Farkı</div>
          <div class="box-val">{{ sonuc.kirilim.ai }}</div>
        </div>
      </div>

      {% if sonuc.nedenler %}
      <ul>
        {% for n in sonuc.nedenler %}
        <li>{{ n }}</li>
        {% endfor %}
      </ul>
      {% endif %}
    </div>
    {% endif %}
  </div>
</body>
</html>
"""


def _safe_int(val, default: int = 0) -> int:
    try:
        if val is None or isinstance(val, bool):
            return default
        return int(float(str(val).strip().replace("%", "")))
    except Exception:
        return default


def _call_url_analyzer(url: str) -> dict:
    for fn_name in ("analyze_url", "analyze", "evaluate_url"):
        fn = getattr(url_analyzer, fn_name, None)
        if callable(fn):
            try:
                try:
                    res = fn(url, model=model)
                except TypeError:
                    res = fn(url)
                if isinstance(res, dict):
                    score = res.get("risk_skoru", res.get("score", res.get("risk_score", 0)))
                    reasons = res.get("nedenler", res.get("reasons", [])) or []
                    return {
                        "score": _safe_int(score, 0),
                        "reasons": [str(r) for r in reasons if r],
                    }
            except Exception as e:
                return {"score": 0, "reasons": [f"URL analiz atlandı ({e})"]}
    return {"score": 0, "reasons": []}


def _call_novel_url(url: str) -> dict:
    for fn_name in ("analyze_novel_url", "analyze_brand_impersonation"):
        fn = getattr(url_analyzer, fn_name, None)
        if callable(fn):
            try:
                res = fn(url)
                if isinstance(res, dict):
                    score = res.get("novel_url_score", res.get("score", 0))
                    reasons = res.get("reasons", res.get("nedenler", [])) or []
                    return {
                        "score": _safe_int(score, 0),
                        "reasons": [str(r) for r in reasons if r],
                    }
            except Exception as e:
                return {"score": 0, "reasons": [f"Yeni URL analiz atlandı ({e})"]}
    return {"score": 0, "reasons": []}


def _call_ai_searcher(url: str, text: str) -> dict:
    for fn_name in ("search_threat_context", "search_context", "analyze_with_ai"):
        fn = getattr(ai_searcher, fn_name, None)
        if callable(fn):
            try:
                try:
                    res = fn(url or text)
                except TypeError:
                    res = fn(url=url, text=text)
                if isinstance(res, dict):
                    delta = res.get("context_risk_delta", res.get("risk_delta", 0))
                    findings = res.get("findings", res.get("reasons", [])) or []
                    return {
                        "delta": _safe_int(delta, 0),
                        "findings": [str(f) for f in findings if f],
                    }
            except Exception as e:
                return {"delta": 0, "findings": [f"Bağlam araması atlandı ({e})"]}
    return {"delta": 0, "findings": []}


def run_hybrid_analysis(tur: str, raw_input: str) -> dict:
    text = (raw_input or "").strip()
    reasons = []
    scores = []

    ml_score_display = "-"
    url_score_display = "-"
    ai_delta_display = "0"

    raw_urls = [u.rstrip(".,);]") for u in (URL_PATTERN.findall(text) if text else [])]
    if not raw_urls and tur == "URL" and text and " " not in text:
        raw_urls = [text]

    # 1. ML Metin Modeli
    if text and model is not None:
        try:
            sample = f"[TUR:{tur}] [TEMA:kullanici_girdisi] {text}"
            pred = model.predict([sample])[0]
            if hasattr(model, "predict_proba"):
                probs = model.predict_proba([sample])[0]
                classes = list(model.classes_)
                if "Oltalama" in classes:
                    phish_prob = float(probs[classes.index("Oltalama")])
                elif 1 in classes:
                    phish_prob = float(probs[classes.index(1)])
                else:
                    phish_prob = float(max(probs))
            else:
                phish_prob = 0.85 if str(pred).lower() in ("oltalama", "phishing", "1") else 0.15

            ml_score = round(phish_prob * 100)
            ml_score_display = f"{ml_score}/100"
            scores.append(ml_score)
            reasons.append(f"ML modeli ({tur}) oltalama olasılığı: %{phish_prob * 100:.1f} (Tahmin: {pred})")
        except Exception as e:
            ml_score_display = "Hata"
            reasons.append(f"ML model değerlendirme uyarısı: {e}")
    elif text and model is None:
        ml_score_display = "Yok"
        reasons.append("ML modeli (phishing_model.joblib) yüklü değil; kural/URL/bağlam analizi çalıştırıldı.")

    # 2. URL ve Taklit Analizi (birden fazla link varsa hepsine bakar)
    last_url_score = 0
    primary_url = raw_urls[0] if raw_urls else ""
    if raw_urls:
        best_url_score = 0
        for u in raw_urls:
            u_res = _call_url_analyzer(u)
            n_res = _call_novel_url(u)
            combined_u = max(u_res["score"], n_res["score"])
            best_url_score = max(best_url_score, combined_u)

            if u_res["score"]:
                scores.append(u_res["score"])
            if n_res["score"]:
                scores.append(n_res["score"])

            prefix = f"[{u}] " if len(raw_urls) > 1 else ""
            for r in u_res["reasons"] + n_res["reasons"]:
                item = prefix + r
                if item not in reasons:
                    reasons.append(item)

        last_url_score = best_url_score
        url_score_display = f"{best_url_score}/100"

    # 3. AI Searcher Bağlamı
    if primary_url or text:
        s_res = _call_ai_searcher(primary_url, text)
        delta = s_res["delta"]
        ai_delta_display = f"+{delta}" if delta > 0 else str(delta)
        if delta:
            base = last_url_score if primary_url else (scores[-1] if scores else 0)
            scores.append(max(0, min(100, base + delta)))
        for f in s_res["findings"]:
            if f not in reasons:
                reasons.append(f)

    final_score = min(100, max(scores)) if scores else 0

    if final_score >= 70:
        karar = "Yüksek Risk (Oltalama Şüphesi)"
    elif final_score >= 35:
        karar = "Orta Risk (Şüpheli)"
    else:
        karar = "Düşük Risk (Güvenilir Görünüyor)"

    return {
        "tur": tur,
        "karar": karar,
        "skor": f"{final_score}/100",
        "kirilim": {
            "ml": ml_score_display,
            "url": url_score_display,
            "ai": ai_delta_display,
        },
        "nedenler": reasons,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    tur = "Email"
    metin = ""
    sonuc = None

    if request.method == "POST":
        tur = request.form.get("tur", "Email")
        metin = (request.form.get("metin") or "").strip()

        if metin:
            try:
                sonuc = run_hybrid_analysis(tur, metin)
            except Exception as e:
                traceback.print_exc()
                sonuc = {
                    "tur": tur,
                    "karar": "Analiz sırasında hata oluştu",
                    "skor": "-",
                    "kirilim": {"ml": "-", "url": "-", "ai": "-"},
                    "nedenler": [str(e)],
                }

    return render_template_string(HTML_PAGE, tur=tur, metin=metin, sonuc=sonuc)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)