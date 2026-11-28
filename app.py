import os
import joblib
from flask import Flask, render_template_string, request
from url_analyzer import analyze_url

app = Flask(__name__)

MODEL_PATH = "phishing_model.joblib"
model = joblib.load(MODEL_PATH) if os.path.exists(MODEL_PATH) else None

HTML_PAGE = """
<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <title>Türkçe Oltalama Tespit Sistemi</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 820px; margin: 40px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }
    .card { background: #1e293b; padding: 24px; border-radius: 12px; border: 1px solid #334155; }
    select, textarea, input, button { width: 100%; margin-top: 10px; padding: 10px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; box-sizing: border-box; }
    textarea { min-height: 120px; resize: vertical; }
    button { background: #2563eb; border: none; font-weight: bold; cursor: pointer; }
    button:hover { background: #1d4ed8; }
    .result { margin-top: 20px; padding: 16px; border-radius: 10px; background: #0f172a; border-left: 5px solid #38bdf8; }
    .meta { color: #94a3b8; font-size: 14px; margin-top: 6px; }
    ul { margin: 8px 0 0 18px; }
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
      <div class="meta">Tür: {{ sonuc.tur }} | Skor: {{ sonuc.skor }}</div>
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

@app.route("/", methods=["GET", "POST"])
def index():
    tur = "Email"
    metin = ""
    sonuc = None

    if request.method == "POST":
        tur = request.form.get("tur", "Email")
        metin = (request.form.get("metin") or "").strip()

        if metin:
            if tur == "URL":
                u_res = analyze_url(metin, model=model)
                sonuc = {
                    "tur": "URL",
                    "karar": u_res["durum"],
                    "skor": f"{u_res['risk_skoru']}/100" + (f" (Model: {u_res['model_olasiligi']})" if u_res["model_olasiligi"] is not None else ""),
                    "nedenler": u_res["nedenler"],
                }
            else:
                if model is None:
                    sonuc = {
                        "tur": tur,
                        "karar": "Model bulunamadı",
                        "skor": "-",
                        "nedenler": ["Önce train.py çalıştırarak phishing_model.joblib oluşturmalısın."],
                    }
                else:
                    sample = f"[TUR:{tur}] [TEMA:kullanici_girdisi] {metin}"
                    pred = model.predict([sample])[0]
                    probs = model.predict_proba([sample])[0]
                    classes = list(model.classes_)
                    conf = max(probs) if len(probs) else 0.0
                    phish_prob = probs[classes.index("Oltalama")] if "Oltalama" in classes else conf
                    sonuc = {
                        "tur": tur,
                        "karar": f"{pred} (Oltalama Olasılığı: %{phish_prob * 100:.1f})",
                        "skor": f"%{conf * 100:.1f} güven",
                        "nedenler": [f"NLP modeli ({tur}) girdiyi '{pred}' sınıfında değerlendirdi."],
                    }

    return render_template_string(HTML_PAGE, tur=tur, metin=metin, sonuc=sonuc)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
