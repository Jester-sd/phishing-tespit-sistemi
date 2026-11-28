import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

DATA_PATH = "unified_dataset.csv"
MODEL_PATH = "phishing_model.joblib"

def main():
    df = pd.read_csv(DATA_PATH)
    df = df.dropna(subset=["metin", "kategori"]).reset_index(drop=True)

    # Tur ve tema bilgisini metinle zenginlestir
    features = (
        "[TUR:" + df["tur"].fillna("GENEL").astype(str) + "] "
        + "[TEMA:" + df["tema"].fillna("genel").astype(str) + "] "
        + df["metin"].astype(str)
    )
    labels = df["kategori"].astype(str)

    X_train, X_test, y_train, y_test = train_test_split(
        features,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )

    vectorizer = FeatureUnion([
        ("word", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=25000,
            lowercase=True,
            sublinear_tf=True,
        )),
        ("char", TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            max_features=30000,
            lowercase=True,
            sublinear_tf=True,
        )),
    ])

    pipeline = Pipeline([
        ("tfidf", vectorizer),
        ("clf", LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        )),
    ])

    print("[BILGI] Model egitiliyor...")
    pipeline.fit(X_train, y_train)

    preds = pipeline.predict(X_test)
    acc = accuracy_score(y_test, preds)

    print(f"\n=== TEST SONUCLARI (Accuracy: {acc:.4f}) ===")
    print(classification_report(y_test, preds, digits=4))

    joblib.dump(pipeline, MODEL_PATH)
    print(f"[OK] Model kaydedildi: {MODEL_PATH}")

if __name__ == "__main__":
    main()
import joblib
import pandas as pd
from poisoning_guard import validate_and_filter_samples

# 1. Mevcut model varsa yükle (çelişkili etiketleri karantinaya ayırmak için)
existing_model = None
try:
    existing_model = joblib.load("phishing_model.joblib")
except Exception:
    pass

# 2. Yeni aday veriler varsa (örneğin new_samples.csv) süz
new_csv = "new_samples.csv"
try:
    new_df = pd.read_csv(new_csv)
    accepted_df, quarantined_df, logs = validate_and_filter_samples(
        new_rows=new_df.to_dict(orient="records"),
        existing_df=df,
        text_col="metin",   # Kendi kolon adın farklıysa güncelle
        label_col="etiket", # Kendi kolon adın farklıysa güncelle
        model=existing_model,
    )
    if not accepted_df.empty:
        df = pd.concat([df, accepted_df], ignore_index=True)
    for line in logs:
        print("[POISONING GUARD]", line)
except FileNotFoundError:
    pass