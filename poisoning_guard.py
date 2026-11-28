import hashlib
import re
from pathlib import Path
import pandas as pd


def normalize_text(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "").strip().lower())
    return cleaned


def text_hash(text: str) -> str:
    return hashlib.sha256(normalize_text(text).encode("utf-8")).hexdigest()


def validate_and_filter_samples(
    new_rows: list[dict],
    existing_df: pd.DataFrame,
    text_col: str = "metin",
    label_col: str = "etiket",
    model=None,
    quarantine_path: str = "quarantine_samples.csv",
    max_batch_size: int = 200,
) -> tuple[pd.DataFrame, pd.DataFrame, list[str]]:
    """
    new_rows: [{"metin": "...", "etiket": 1 veya 0}, ...]
    Döner: (accepted_df, quarantined_df, rejection_logs)
    """
    logs: list[str] = []
    accepted: list[dict] = []
    quarantined: list[dict] = []

    if len(new_rows) > max_batch_size:
        logs.append(f"Toplu ekleme limiti asildi ({len(new_rows)} > {max_batch_size}); ilk {max_batch_size} kayit islenecek.")
        new_rows = new_rows[:max_batch_size]

    existing_hashes = set()
    if not existing_df.empty and text_col in existing_df.columns:
        existing_hashes = {text_hash(str(x)) for x in existing_df[text_col].dropna()}

    seen_batch_hashes = set()

    for row in new_rows:
        raw_text = str(row.get(text_col, "") or "").strip()
        label = row.get(label_col)

        if len(raw_text) < 10:
            logs.append("Reddedildi: metin cok kisa veya bos.")
            continue

        if label not in (0, 1, "0", "1"):
            logs.append(f"Reddedildi: gecersiz etiket ({label}).")
            continue

        norm_label = int(label)
        h = text_hash(raw_text)

        if h in existing_hashes or h in seen_batch_hashes:
            logs.append("Reddedildi: mukerrer (duplicate) kayit.")
            continue

        # Opsiyonel: mevcut model ile asiri celiski kontrolu
        if model is not None and hasattr(model, "predict_proba"):
            try:
                proba_phishing = float(model.predict_proba([raw_text])[0][1])
                if norm_label == 0 and proba_phishing >= 0.92:
                    quarantined.append({**row, text_col: raw_text, label_col: norm_label, "reason": f"high_conf_phishing_vs_benign({proba_phishing:.2f})"})
                    logs.append(f"Karantina: model %{proba_phishing*100:.1f} oltalama diyor ama etiket 0.")
                    continue
                if norm_label == 1 and proba_phishing <= 0.08:
                    quarantined.append({**row, text_col: raw_text, label_col: norm_label, "reason": f"high_conf_benign_vs_phishing({proba_phishing:.2f})"})
                    logs.append(f"Karantina: model %{proba_phishing*100:.1f} oltalama diyor ama etiket 1.")
                    continue
            except Exception:
                pass

        seen_batch_hashes.add(h)
        accepted.append({text_col: raw_text, label_col: norm_label})

    accepted_df = pd.DataFrame(accepted)
    quarantined_df = pd.DataFrame(quarantined)

    if not quarantined_df.empty:
        q_file = Path(quarantine_path)
        if q_file.exists():
            quarantined_df.to_csv(q_file, mode="a", header=False, index=False)
        else:
            quarantined_df.to_csv(q_file, index=False)

    return accepted_df, quarantined_df, logs