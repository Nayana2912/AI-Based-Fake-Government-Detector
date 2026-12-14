import re
from pathlib import Path
import joblib

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "model.pkl"

def preprocess(url):
    """Shared by training and prediction. The scheme is removed (HTTPS is scored separately)."""
    return re.sub(r"[^a-z0-9]+", " ", re.sub(r"^https?://", "", url.lower())).strip()

def predict(url):
    """Return the 'suspicious' probability (0-1), or None if the model cannot be used."""
    try:
        return float(joblib.load(MODEL_PATH).predict_proba([preprocess(url)])[0][1])
    except Exception:
        return None
