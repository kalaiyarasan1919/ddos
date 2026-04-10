"""
utils/predictor.py
------------------
Loads trained models once and exposes predict() for the Flask API.
Supports both ensemble.pkl and ensemble_model.pkl naming conventions.
"""

import os, json
import numpy as np
import joblib
from utils.preprocessing import FEATURES, MODELS_DIR, severity

_ensemble = None
_scaler   = None
_le       = None
_classes  = None
_metrics  = None


def _load():
    global _ensemble, _scaler, _le, _classes, _metrics
    if _ensemble is not None:
        return
    try:
        # Support both naming conventions
        for name in ["ensemble.pkl", "ensemble_model.pkl"]:
            p = os.path.join(MODELS_DIR, name)
            if os.path.exists(p):
                _ensemble = joblib.load(p)
                break
        if _ensemble is None:
            raise FileNotFoundError("No ensemble model file found")

        _scaler = joblib.load(os.path.join(MODELS_DIR, "scaler.pkl"))
        _le     = joblib.load(os.path.join(MODELS_DIR, "label_encoder.pkl"))

        # classes.pkl may not exist — derive from label encoder
        classes_path = os.path.join(MODELS_DIR, "classes.pkl")
        _classes = joblib.load(classes_path) if os.path.exists(classes_path) \
                   else list(_le.classes_)

        with open(os.path.join(MODELS_DIR, "metrics.json")) as f:
            _metrics = json.load(f)

    except FileNotFoundError as e:
        raise RuntimeError(f"Models not found ({e}). Run  python train.py  first.")


def predict(feature_vector: list) -> dict:
    _load()
    X        = np.array(feature_vector, dtype=np.float32).reshape(1, -1)
    X_scaled = _scaler.transform(X)
    proba    = _ensemble.predict_proba(X_scaled)[0]
    idx      = int(np.argmax(proba))
    label    = _classes[idx]
    conf     = float(proba[idx]) * 100
    probs    = {cls: round(float(p) * 100, 2) for cls, p in zip(_classes, proba)}
    return {
        "label":         label,
        "confidence":    round(conf, 2),
        "severity":      severity(label),
        "probabilities": probs,
    }


def get_metrics() -> dict:
    _load()
    return _metrics


def get_classes() -> list:
    _load()
    return _classes


def models_ready() -> bool:
    try:
        _load()
        return True
    except Exception:
        return False
