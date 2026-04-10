"""
utils/preprocessing.py
-----------------------
Feature engineering, cleaning, and label encoding shared by
train.py, predict.py, and the Flask API.
"""

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, LabelEncoder
import joblib, os, glob

# ── Feature list — must match models/metrics.json feature_cols exactly ───────
# Loaded dynamically from metrics.json so train.py and predict always agree.
import json as _json

def _load_features():
    _mdir = os.path.join(os.path.dirname(__file__), "..", "models")
    _path = os.path.join(_mdir, "metrics.json")
    try:
        with open(_path) as _f:
            return _json.load(_f)["feature_cols"]
    except Exception:
        # Fallback to the 20 core CICIDS2017 features used by the trained model
        return [
            "Destination Port", "Flow Duration",
            "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
            "Bwd Packet Length Max", "Bwd Packet Length Mean",
            "Flow Bytes/s", "Flow Packets/s",
            "Flow IAT Mean", "Flow IAT Std",
            "Fwd IAT Mean", "Bwd IAT Mean",
            "Fwd PSH Flags", "SYN Flag Count", "ACK Flag Count",
        ]

FEATURES = _load_features()

LABEL_COL = "Label"

SEVERITY_MAP = {
    "BENIGN":                    "None",
    "Bot":                       "Medium",
    "Infiltration":              "High",
    "FTP-Patator":               "High",
    "SSH-Patator":               "High",
    "Web Attack":                "High",
    "Web Attack – Brute Force":  "High",
    "Web Attack – XSS":          "High",
    "Web Attack – Sql Injection":"High",
    "DoS slowloris":             "High",
    "DoS Slowhttptest":          "High",
    "DoS GoldenEye":             "Critical",
    "DoS Hulk":                  "Critical",
    "DDoS":                      "Critical",
    "PortScan":                  "High",
    "Heartbleed":                "Critical",
}

MODELS_DIR = os.path.join(os.path.dirname(__file__), "..", "models")


def load_cicids_csvs(data_dir: str) -> pd.DataFrame:
    """Load one or multiple CICIDS2017 CSV files from a directory."""
    csv_files = glob.glob(os.path.join(data_dir, "*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {data_dir}")
    frames = []
    for f in csv_files:
        print(f"  Loading {os.path.basename(f)} …")
        df = pd.read_csv(f, low_memory=False)
        df.columns = df.columns.str.strip()
        frames.append(df)
    combined = pd.concat(frames, ignore_index=True)
    print(f"  Combined shape: {combined.shape}")
    return combined


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Drop duplicates, handle inf/NaN, align column names."""
    df = df.drop_duplicates()
    # Standardise label column name variations
    for candidate in ["Label", " Label", "label"]:
        if candidate in df.columns:
            df = df.rename(columns={candidate: "Label"})
            break
    # Keep only known feature cols + label
    available = [c for c in FEATURES if c in df.columns]
    missing   = [c for c in FEATURES if c not in df.columns]
    if missing:
        print(f"  ⚠ Missing features (will be zero-filled): {missing[:5]} …")
        for c in missing:
            df[c] = 0.0
    df = df[available + missing + ["Label"]].copy()
    # Replace inf with NaN then fill
    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], np.nan)
    df[FEATURES] = df[FEATURES].fillna(0)
    # Clip extreme values
    df[FEATURES] = df[FEATURES].clip(-1e9, 1e9)
    # Normalise label strings
    df["Label"] = df["Label"].str.strip()
    df["Label"] = df["Label"].replace({
        "Web Attack \x96 Brute Force": "Web Attack",
        "Web Attack \x96 XSS":         "Web Attack",
        "Web Attack \x96 Sql Injection":"Web Attack",
        "DoS Slowhttptest":             "DoS slowloris",
        "DoS slowhttptest":             "DoS slowloris",
    })
    return df


def encode_labels(df: pd.DataFrame):
    """Return X (ndarray), y (ndarray), classes (list), encoder."""
    le = LabelEncoder()
    y  = le.fit_transform(df["Label"])
    X  = df[FEATURES].values.astype(np.float32)
    return X, y, list(le.classes_), le


def fit_scaler(X_train: np.ndarray) -> StandardScaler:
    scaler = StandardScaler()
    scaler.fit(X_train)
    return scaler


def save_artifacts(scaler, le, classes):
    os.makedirs(MODELS_DIR, exist_ok=True)
    joblib.dump(scaler,  os.path.join(MODELS_DIR, "scaler.pkl"))
    joblib.dump(le,      os.path.join(MODELS_DIR, "label_encoder.pkl"))
    joblib.dump(classes, os.path.join(MODELS_DIR, "classes.pkl"))
    print(f"  Artifacts saved → {MODELS_DIR}")


def load_artifacts():
    scaler  = joblib.load(os.path.join(MODELS_DIR, "scaler.pkl"))
    le      = joblib.load(os.path.join(MODELS_DIR, "label_encoder.pkl"))
    classes = joblib.load(os.path.join(MODELS_DIR, "classes.pkl"))
    return scaler, le, classes


def severity(label: str) -> str:
    return SEVERITY_MAP.get(label, "Medium")
