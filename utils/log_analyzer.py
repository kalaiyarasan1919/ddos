"""
utils/log_analyzer.py
---------------------
Accepts uploaded log files in multiple formats and converts them into
the 78-feature vector that the ensemble model expects.

Supported input formats:
  1. CICIDS2017-style CSV  (already has all 78 features)
  2. CICFlowMeter CSV      (generated from PCAP using CICFlowMeter tool)
  3. Zeek/Bro conn.log     (tab-separated network connection log)
  4. Suricata eve.json     (NDJSON alert/flow log)
  5. NetFlow CSV           (generic NetFlow v9/IPFIX export)
  6. Generic CSV           (any CSV — we map best-effort by column name)

For PCAP files: use CICFlowMeter to convert first (instructions in README).
"""

import os, io, json
import numpy as np
import pandas as pd

# Import FEATURES dynamically — picks up whatever the trained model actually uses
from utils.preprocessing import FEATURES

# ── Column aliases: maps common export tool column names → CICIDS feature names
COLUMN_ALIASES = {
    # CICFlowMeter variations
    "flow_duration":              "Flow Duration",
    "total_fwd_packets":         "Total Fwd Packets",
    "total_bwd_packets":         "Total Backward Packets",
    "total_fwd_bytes":           "Total Length of Fwd Packets",
    "total_bwd_bytes":           "Total Length of Bwd Packets",
    "fwd_pkt_len_max":           "Fwd Packet Length Max",
    "fwd_pkt_len_min":           "Fwd Packet Length Min",
    "fwd_pkt_len_mean":          "Fwd Packet Length Mean",
    "fwd_pkt_len_std":           "Fwd Packet Length Std",
    "bwd_pkt_len_max":           "Bwd Packet Length Max",
    "bwd_pkt_len_min":           "Bwd Packet Length Min",
    "bwd_pkt_len_mean":          "Bwd Packet Length Mean",
    "bwd_pkt_len_std":           "Bwd Packet Length Std",
    "flow_byts_s":               "Flow Bytes/s",
    "flow_pkts_s":               "Flow Packets/s",
    "flow_iat_mean":             "Flow IAT Mean",
    "flow_iat_std":              "Flow IAT Std",
    "flow_iat_max":              "Flow IAT Max",
    "flow_iat_min":              "Flow IAT Min",
    "fwd_iat_tot":               "Fwd IAT Total",
    "fwd_iat_mean":              "Fwd IAT Mean",
    "fwd_iat_std":               "Fwd IAT Std",
    "fwd_iat_max":               "Fwd IAT Max",
    "fwd_iat_min":               "Fwd IAT Min",
    "bwd_iat_tot":               "Bwd IAT Total",
    "bwd_iat_mean":              "Bwd IAT Mean",
    "bwd_iat_std":               "Bwd IAT Std",
    "bwd_iat_max":               "Bwd IAT Max",
    "bwd_iat_min":               "Bwd IAT Min",
    "fwd_psh_flags":             "Fwd PSH Flags",
    "bwd_psh_flags":             "Bwd PSH Flags",
    "fwd_urg_flags":             "Fwd URG Flags",
    "bwd_urg_flags":             "Bwd URG Flags",
    "fwd_header_len":            "Fwd Header Length",
    "bwd_header_len":            "Bwd Header Length",
    "fwd_pkts_s":                "Fwd Packets/s",
    "bwd_pkts_s":                "Bwd Packets/s",
    "pkt_len_min":               "Min Packet Length",
    "pkt_len_max":               "Max Packet Length",
    "pkt_len_mean":              "Packet Length Mean",
    "pkt_len_std":               "Packet Length Std",
    "pkt_len_var":               "Packet Length Variance",
    "fin_flag_cnt":              "FIN Flag Count",
    "syn_flag_cnt":              "SYN Flag Count",
    "rst_flag_cnt":              "RST Flag Count",
    "psh_flag_cnt":              "PSH Flag Count",
    "ack_flag_cnt":              "ACK Flag Count",
    "urg_flag_cnt":              "URG Flag Count",
    "cwe_flag_count":            "CWE Flag Count",
    "ece_flag_cnt":              "ECE Flag Count",
    "down_up_ratio":             "Down/Up Ratio",
    "pkt_size_avg":              "Average Packet Size",
    "fwd_seg_size_avg":          "Avg Fwd Segment Size",
    "bwd_seg_size_avg":          "Avg Bwd Segment Size",
    "fwd_byts_b_avg":            "Fwd Avg Bytes/Bulk",
    "fwd_pkts_b_avg":            "Fwd Avg Packets/Bulk",
    "fwd_blk_rate_avg":          "Fwd Avg Bulk Rate",
    "bwd_byts_b_avg":            "Bwd Avg Bytes/Bulk",
    "bwd_pkts_b_avg":            "Bwd Avg Packets/Bulk",
    "bwd_blk_rate_avg":          "Bwd Avg Bulk Rate",
    "subflow_fwd_pkts":          "Subflow Fwd Packets",
    "subflow_fwd_byts":          "Subflow Fwd Bytes",
    "subflow_bwd_pkts":          "Subflow Bwd Packets",
    "subflow_bwd_byts":          "Subflow Bwd Bytes",
    "init_fwd_win_byts":         "Init_Win_bytes_forward",
    "init_bwd_win_byts":         "Init_Win_bytes_backward",
    "active_mean":               "Active Mean",
    "active_std":                "Active Std",
    "active_max":                "Active Max",
    "active_min":                "Active Min",
    "idle_mean":                 "Idle Mean",
    "idle_std":                  "Idle Std",
    "idle_max":                  "Idle Max",
    "idle_min":                  "Idle Min",
    # Zeek/Bro conn.log
    "duration":                  "Flow Duration",
    "orig_pkts":                 "Total Fwd Packets",
    "resp_pkts":                 "Total Backward Packets",
    "orig_bytes":                "Total Length of Fwd Packets",
    "resp_bytes":                "Total Length of Bwd Packets",
    # NetFlow generic
    "in_pkts":                   "Total Fwd Packets",
    "out_pkts":                  "Total Backward Packets",
    "in_bytes":                  "Total Length of Fwd Packets",
    "out_bytes":                 "Total Length of Bwd Packets",
    "tcp_flags":                 "PSH Flag Count",
}

# Metadata columns we want to extract (not features)
META_COLUMNS = [
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp",
    # Zeek names
    "id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p", "proto", "ts",
    # CICFlowMeter names
    "src_ip", "dst_ip", "src_port", "dst_port",
    # Suricata
    "src_ip", "dest_ip", "src_port", "dest_port",
    # NetFlow
    "ipv4_src_addr", "ipv4_dst_addr", "l4_src_port", "l4_dst_port",
    "label", " Label", "Label",
]


# ═══════════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ═══════════════════════════════════════════════════════════════════════════════

def detect_format(df: pd.DataFrame) -> str:
    """
    Auto-detect the log format based on column names.
    Returns: 'cicids' | 'cicflowmeter' | 'zeek' | 'suricata' | 'netflow' | 'generic'
    """
    cols_lower = set(c.lower().strip() for c in df.columns)

    # CICIDS2017 / CICFlowMeter — has specific feature names
    cicids_signature = {"flow duration", "total fwd packets", "fwd packet length max"}
    if cicids_signature.issubset(set(c.lower() for c in df.columns)):
        return "cicids"

    # CICFlowMeter (underscore_lower format)
    if "flow_duration" in cols_lower and "fwd_pkt_len_max" in cols_lower:
        return "cicflowmeter"

    # Zeek conn.log
    if "id.orig_h" in cols_lower or "orig_pkts" in cols_lower:
        return "zeek"

    # Suricata eve.json
    if "event_type" in cols_lower and "dest_ip" in cols_lower:
        return "suricata"

    # NetFlow
    if "ipv4_src_addr" in cols_lower or "in_pkts" in cols_lower:
        return "netflow"

    return "generic"


def parse_log_file(file_content: bytes, filename: str) -> dict:
    """
    Main entry point. Takes raw file bytes + filename.
    Returns:
      {
        "format":    str,
        "rows":      int,
        "features":  pd.DataFrame  (78 cols, one row per flow),
        "metadata":  pd.DataFrame  (src_ip, dst_ip, protocol, etc.),
        "warnings":  list[str],
        "original":  pd.DataFrame  (raw parsed dataframe),
      }
    """
    warnings = []
    fname    = filename.lower()

    # ── parse raw file into a DataFrame ──────────────────────────────────────
    try:
        if fname.endswith(".json") or fname.endswith(".ndjson"):
            df_raw = _parse_json(file_content)
        elif fname.endswith(".log"):
            df_raw = _parse_log(file_content)
        else:
            # CSV / TSV
            sep = _detect_sep(file_content)
            df_raw = pd.read_csv(io.BytesIO(file_content), sep=sep,
                                 low_memory=False, on_bad_lines="skip")
    except Exception as e:
        return {"error": f"Could not parse file: {e}"}

    if df_raw.empty:
        return {"error": "File is empty or could not be parsed."}

    df_raw.columns = df_raw.columns.str.strip()

    # ── detect format ─────────────────────────────────────────────────────────
    fmt = detect_format(df_raw)

    # ── extract metadata ──────────────────────────────────────────────────────
    meta = _extract_metadata(df_raw, fmt)

    # ── map → 78 CICIDS features ──────────────────────────────────────────────
    df_feat, warns = _map_to_features(df_raw, fmt)
    warnings.extend(warns)

    return {
        "format":   fmt,
        "rows":     len(df_feat),
        "features": df_feat,
        "metadata": meta,
        "warnings": warnings,
        "original": df_raw,
    }


def feature_vectors(parsed: dict) -> list:
    """
    Convert parsed result to list of 78-float lists ready for predict().
    """
    df = parsed["features"]
    return df[FEATURES].values.tolist()


# ═══════════════════════════════════════════════════════════════════════════════
# INTERNALS
# ═══════════════════════════════════════════════════════════════════════════════

def _detect_sep(content: bytes) -> str:
    sample = content[:2000].decode("utf-8", errors="ignore")
    if sample.count("\t") > sample.count(","):
        return "\t"
    if sample.count("|") > sample.count(","):
        return "|"
    return ","


def _parse_json(content: bytes) -> pd.DataFrame:
    """Parse NDJSON (Suricata eve.json) or JSON array."""
    text = content.decode("utf-8", errors="ignore")
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except Exception:
            continue
    if not rows:
        # Try as JSON array
        rows = json.loads(text)
    # Flatten nested dicts one level
    return pd.json_normalize(rows)


def _parse_log(content: bytes) -> pd.DataFrame:
    """Parse Zeek/Bro .log files (tab-separated, #fields header)."""
    text = content.decode("utf-8", errors="ignore")
    lines  = text.splitlines()
    fields = None
    data   = []
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#"):
            continue
        elif fields:
            data.append(line.split("\t"))
    if fields and data:
        return pd.DataFrame(data, columns=fields)
    # Fallback: treat as headerless CSV
    return pd.read_csv(io.BytesIO(content), sep="\t", header=None,
                       low_memory=False, on_bad_lines="skip")


def _extract_metadata(df: pd.DataFrame, fmt: str) -> pd.DataFrame:
    """Pull out src/dst IP, port, protocol columns into a separate frame."""
    rename_map = {
        # Zeek
        "id.orig_h": "src_ip",  "id.resp_h": "dst_ip",
        "id.orig_p": "src_port","id.resp_p": "dst_port",
        "proto":     "protocol","ts": "timestamp",
        # Suricata
        "dest_ip":   "dst_ip",  "dest_port": "dst_port",
        "src_port":  "src_port",
        # NetFlow
        "ipv4_src_addr": "src_ip", "ipv4_dst_addr": "dst_ip",
        "l4_src_port": "src_port", "l4_dst_port": "dst_port",
    }
    df2 = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns})
    want = ["src_ip","dst_ip","src_port","dst_port","protocol","timestamp"]
    found = [c for c in want if c in df2.columns]
    if not found:
        return pd.DataFrame()
    return df2[found].copy()


def _map_to_features(df: pd.DataFrame, fmt: str) -> tuple[pd.DataFrame, list]:
    """
    Map whatever columns exist in df to the 78 CICIDS features.
    Returns (feature_df, warnings).
    """
    warnings = []

    # Build a unified rename map: original_col → cicids_name
    rename = {}
    for col in df.columns:
        col_clean = col.strip()
        col_lower = col_clean.lower().replace(" ", "_").replace("/", "_")

        # Direct match (case-insensitive)
        for feat in FEATURES:
            if col_clean.lower() == feat.lower():
                rename[col] = feat
                break
        else:
            # Alias lookup
            if col_lower in COLUMN_ALIASES:
                rename[col] = COLUMN_ALIASES[col_lower]

    df2 = df.rename(columns=rename)

    # Build output frame with exactly the 78 features
    out = pd.DataFrame(index=df2.index)
    missing = []
    for feat in FEATURES:
        if feat in df2.columns:
            out[feat] = pd.to_numeric(df2[feat], errors="coerce").fillna(0)
        else:
            out[feat] = 0.0
            missing.append(feat)

    # Scale duration: Zeek reports in seconds, CICIDS uses microseconds
    if fmt == "zeek" and "Flow Duration" in out.columns:
        out["Flow Duration"] = out["Flow Duration"] * 1e6

    if missing:
        warnings.append(
            f"{len(missing)} features not found in log (zero-filled): "
            + ", ".join(missing[:6]) + (" …" if len(missing) > 6 else "")
        )

    mapped_pct = round((len(FEATURES) - len(missing)) / len(FEATURES) * 100)
    if mapped_pct < 30:
        warnings.append(
            f"⚠ Only {mapped_pct}% of features mapped. "
            "Results may be less accurate. Consider using CICFlowMeter for best results."
        )

    # Replace inf / NaN
    out = out.replace([float("inf"), float("-inf")], 0).fillna(0)
    out = out.clip(-1e9, 1e9)

    return out, warnings


# ── convenience: summarise what was mapped ────────────────────────────────────
def mapping_report(df_raw: pd.DataFrame, fmt: str) -> dict:
    _, warns = _map_to_features(df_raw, fmt)
    mapped = []
    unmapped = []
    for col in df_raw.columns:
        col_lower = col.strip().lower().replace(" ", "_").replace("/", "_")
        if any(col.strip().lower() == f.lower() for f in FEATURES):
            mapped.append(col.strip())
        elif col_lower in COLUMN_ALIASES:
            mapped.append(col.strip())
        else:
            unmapped.append(col.strip())
    return {
        "format":    fmt,
        "total_cols":  len(df_raw.columns),
        "mapped":    mapped,
        "unmapped":  unmapped,
        "warnings":  warns,
        "mapped_pct": round(len(mapped)/max(len(df_raw.columns),1)*100),
    }
