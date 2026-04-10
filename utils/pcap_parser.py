"""
utils/pcap_parser.py
--------------------
Converts a PCAP file directly into model-ready feature vectors.
No CICFlowMeter needed. Uses scapy + pure Python flow reconstruction.

Flow features extracted match the 20 features the trained model uses:
  Destination Port, Flow Duration, Total Fwd/Bwd Packets,
  Total Length Fwd/Bwd, Fwd Packet Length Max/Min/Mean,
  Bwd Packet Length Max/Mean, Flow Bytes/s, Flow Packets/s,
  Flow IAT Mean/Std, Fwd/Bwd IAT Mean,
  Fwd PSH Flags, SYN Flag Count, ACK Flag Count

Usage:
  from utils.pcap_parser import parse_pcap
  flows_df, meta_df = parse_pcap("capture.pcap")
"""

import os, json, math
from collections import defaultdict
import numpy as np
import pandas as pd
from utils.preprocessing import FEATURES, MODELS_DIR

# TCP flag bit masks
FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10
FLAG_URG = 0x20


def _load_scapy():
    try:
        from scapy.all import rdpcap, IP, IPv6, TCP, UDP
        return rdpcap, IP, IPv6, TCP, UDP
    except ImportError:
        raise ImportError(
            "scapy not installed. Run:  pip install scapy\n"
            "Also may need:  sudo apt install libpcap-dev  (Linux)"
        )


class FlowKey:
    """5-tuple flow identifier (bidirectional)."""
    __slots__ = ("src", "dst", "sport", "dport", "proto")

    def __init__(self, src, dst, sport, dport, proto):
        self.src   = src
        self.dst   = dst
        self.sport = sport
        self.dport = dport
        self.proto = proto

    def reverse(self):
        return FlowKey(self.dst, self.src, self.dport, self.sport, self.proto)

    def canonical(self):
        """Always returns the same key regardless of direction."""
        a = (self.src, self.sport)
        b = (self.dst, self.dport)
        if a <= b:
            return (self.src, self.dst, self.sport, self.dport, self.proto)
        return (self.dst, self.src, self.dport, self.sport, self.proto)

    def __hash__(self):   return hash(self.canonical())
    def __eq__(self, o):  return self.canonical() == o.canonical()


class Flow:
    """Accumulates per-packet statistics for one bidirectional flow."""

    def __init__(self, src, dst, sport, dport, proto):
        self.src   = src
        self.dst   = dst
        self.sport = sport
        self.dport = dport
        self.proto = proto

        # Forward = from src→dst, Backward = dst→src
        self.fwd_pkts:   list[tuple[float, int, int]] = []  # (ts, size, flags)
        self.bwd_pkts:   list[tuple[float, int, int]] = []

        self.start_ts  = None
        self.last_ts   = None

    def add_packet(self, ts: float, size: int, flags: int,
                   is_forward: bool):
        if self.start_ts is None:
            self.start_ts = ts
        self.last_ts = ts
        entry = (ts, size, flags)
        if is_forward:
            self.fwd_pkts.append(entry)
        else:
            self.bwd_pkts.append(entry)

    # ── feature extraction ────────────────────────────────────────────────────
    def to_features(self) -> dict:
        all_pkts = sorted(self.fwd_pkts + self.bwd_pkts, key=lambda x: x[0])
        if not all_pkts:
            return {}

        duration_us = max((self.last_ts - self.start_ts) * 1e6, 1)

        fwd_sizes = [p[1] for p in self.fwd_pkts]
        bwd_sizes = [p[1] for p in self.bwd_pkts]
        all_sizes = [p[1] for p in all_pkts]

        total_bytes = sum(all_sizes)

        # IAT (inter-arrival time) in microseconds
        def iat(pkts):
            ts_list = sorted(p[0] for p in pkts)
            if len(ts_list) < 2:
                return [0.0]
            return [(ts_list[i+1]-ts_list[i])*1e6 for i in range(len(ts_list)-1)]

        flow_iats = iat(all_pkts)
        fwd_iats  = iat(self.fwd_pkts)
        bwd_iats  = iat(self.bwd_pkts)

        # Flag counts
        fwd_flags = [p[2] for p in self.fwd_pkts]
        bwd_flags = [p[2] for p in self.bwd_pkts]
        all_flags = fwd_flags + bwd_flags

        syn_cnt = sum(1 for f in all_flags if f & FLAG_SYN)
        ack_cnt = sum(1 for f in all_flags if f & FLAG_ACK)
        fwd_psh = sum(1 for f in fwd_flags if f & FLAG_PSH)

        def safe_mean(lst): return float(np.mean(lst)) if lst else 0.0
        def safe_std(lst):  return float(np.std(lst))  if len(lst) > 1 else 0.0
        def safe_max(lst):  return float(max(lst))     if lst else 0.0
        def safe_min(lst):  return float(min(lst))     if lst else 0.0

        return {
            "Destination Port":                int(self.dport),
            "Flow Duration":                   duration_us,
            "Total Fwd Packets":               len(self.fwd_pkts),
            "Total Backward Packets":          len(self.bwd_pkts),
            "Total Length of Fwd Packets":     sum(fwd_sizes),
            "Total Length of Bwd Packets":     sum(bwd_sizes),
            "Fwd Packet Length Max":           safe_max(fwd_sizes),
            "Fwd Packet Length Min":           safe_min(fwd_sizes),
            "Fwd Packet Length Mean":          safe_mean(fwd_sizes),
            "Bwd Packet Length Max":           safe_max(bwd_sizes),
            "Bwd Packet Length Mean":          safe_mean(bwd_sizes),
            "Flow Bytes/s":                    total_bytes / duration_us * 1e6,
            "Flow Packets/s":                  len(all_pkts) / duration_us * 1e6,
            "Flow IAT Mean":                   safe_mean(flow_iats),
            "Flow IAT Std":                    safe_std(flow_iats),
            "Fwd IAT Mean":                    safe_mean(fwd_iats),
            "Bwd IAT Mean":                    safe_mean(bwd_iats),
            "Fwd PSH Flags":                   fwd_psh,
            "SYN Flag Count":                  syn_cnt,
            "ACK Flag Count":                  ack_cnt,
            # Metadata (not model features)
            "_src_ip":   self.src,
            "_dst_ip":   self.dst,
            "_src_port": self.sport,
            "_dst_port": self.dport,
            "_proto":    self.proto,
            "_n_pkts":   len(all_pkts),
            "_duration_s": duration_us / 1e6,
        }


# ─── main public function ──────────────────────────────────────────────────────
def parse_pcap(pcap_path: str,
               max_flows: int = 50000,
               timeout_s: float = 120.0) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Read a PCAP file and extract per-flow feature vectors.

    Parameters
    ----------
    pcap_path  : path to .pcap or .pcapng file
    max_flows  : cap on number of flows to return
    timeout_s  : flows idle longer than this are considered finished

    Returns
    -------
    features_df : DataFrame with exactly FEATURES columns (model-ready)
    meta_df     : DataFrame with src_ip, dst_ip, protocol, n_packets, duration_s
    """
    rdpcap, IP, IPv6, TCP, UDP = _load_scapy()

    if not os.path.exists(pcap_path):
        raise FileNotFoundError(f"PCAP not found: {pcap_path}")

    print(f"  Reading {pcap_path} …")
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        raise ValueError(f"Could not read PCAP: {e}")

    print(f"  {len(packets):,} packets loaded. Reconstructing flows …")

    flows: dict[tuple, Flow] = {}

    for pkt in packets:
        # Extract IP layer
        if IP in pkt:
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_num = pkt[IP].proto
        elif IPv6 in pkt:
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
            proto_num = pkt[IPv6].nh
        else:
            continue

        ts    = float(pkt.time)
        proto = "TCP" if proto_num == 6 else ("UDP" if proto_num == 17 else str(proto_num))

        # Extract transport layer
        sport, dport, flags = 0, 0, 0
        size = len(pkt)

        if TCP in pkt:
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)
            size  = len(pkt[TCP].payload)
        elif UDP in pkt:
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
            size  = len(pkt[UDP].payload)

        # Build flow key
        fk = FlowKey(src_ip, dst_ip, sport, dport, proto)
        canon = fk.canonical()

        if canon not in flows:
            # Determine which side is "forward" (first seen is forward)
            flows[canon] = Flow(src_ip, dst_ip, sport, dport, proto)

        flow = flows[canon]
        is_fwd = (src_ip == flow.src and sport == flow.sport)
        flow.add_packet(ts, size, flags, is_fwd)

    print(f"  {len(flows):,} flows reconstructed. Extracting features …")

    # Limit to max_flows
    flow_list = list(flows.values())[:max_flows]

    feature_rows = []
    meta_rows    = []

    for flow in flow_list:
        feat = flow.to_features()
        if not feat:
            continue

        # Separate model features from metadata
        meta_rows.append({
            "src_ip":     feat.pop("_src_ip"),
            "dst_ip":     feat.pop("_dst_ip"),
            "src_port":   feat.pop("_src_port"),
            "dst_port":   feat.pop("_dst_port"),
            "protocol":   feat.pop("_proto"),
            "n_packets":  feat.pop("_n_pkts"),
            "duration_s": feat.pop("_duration_s"),
        })

        # Build feature vector in the correct order
        row = {f: feat.get(f, 0.0) for f in FEATURES}
        feature_rows.append(row)

    features_df = pd.DataFrame(feature_rows, columns=FEATURES).fillna(0).clip(-1e9, 1e9)
    meta_df     = pd.DataFrame(meta_rows)

    print(f"  ✅ {len(features_df):,} flows ready for prediction.")
    return features_df, meta_df


def parse_pcap_bytes(content: bytes, filename: str = "upload.pcap",
                     max_flows: int = 10000) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Parse PCAP from raw bytes (used by Flask upload endpoint).
    Writes to a temp file, parses, then deletes.
    """
    import tempfile
    suffix = ".pcapng" if filename.endswith(".pcapng") else ".pcap"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(content)
        tmp_path = tmp.name
    try:
        return parse_pcap(tmp_path, max_flows=max_flows)
    finally:
        os.unlink(tmp_path)
