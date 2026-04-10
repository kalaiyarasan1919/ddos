"""
utils/drift_monitor.py
----------------------
ADWIN-based concept drift detection + auto-retraining trigger.
Used by both the Flask API (live monitoring) and the Streamlit dashboard.
"""

import json, os, time, threading
from datetime import datetime
from collections import deque
import numpy as np
from river.drift import ADWIN

MODELS_DIR   = os.path.join(os.path.dirname(__file__), "..", "models")
DRIFT_LOG    = os.path.join(MODELS_DIR, "drift_log.json")
RETRAIN_LOG  = os.path.join(MODELS_DIR, "retrain_log.json")
RETRAIN_ACC_THRESHOLD = 90.0   # trigger if rolling accuracy falls below this


class DriftMonitor:
    """
    Wraps River's ADWIN detector.
    Call .update(is_correct: bool) after each prediction.
    """

    def __init__(self, delta: float = 0.002, window_size: int = 512):
        self.adwin        = ADWIN(delta=delta)
        self.window_size  = window_size
        self._lock        = threading.Lock()

        # Rolling accuracy window
        self._window: deque = deque(maxlen=window_size)

        # Status flags
        self.drift_detected   = False
        self.warning_detected = False
        self.drift_count      = 0
        self.warning_count    = 0
        self.total_predictions = 0
        self.correct_predictions = 0

        # History for chart (list of {ts, acc})
        self.accuracy_history: list = []
        self._retrain_pending = False

        self._load_logs()

    # ── public API ───────────────────────────────────────────────────────────
    def update(self, is_correct: bool):
        """Feed one prediction outcome. Returns (drift, warning)."""
        with self._lock:
            val = 1.0 if is_correct else 0.0
            self._window.append(val)
            self.total_predictions   += 1
            self.correct_predictions += int(is_correct)

            self.adwin.update(val)

            # Rolling accuracy
            rolling_acc = np.mean(self._window) * 100 if self._window else 100.0

            # Record history point every 50 predictions
            if self.total_predictions % 50 == 0:
                self.accuracy_history.append({
                    "ts":  datetime.utcnow().isoformat(),
                    "acc": round(rolling_acc, 2),
                    "n":   self.total_predictions,
                })
                # Keep last 200 points
                self.accuracy_history = self.accuracy_history[-200:]

            # ADWIN drift signal
            if self.adwin.drift_detected:
                self.drift_detected = True
                self.drift_count   += 1
                self._retrain_pending = True
                self._log_event("DRIFT",
                    f"ADWIN drift detected — rolling acc {rolling_acc:.1f}%")

            # Accuracy warning
            elif rolling_acc < RETRAIN_ACC_THRESHOLD and len(self._window) >= 100:
                self.warning_detected = True
                self.warning_count   += 1
                self._retrain_pending = True
                self._log_event("WARNING",
                    f"Accuracy dropped to {rolling_acc:.1f}% (< {RETRAIN_ACC_THRESHOLD}%)")

            return self.drift_detected, self.warning_detected

    def status(self) -> dict:
        with self._lock:
            rolling_acc = np.mean(self._window) * 100 if self._window else 100.0
            total_acc   = (self.correct_predictions / max(self.total_predictions, 1)) * 100
            if self.drift_detected:
                status_str = "DRIFT DETECTED"
            elif self.warning_detected:
                status_str = "WARNING"
            else:
                status_str = "STABLE"
            return {
                "status":            status_str,
                "rolling_accuracy":  round(rolling_acc, 2),
                "total_accuracy":    round(total_acc, 2),
                "window_size":       len(self._window),
                "total_predictions": self.total_predictions,
                "drift_count":       self.drift_count,
                "warning_count":     self.warning_count,
                "retrain_pending":   self._retrain_pending,
                "accuracy_history":  self.accuracy_history[-50:],
            }

    def reset_drift(self):
        """Call after retraining to clear drift flag."""
        with self._lock:
            self.adwin          = ADWIN(delta=0.002)
            self.drift_detected = False
            self.warning_detected = False
            self._retrain_pending = False

    def trigger_retrain(self, before_acc: float, after_acc: float, duration_s: float):
        """Log a completed retraining event."""
        with self._lock:
            entry = {
                "ts":         datetime.utcnow().isoformat(),
                "before_acc": round(before_acc, 2),
                "after_acc":  round(after_acc, 2),
                "duration_s": round(duration_s, 1),
            }
            log = self._load_json(RETRAIN_LOG, default=[])
            log.append(entry)
            self._save_json(RETRAIN_LOG, log[-50:])
            self.reset_drift()

    def get_drift_log(self) -> list:
        return self._load_json(DRIFT_LOG, default=[])[-20:]

    def get_retrain_log(self) -> list:
        return self._load_json(RETRAIN_LOG, default=[])[-10:]

    # ── internals ────────────────────────────────────────────────────────────
    def _log_event(self, event_type: str, msg: str):
        entry = {
            "ts":    datetime.utcnow().isoformat(),
            "type":  event_type,
            "msg":   msg,
        }
        log = self._load_json(DRIFT_LOG, default=[])
        log.append(entry)
        self._save_json(DRIFT_LOG, log[-100:])

    def _load_logs(self):
        # Restore history from file if exists
        existing = self._load_json(
            os.path.join(MODELS_DIR, "acc_history.json"), default=[])
        self.accuracy_history = existing

    def _load_json(self, path, default=None):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return default if default is not None else {}

    def _save_json(self, path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)


# ── module-level singleton (shared across Flask workers via gunicorn) ────────
_monitor: DriftMonitor | None = None

def get_monitor() -> DriftMonitor:
    global _monitor
    if _monitor is None:
        _monitor = DriftMonitor()
    return _monitor
