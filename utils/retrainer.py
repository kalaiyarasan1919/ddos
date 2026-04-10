"""
utils/retrainer.py
------------------
Real auto-retraining: actually re-runs the training pipeline
in a background thread when drift is detected.
"""

import os, sys, json, time, threading, subprocess
from datetime import datetime

BASE       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE, "models")
LOG_FILE   = os.path.join(MODELS_DIR, "retrain_log.json")

_lock          = threading.Lock()
_is_training   = False
_last_result   = None


def is_training() -> bool:
    return _is_training


def last_result() -> dict | None:
    return _last_result


def trigger(data_path: str = None, fast: bool = True,
            on_complete=None) -> dict:
    """
    Spawn retraining in a background thread.
    on_complete(result_dict) is called when done.
    Returns immediately with job info.
    """
    global _is_training
    if _is_training:
        return {"status": "already_running",
                "message": "Retraining already in progress"}

    if data_path is None:
        # Use whatever data was used last time
        sample = os.path.join(BASE, "data", "sample_data.csv")
        real   = os.path.join(BASE, "data", "real")
        data_path = real if os.path.isdir(real) else sample

    job_id = f"retrain_{int(time.time())}"
    thread = threading.Thread(
        target=_run, args=(job_id, data_path, fast, on_complete),
        daemon=True, name=f"retrainer-{job_id}")
    thread.start()

    return {"status": "started", "job_id": job_id,
            "data_path": data_path, "fast": fast}


def _run(job_id: str, data_path: str, fast: bool, on_complete):
    global _is_training, _last_result
    _is_training = True
    t0 = time.time()
    started_at = datetime.utcnow().isoformat()

    # Read current accuracy before retraining
    before_acc = _read_metric("accuracy")

    try:
        cmd = [sys.executable, os.path.join(BASE, "train.py"),
               "--data", data_path]
        if fast:
            cmd.append("--fast")

        proc = subprocess.run(
            cmd, cwd=BASE,
            capture_output=True, text=True, timeout=600)

        success = proc.returncode == 0
        after_acc = _read_metric("accuracy") if success else before_acc

        result = {
            "job_id":      job_id,
            "status":      "success" if success else "failed",
            "started_at":  started_at,
            "finished_at": datetime.utcnow().isoformat(),
            "duration_s":  round(time.time() - t0, 1),
            "before_acc":  before_acc,
            "after_acc":   after_acc,
            "stdout":      proc.stdout[-3000:] if proc.stdout else "",
            "stderr":      proc.stderr[-1000:] if proc.stderr else "",
        }
    except subprocess.TimeoutExpired:
        result = {
            "job_id":     job_id,
            "status":     "timeout",
            "started_at": started_at,
            "finished_at":datetime.utcnow().isoformat(),
            "duration_s": round(time.time() - t0, 1),
            "before_acc": before_acc,
            "after_acc":  before_acc,
        }
    except Exception as e:
        result = {
            "job_id":     job_id,
            "status":     "error",
            "error":      str(e),
            "started_at": started_at,
            "finished_at":datetime.utcnow().isoformat(),
            "duration_s": round(time.time() - t0, 1),
            "before_acc": before_acc,
            "after_acc":  before_acc,
        }
    finally:
        _is_training = False

    _last_result = result
    _append_log(result)

    if on_complete:
        try:
            on_complete(result)
        except Exception:
            pass


def _read_metric(key: str, default: float = 0.0) -> float:
    try:
        with open(os.path.join(MODELS_DIR, "metrics.json")) as f:
            m = json.load(f)
        return float(m.get("ensemble", {}).get(key, default))
    except Exception:
        return default


def _append_log(entry: dict):
    os.makedirs(MODELS_DIR, exist_ok=True)
    with _lock:
        try:
            with open(LOG_FILE) as f:
                log = json.load(f)
        except Exception:
            log = []
        log.append(entry)
        with open(LOG_FILE, "w") as f:
            json.dump(log[-50:], f, indent=2)


def get_log() -> list:
    try:
        with open(LOG_FILE) as f:
            return json.load(f)
    except Exception:
        return []
