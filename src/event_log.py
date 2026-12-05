import json
from datetime import datetime, timezone
from pathlib import Path


def write_assessment(
    alert,
    ip,
    assessment,
    log_path="logs/assessments.jsonl",
):
    """Append one assessment; ip=None means an alert-level assessment."""
    record = {
        "processed_at": datetime.now(timezone.utc).isoformat(),
        "alert_timestamp": alert["timestamp"],
        "src_ip": alert["src_ip"],
        "dest_ip": alert["dest_ip"],
        "assessment_scope": "ip" if ip is not None else "alert",
        "ip": ip,
        "signature": alert["signature"],
        "severity": alert["severity"],
        "score": assessment["score"],
        "priority": assessment["priority"],
        "reputation_status": assessment["reputation_status"],
        "reason": assessment["reason"],
    }

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record) + "\n")