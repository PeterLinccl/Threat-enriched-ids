# src/scoring.py
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ThreatAssessment:
    score: float
    priority: str  # "Low" | "Medium" | "High"
    reason: str


def calculate_threat_score(
    vt_score: Optional[int],
    abuseipdb_score: Optional[int],
    suricata_priority: Optional[int],
    frequency_count: int = 1,
) -> ThreatAssessment:
    """
    Combine normalized threat-intel scores, Suricata priority (1=High, 2=Med, 3=Low),
    and alert frequency into a 0-100 score, Low/Medium/High priority, and readable reason.
    Missing or failed provider values (None) are treated explicitly as 'unknown'.
    """
    reasons = []

    # 1. Normalize available provider scores (do not treat None as 0/safe)
    available_scores = []

    if vt_score is not None:
        vt_normalized = min((vt_score / 5.0) * 100.0, 100.0)
        available_scores.append(vt_normalized)
        reasons.append(f"VirusTotal={vt_score} malicious ({vt_normalized:.0f}/100)")
    else:
        reasons.append("VirusTotal=unknown")

    if abuseipdb_score is not None:
        abuse_clamped = max(0.0, min(float(abuseipdb_score), 100.0))
        available_scores.append(abuse_clamped)
        reasons.append(f"AbuseIPDB={abuse_clamped:.0f}/100")
    else:
        reasons.append("AbuseIPDB=unknown")

    # Average only across providers that actually returned data
    if available_scores:
        api_confidence = sum(available_scores) / len(available_scores)
    else:
        api_confidence = 0.0

    # 2. Assign Suricata Priority Weights (1=High, 2=Medium, 3=Low/Info)
    sev = suricata_priority if suricata_priority in (1, 2, 3) else 3
    priority_weight = {1: 30, 2: 15, 3: 0}[sev]
    reasons.append(f"Suricata severity={sev} (+{priority_weight})")

    # 3. Assign Frequency Weights
    if frequency_count > 50:
        freq_weight = 20
    elif frequency_count > 10:
        freq_weight = 10
    else:
        freq_weight = 0
    reasons.append(f"frequency={frequency_count} (+{freq_weight})")

    # 4. Calculate final score out of 100
    total_score = min((api_confidence * 0.5) + priority_weight + freq_weight, 100.0)

# 5. Map numeric score to Low / Medium / High priority
    if total_score >= 65.0:
        priority = "High"
    elif total_score >= 25.0:
        priority = "Medium"
    else:
        priority = "Low"

    return ThreatAssessment(
        score=round(total_score, 1),
        priority=priority,
        reason="; ".join(reasons),
    )
