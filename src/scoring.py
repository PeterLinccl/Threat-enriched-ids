def score_threat(severity, abuse=None, virustotal=None):
    """Score one alert using Suricata severity and available IP reputation."""
    # In Suricata, a smaller severity number means higher priority.
    score = {1: 40, 2: 20, 3: 0}.get(severity, 0)

    if abuse is not None:
        score += abuse["abuse_confidence_score"] // 2

    if virustotal is not None:
        score += min(virustotal["malicious"] * 10, 30)
        score += min(virustotal["suspicious"] * 5, 10)

    score = min(score, 100)

    if score >= 70:
        priority = "High"
    elif score >= 30:
        priority = "Medium"
    else:
        priority = "Low"

    # Keep track of missing API data; missing data does not mean a clean IP.
    if abuse is None and virustotal is None:
        reputation_status = "unavailable"
    elif abuse is None or virustotal is None:
        reputation_status = "partial"
    else:
        reputation_status = "complete"

    evidence = [f"Suricata severity {severity}"]
    if abuse is not None:
        evidence.append(
            f"AbuseIPDB confidence {abuse['abuse_confidence_score']}/100"
        )
    if virustotal is not None:
        evidence.append(
            f"VirusTotal {virustotal['malicious']} malicious, "
            f"{virustotal['suspicious']} suspicious"
        )
    if reputation_status != "complete":
        evidence.append(f"reputation data {reputation_status}")

    return {
        "score": score,
        "priority": priority,
        "reputation_status": reputation_status,
        "reason": "; ".join(evidence),
    }