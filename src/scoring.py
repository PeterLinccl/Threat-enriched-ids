# scoring.py
def calculate_threat_score(vt_score, abuseipdb_score, suricata_priority, frequency_count):
    # Normalize VirusTotal (e.g., if 5+ engines flag it, max it out)
    vt_normalized = min((vt_score / 5) * 100, 100) 
    
    # Calculate the API average
    api_confidence = (vt_normalized + abuseipdb_score) / 2
    
    # Assign Suricata Weights
    priority_weight = {1: 30, 2: 15, 3: 0}.get(suricata_priority, 0)
    
    # Assign Frequency Weights
    if frequency_count > 50:
        freq_weight = 20
    elif frequency_count > 10:
        freq_weight = 10
    else:
        freq_weight = 0
        
    # Calculate final score out of 100
    total_score = (api_confidence * 0.5) + (priority_weight) + (freq_weight)
    return min(total_score, 100) # Cap at 100