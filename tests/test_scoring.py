import unittest
from src.scoring import calculate_threat_score


class TestThreatScoring(unittest.TestCase):
    def test_high_priority_with_strong_intel(self):
        # VT=5 (100/100), AbuseIPDB=80 -> api_confidence=90 -> *0.5 = 45 + 30 (sev 1) = 75.0
        res = calculate_threat_score(
            vt_score=5,
            abuseipdb_score=80,
            suricata_priority=1,
            frequency_count=1,
        )
        self.assertEqual(res.priority, "High")
        self.assertEqual(res.score, 75.0)
        self.assertIn("Suricata severity=1 (+30)", res.reason)

    def test_medium_priority_boundary(self):
        # AbuseIPDB=50, VT=None -> api_confidence=50 -> *0.5 = 25.0 + 0 + 0 = 25.0 (Medium)
        res = calculate_threat_score(
            vt_score=None,
            abuseipdb_score=50,
            suricata_priority=3,
            frequency_count=1,
        )
        self.assertEqual(res.priority, "Medium")
        self.assertEqual(res.score, 25.0)
        self.assertIn("VirusTotal=unknown", res.reason)

    def test_low_priority_with_missing_providers(self):
        # Both providers missing -> api_confidence=0, sev 3 (+0), freq 1 (+0) -> 0.0 (Low)
        res = calculate_threat_score(
            vt_score=None,
            abuseipdb_score=None,
            suricata_priority=3,
            frequency_count=1,
        )
        self.assertEqual(res.priority, "Low")
        self.assertEqual(res.score, 0.0)
        self.assertIn("VirusTotal=unknown", res.reason)
        self.assertIn("AbuseIPDB=unknown", res.reason)

    def test_frequency_weight_escalation(self):
        # sev 2 (+15) + freq 55 (+20) = 35.0 -> Medium
        res = calculate_threat_score(
            vt_score=None,
            abuseipdb_score=None,
            suricata_priority=2,
            frequency_count=55,
        )
        self.assertEqual(res.priority, "Medium")
        self.assertEqual(res.score, 35.0)
        self.assertIn("frequency=55 (+20)", res.reason)

    def test_deterministic_repeatability(self):
        first = calculate_threat_score(2, 60, 1, 15)
        second = calculate_threat_score(2, 60, 1, 15)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
