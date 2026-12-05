import unittest

from src.scoring_pipeline import score_threat


class ActiveScoringTests(unittest.TestCase):
    def test_recorded_examples_preserve_the_existing_rules(self):
        # Regression examples from our replay, not accuracy labels.
        cases = [
            (3, 41, 1, 0, 30, "Medium"),
            (1, 0, 0, 0, 40, "Medium"),
            (3, 34, 0, 0, 17, "Low"),
            (1, 0, 2, 3, 70, "High"),
            (3, 0, 2, 1, 25, "Low"),
        ]

        for (
            severity,
            abuse,
            malicious,
            suspicious,
            score,
            priority,
        ) in cases:
            with self.subTest(
                score=score,
                priority=priority,
            ):
                result = score_threat(
                    severity,
                    {"abuse_confidence_score": abuse},
                    {
                        "malicious": malicious,
                        "suspicious": suspicious,
                    },
                )

                self.assertEqual(result["score"], score)
                self.assertEqual(result["priority"], priority)
                self.assertEqual(
                    result["reputation_status"],
                    "complete",
                )

    def test_missing_data_remains_explicit(self):
        result = score_threat(1)

        self.assertEqual(result["score"], 40)
        self.assertEqual(
            result["reputation_status"],
            "unavailable",
        )
        self.assertIn("unavailable", result["reason"])