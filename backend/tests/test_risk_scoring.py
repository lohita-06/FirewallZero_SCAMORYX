import unittest

from services.risk_scoring import calculate_risk


class TestRiskScoring(unittest.TestCase):

    def test_low_risk(self):
        result = calculate_risk(
            [],
            checks_performed=["url_check"],
            required_checks=["url_check"],
            confidence_score=100
        )

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "low")
        self.assertEqual(result["final_verdict"], "safe")

    def test_suspicious_risk(self):
        findings = [
            {"rule_id": "TEST_1", "points": 25}
        ]

        result = calculate_risk(findings)

        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["risk_level"], "medium")
        self.assertEqual(result["final_verdict"], "suspicious")

    def test_high_risk(self):
        findings = [
            {"rule_id": "TEST_2", "points": 50}
        ]

        result = calculate_risk(findings)

        self.assertEqual(result["risk_score"], 50)
        self.assertEqual(result["risk_level"], "high")
        self.assertEqual(result["final_verdict"], "potential_phishing")

    def test_duplicate_findings(self):
        findings = [
            {"rule_id": "TEST_3", "points": 10},
            {"rule_id": "TEST_3", "points": 20}
        ]

        result = calculate_risk(findings)

        self.assertEqual(result["risk_score"], 20)


if __name__ == "__main__":
    unittest.main()