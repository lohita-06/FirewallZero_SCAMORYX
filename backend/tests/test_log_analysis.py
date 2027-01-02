import unittest

from services.log_analysis import analyse_logs


class TestLogAnalysis(unittest.TestCase):

    def test_empty_events(self):
        result = analyse_logs({"events": []})

        self.assertFalse(result["valid"])

    def test_invalid_input(self):
        result = analyse_logs(None)

        self.assertFalse(result["valid"])

    def test_normal_login(self):
        data = {
            "events": [
                {
                    "user_id": "user101",
                    "ip_address": "192.168.1.10",
                    "login_status": "success",
                    "timestamp": "2027-01-02T09:00:00Z"
                }
            ]
        }

        result = analyse_logs(data["events"])
        self.assertTrue(result["valid"])
        self.assertEqual(result["total_events"], 1)


if __name__ == "__main__":
    unittest.main()