import unittest

from services.email_analysis import analyse_email


class TestEmailAnalysis(unittest.TestCase):

    def test_valid_email(self):
        data = {
            "sender_email": "support@example.com",
            "email_subject": "Hello",
            "email_body": "This is a normal message."
        }

        result = analyse_email(data)

        self.assertTrue(result["valid"])

    def test_missing_fields(self):
        data = {
            "sender_email": "",
            "email_subject": "",
            "email_body": ""
        }

        result = analyse_email(data)

        self.assertFalse(result["valid"])

    def test_invalid_sender(self):
        data = {
            "sender_email": "invalid-email",
            "email_subject": "Hello",
            "email_body": "Test message"
        }

        result = analyse_email(data)

        self.assertFalse(result["valid"])

    def test_suspicious_keywords(self):
        data = {
            "sender_email": "support@example.com",
            "email_subject": "Urgent account verification",
            "email_body": "Please verify your account."
        }

        result = analyse_email(data)

        self.assertTrue(result["valid"])
        self.assertGreater(len(result["findings"]), 0)


if __name__ == "__main__":
    unittest.main()