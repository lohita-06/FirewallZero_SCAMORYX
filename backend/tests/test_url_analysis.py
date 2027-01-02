import unittest

from services.url_analysis import analyse_url


class TestURLAnalysis(unittest.TestCase):

    def test_valid_url(self):
        result = analyse_url("https://example.com")

        self.assertTrue(result["valid"])
        self.assertEqual(result["normalized_url"], "https://example.com")

    def test_empty_url(self):
        result = analyse_url("")

        self.assertFalse(result["valid"])

    def test_invalid_url(self):
        result = analyse_url("not a valid url")

        self.assertFalse(result["valid"])

    def test_http_url(self):
        result = analyse_url("http://example.com")

        self.assertTrue(result["valid"])
        self.assertGreater(len(result["findings"]), 0)


if __name__ == "__main__":
    unittest.main()