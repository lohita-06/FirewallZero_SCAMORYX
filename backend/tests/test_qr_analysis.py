import unittest

from services.qr_analysis import analyse_qr


class TestQRAnalysis(unittest.TestCase):

    def test_empty_image(self):
        result = analyse_qr(b"")

        self.assertFalse(result["valid"])

    def test_invalid_image(self):
        result = analyse_qr(b"this is not an image")

        self.assertFalse(result["valid"])

    def test_missing_image_data(self):
        result = analyse_qr(None)

        self.assertFalse(result["valid"])


if __name__ == "__main__":
    unittest.main()