import unittest

from instabrute import analyze_password


class PasswordAuditTests(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        result = analyze_password("password123")
        self.assertLessEqual(result["score"], 10)
        self.assertEqual(result["rating"], "Very weak")

    def test_long_varied_password_scores_higher(self):
        weak = analyze_password("cat")
        strong = analyze_password("T7!mQ9#vL2@pR8$x")
        self.assertGreater(strong["score"], weak["score"])

    def test_empty_password_is_handled_by_analyzer(self):
        result = analyze_password("")
        self.assertEqual(result["score"], 0)
        self.assertTrue(result["findings"])

    def test_non_string_is_rejected(self):
        with self.assertRaises(TypeError):
            analyze_password(None)


if __name__ == "__main__":
    unittest.main()
