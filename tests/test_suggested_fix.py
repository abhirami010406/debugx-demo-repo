import unittest

from backend.analyzer import build_suggested_fix_from_validated_code
from backend.models import IncidentRequest


class TestSuggestedFixDescription(unittest.TestCase):

    def setUp(self):
        self.incident = IncidentRequest(
            error_type="keyerror",
            error_message="'email'",
        )

    def build(self, code):
        return build_suggested_fix_from_validated_code(
            self.incident, code
        )

    def test_return_get_description(self):
        result = self.build('return user.get("email")')
        self.assertIn("email", result)
        self.assertIn(".get()", result)

    def test_get_outside_return_description(self):
        result = self.build('email = user.get("email")')
        self.assertIn("email", result)
        self.assertIn(".get()", result)

    def test_membership_check_description(self):
        result = self.build('if "email" in user:\n    return user["email"]')
        self.assertIn("key exists", result)

    def test_unsupported_code_returns_empty_string(self):
        result = self.build('return user["email"]')
        self.assertEqual(result, "")


if __name__ == "__main__":
    unittest.main()
