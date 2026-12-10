import unittest

from backend.analyzer import build_evidence
from backend.models import IncidentRequest


class TestSourceEvidence(unittest.TestCase):

    def build(self, source_code, error_type="keyerror"):
        incident = IncidentRequest(
            error_type=error_type,
            error_message="'email'",
            source_code=source_code,
        )

        return build_evidence(
            incident=incident,
            affected_file="main.py",
            affected_line=2,
            affected_function="get_user",
            memory_match=None,
            github_results=[],
            rag_results=[],
            analysis_source="static",
            analysis_confidence=0.8,
            fix_validation_message="",
        )

    def get_source_evidence(self, evidence):
        return [
            item for item in evidence
            if item.type == "source_code"
        ]

    def test_dictionary_key_access_is_recognized(self):
        evidence = self.build(
            "def get_user(user):\n"
            "    return user['email']\n"
        )

        source = self.get_source_evidence(evidence)

        self.assertEqual(len(source), 1)
        self.assertEqual(
            source[0].title,
            "Potentially relevant source code",
        )
        self.assertGreater(source[0].confidence, 0)

    def test_dict_get_does_not_confirm_keyerror(self):
        evidence = self.build(
            "def get_user(user):\n"
            "    return user.get('email')\n"
        )

        source = self.get_source_evidence(evidence)

        self.assertEqual(len(source), 1)
        self.assertEqual(source[0].title, "Source code mismatch")
        self.assertEqual(source[0].confidence, 0.0)

    def test_missing_source_adds_no_source_evidence(self):
        evidence = self.build("")

        self.assertEqual(
            self.get_source_evidence(evidence),
            [],
        )

    def test_unsupported_error_type_is_neutral(self):
        evidence = self.build(
            "def get_user(user):\n"
            "    return user.name\n",
            error_type="typeerror",
        )

        source = self.get_source_evidence(evidence)

        self.assertEqual(len(source), 1)
        self.assertEqual(source[0].title, "Source code available")
        self.assertEqual(source[0].confidence, 0.0)


if __name__ == "__main__":
    unittest.main()