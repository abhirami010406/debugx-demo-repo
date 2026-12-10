import unittest

from backend.github_pr import validate_complete_replacement


class TestCompleteReplacement(unittest.TestCase):

    def setUp(self):
        self.original = '''
from fastapi import FastAPI, HTTPException

app = FastAPI()

@app.get("/users/{user_id}")
def get_user(user_id: int):
    if user_id != 1:
        raise HTTPException(status_code=404)
    user = {"name": "Alice"}
    return user["email"]
'''

    def test_rejects_function_snippet(self):
        snippet = '''
def get_user(user):
    if "email" in user:
        return user["email"]
    return None
'''
        with self.assertRaises(ValueError):
            validate_complete_replacement(
                self.original, self.original, snippet
            )

    def test_rejects_source_mismatch(self):
        with self.assertRaises(ValueError):
            validate_complete_replacement(
                self.original,
                "def another_function(): pass",
                self.original,
            )

    def test_accepts_real_complete_fix(self):
        fixed = self.original.replace(
            'return user["email"]',
            'return user.get("email")',
        )

        result = validate_complete_replacement(
            self.original,
            self.original,
            fixed,
        )

        self.assertEqual(result, fixed.strip())
        self.assertIn("app = FastAPI()", result)
        self.assertIn("def get_user", result)

    def test_rejects_invalid_python(self):
        with self.assertRaises(ValueError):
            validate_complete_replacement(
                self.original,
                self.original,
                "def get_user(:",
            )


if __name__ == "__main__":
    unittest.main()
