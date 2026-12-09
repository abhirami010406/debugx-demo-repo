import unittest

from backend.analyzer import semantic_fix_validation


ORIGINAL = '''
user = {"name": "Alice"}
return user["email"]
'''


class TestKeyErrorValidation(unittest.TestCase):

    def validate(self, fixed_code):
        return semantic_fix_validation(
            ORIGINAL,
            fixed_code,
            "keyerror",
            "'email'",
        )

    def test_bare_get_is_rejected(self):
        fixed = '''
user = {"name": "Alice"}
return user.get("email")
'''
        self.assertTrue(self.validate(fixed))

    def test_none_fallback_is_rejected(self):
        fixed = '''
user = {"name": "Alice"}
return user.get("email", None)
'''
        self.assertTrue(self.validate(fixed))

    def test_explicit_fallback_is_accepted(self):
        fixed = '''
user = {"name": "Alice"}
return user.get("email", "unknown@example.com")
'''
        self.assertFalse(self.validate(fixed))

    def test_membership_check_is_accepted(self):
        fixed = '''
user = {"name": "Alice"}
if "email" in user:
    return user["email"]
return "unknown@example.com"
'''
        self.assertFalse(self.validate(fixed))

    def test_try_except_is_accepted(self):
        fixed = '''
user = {"name": "Alice"}
try:
    return user["email"]
except KeyError:
    return "unknown@example.com"
'''
        self.assertFalse(self.validate(fixed))

    def test_unprotected_access_is_rejected(self):
        fixed = '''
user = {"name": "Alice"}
return user["email"]
'''
        self.assertTrue(self.validate(fixed))



    def test_keyword_none_fallback_is_rejected(self):
        fixed = """
user = {"name": "Alice"}
return user.get("email", default=None)
"""
        self.assertTrue(self.validate(fixed))

if __name__ == "__main__":
    unittest.main()

    def test_keyword_none_fallback_is_rejected(self):
        fixed = '''
user = {"name": "Alice"}
return user.get("email", default=None)
'''
        self.assertTrue(self.validate(fixed))
