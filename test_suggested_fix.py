from backend.analyzer import build_suggested_fix_from_validated_code
from backend.models import IncidentRequest


incident = IncidentRequest(
    error_type="keyerror",
    error_message="'email'",
)

fixed_code = """
from fastapi import FastAPI

app = FastAPI()

@app.get("/users/{user_id}")
def get_user(user_id: int):
    user = {"name": "Alice"}
    return user.get("email")
"""


result = build_suggested_fix_from_validated_code(
    incident,
    fixed_code,
)

print(result)