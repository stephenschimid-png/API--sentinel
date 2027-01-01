"""Authorization boundary: can a normal user read what only an admin should?"""

from app.core.gate import Gate
from app.testing.bola_check import check_bola


def check_boundary(
    gate: Gate, base_url: str, admin_paths: list[str], user_token: str, admin_token: str
) -> dict:
    # Same comparison as BOLA: the admin is the owner, the normal user is the outsider
    result = check_bola(gate, base_url, admin_paths, user_token, admin_token)
    for item in result["findings"]:
        item["title"] = "Normal user can reach an admin endpoint"
        item["remediation"] = "Check the user's role on the server for every admin route."
    return result
