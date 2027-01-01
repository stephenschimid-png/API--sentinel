import httpx
import pytest

from app.testing.response_check import problems

SAFE = {"x-content-type-options": "nosniff"}


@pytest.mark.parametrize(
    "extra, body, titles",
    [
        ({}, "ok", []),
        ({"server": "nginx/1.2"}, "ok", ["Software version disclosed"]),
        (
            {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"},
            "ok",
            ["Unsafe CORS settings"],
        ),
        ({}, "SQLSTATE[42000]", ["Error details disclosed"]),
    ],
)
def test_problems(extra, body, titles):
    response = httpx.Response(200, headers=SAFE | extra, text=body)
    assert [title for title, _, _ in problems(response, https=False)] == titles
