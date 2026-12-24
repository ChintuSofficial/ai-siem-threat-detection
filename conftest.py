import pytest

from app import app


@pytest.fixture(autouse=True)
def no_login():
    app.config["LOGIN_REQUIRED"] = False
    yield
    app.config["LOGIN_REQUIRED"] = True
