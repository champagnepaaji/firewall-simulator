"""Demo authentication with hashed passwords.

Passwords come from environment variables (ADMIN_PASSWORD /
ANALYST_PASSWORD) and fall back to documented demo values for local
evaluation only. Stored values are Werkzeug password hashes, never
plaintext.
"""
import os

from flask import session
from werkzeug.security import check_password_hash, generate_password_hash

USERS = {
    "admin": {
        "password_hash": generate_password_hash(
            os.environ.get("ADMIN_PASSWORD", "admin123")
        ),
        "role": "admin",
    },
    "analyst": {
        "password_hash": generate_password_hash(
            os.environ.get("ANALYST_PASSWORD", "analyst123")
        ),
        "role": "analyst",
    },
}


def login_user(username, password):
    user = USERS.get(username)
    if user and check_password_hash(user["password_hash"], password):
        session["user"] = username
        session["role"] = user["role"]
        return True
    return False


def logout_user():
    session.clear()


def is_logged_in():
    return "user" in session


def is_admin():
    return session.get("role") == "admin"
