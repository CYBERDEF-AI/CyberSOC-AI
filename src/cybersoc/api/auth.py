"""Users of the API: names and scrypt hashes in one local file. There is no default user."""

import json
import os
import re
from collections.abc import Mapping
from hashlib import scrypt
from hmac import compare_digest
from pathlib import Path
from secrets import token_bytes

USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MIN_PASSWORD = 12


def hash_password(password: str, salt: bytes) -> str:
    """The salt and the hash, as `salt$hash` in hexadecimal."""
    return f"{salt.hex()}${scrypt(password.encode(), salt=salt, n=2**14, r=8, p=5).hex()}"


# Checked for an unknown user, so that the answer takes as long as for a wrong password.
_NOBODY = hash_password("", token_bytes(16))


def check_password(users: Mapping[str, str], username: str, password: str) -> bool:
    stored = users.get(username, _NOBODY)
    salt = bytes.fromhex(stored.partition("$")[0])
    same = compare_digest(hash_password(password, salt), stored)
    return same and username in users


def load_users(path: Path) -> dict[str, str]:
    return json.loads(path.read_text()) if path.exists() else {}


def add_user(path: Path, username: str, password: str) -> None:
    """Add a user or change a password. Only the owner of the file can read it."""
    if not USERNAME.fullmatch(username):
        raise ValueError("use 1 to 64 letters, digits, dots, dashes or underscores for the name")
    if len(password) < MIN_PASSWORD or not password.isascii():  # browsers and FastAPI need ASCII
        raise ValueError(f"use at least {MIN_PASSWORD} ASCII characters for the password")
    users = load_users(path) | {username: hash_password(password, token_bytes(16))}
    path.parent.mkdir(parents=True, exist_ok=True)
    draft = path.with_suffix(".tmp")
    draft.unlink(missing_ok=True)
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
        json.dump(users, file, indent=1, sort_keys=True)
    draft.replace(path)
