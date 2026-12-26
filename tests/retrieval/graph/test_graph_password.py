"""The Neo4j password file: a weak password is refused, and never shown."""

import pytest

from cybersoc.retrieval.graph.load import read_password


def env(tmp_path, text: str):
    path = tmp_path / ".env"
    path.write_text(text, encoding="utf-8")
    return path


def test_a_strong_password_is_read(tmp_path):
    path = env(tmp_path, "OTHER=1\nNEO4J_PASSWORD=a=long=Phrase-42\n")
    assert read_password(path) == "a=long=Phrase-42"


@pytest.mark.parametrize("password", ["", "short", "Password", "neo4jneo4j", "changeme "])
def test_a_weak_password_is_refused_without_showing_it(tmp_path, password):
    path = env(tmp_path, f"NEO4J_PASSWORD={password}\n")
    with pytest.raises(ValueError, match="empty, short or common") as error:
        read_password(path)
    if password:
        assert password.strip() not in str(error.value).replace("short or common", "")


def test_a_missing_password_is_refused(tmp_path):
    with pytest.raises(ValueError, match="missing"):
        read_password(env(tmp_path, "OTHER=1\n"))
