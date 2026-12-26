"""Fixtures for the Vector RAG tests. Builders are in `vector_fixtures.py`."""

from pathlib import Path

import pytest
from vector_fixtures import MiniCorpus, small_quotas

from cybersoc.data.corpus import load_corpus
from cybersoc.vector_rag.preparation.config import PreparationConfig, SelectionConfig

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def corpus():
    """The published corpus: one to two minutes, about 1.2 GB. Only the optional tests use it."""
    return load_corpus(ROOT)


@pytest.fixture
def mini() -> MiniCorpus:
    return MiniCorpus()


@pytest.fixture
def smoke_config() -> SelectionConfig:
    return SelectionConfig(profile="smoke", quotas=small_quotas(ait_aggregate=5, kev=2))


@pytest.fixture
def configs(smoke_config):
    """Two valid preparations of one selection, with different identities."""
    return [
        PreparationConfig(selection=smoke_config, strategy="original"),
        PreparationConfig(selection=smoke_config, strategy="original", short_chars=100),
    ]
