"""Opt-in checks of the smoke profile against the published corpus.

They load the corpus (one to two minutes, about 1.2 GB) and run only when
CYBERSOC_VECTOR_CORPUS_TESTS=1 is set. Nothing here writes outside a temporary directory.
"""

import os

import pytest

from cybersoc.retrieval.checks import check_selection
from cybersoc.vector_rag.preparation.artifacts import run_preparation, verify_run
from cybersoc.vector_rag.preparation.config import PreparationConfig, SelectionConfig
from cybersoc.vector_rag.preparation.selection import load_eligible, select_records

pytestmark = pytest.mark.skipif(
    os.environ.get("CYBERSOC_VECTOR_CORPUS_TESTS") != "1",
    reason="set CYBERSOC_VECTOR_CORPUS_TESTS=1 to load the published corpus",
)


@pytest.fixture(scope="module")
def eligible(corpus):
    return load_eligible(corpus)


def test_every_eligible_record_has_a_family(corpus, eligible):
    assert len(eligible.entries) == len(corpus.select().documents)


def test_smoke_selection_is_reproducible_and_valid(corpus, eligible):
    config = SelectionConfig.for_profile("smoke")
    first, second = select_records(eligible, config), select_records(eligible, config)
    assert first.manifest == second.manifest
    check_selection(first.manifest, corpus)
    assert first.summary["unmet_quotas"] == []
    assert {"disputed", "uncertain"} <= set(first.summary["ait_host_attribution"])


def test_smoke_runs_verify_against_the_corpus(corpus, tmp_path):
    configs = [PreparationConfig.build("smoke")]
    for directory, _, manifest in run_preparation(corpus, configs, tmp_path):
        assert verify_run(directory, corpus=corpus) == manifest
