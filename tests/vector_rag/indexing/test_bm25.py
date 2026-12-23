"""Oracles for the fixed BM25 score and lexical policy."""

from math import log1p

import pytest

pytest.importorskip("numpy")

from cybersoc.vector_rag.indexing.bm25 import BM25, tokenize


def rank(index, query, rows, k=20):
    average, weights = index.weights(sorted(set(tokenize(query))), rows)
    return index.rank(rows, average, weights, k)


def test_identifier_and_normalization_policy():
    assert tokenize("ＣＶＥ-2025-12345 CWE-291 T1110.003 10.1.2.3 AV-HOST_01") == [
        "cve-2025-12345",
        "cwe-291",
        "t1110.003",
        "10.1.2.3",
        "av-host_01",
    ]
    assert tokenize("brute force brute-force wo-456 [sha_00]") == [
        "brute",
        "force",
        "brute-force",
        "wo-456",
        "sha_00",
    ]


def test_hand_calculated_scores_and_eligible_only_statistics():
    index = BM25(["probe probe", "probe filler filler filler", "", "probe " * 100])
    rows = [0, 1, 2]
    avgdl, weights = index.weights(["probe"], rows)
    idf = log1p((3 - 2 + 0.5) / (2 + 0.5))
    assert avgdl == 2
    assert weights == [("probe", idf)]
    hits = rank(index, "probe probe", rows)
    assert [index for index, _ in hits] == [0, 1]
    assert [score for _, score in hits] == pytest.approx(
        [
            idf * 4.4 / (2 + 1.2),
            idf * 2.2 / (1 + 2.1),
        ]
    )
    assert hits == rank(index, "probe", rows)
    assert hits != rank(index, "probe", [0, 1, 2, 3])


def test_deterministic_ties_short_results_and_empty_inputs():
    index = BM25(["probe", "probe", "", "unrelated"])
    assert [row for row, _ in rank(index, "probe", [1, 0, 2, 3])] == [0, 1]
    assert len(rank(index, "probe", [0, 1, 2, 3], k=1)) == 1
    for query, rows in (("!!!", [0, 1]), ("probe", []), ("probe", [2]), ("unknown", [0, 1])):
        assert rank(index, query, rows) == []


def test_nonfinite_score_is_rejected():
    index = BM25(["probe"])
    with pytest.raises(ValueError, match="nonfinite"):
        index.rank([0], 1, [("probe", float("inf"))], k=1)


def test_frozen_query_vocabulary_preserves_statistics_ranking_and_ties():
    texts = ["ＰＲＯＢＥ foobar probe", "", "probe", "cve-2025-12345", "probe", "probe"]
    unrestricted = BM25(texts)
    bounded = BM25(texts, vocabulary=frozenset({"probe", "cve-2025-12345", "absent"}))
    for query in ("probe absent", "cve-2025-12345 probe probe", "!!!"):
        for indices in ([0, 1, 2, 3, 4], [4, 2, 1], []):
            assert rank(bounded, query, indices) == rank(unrestricted, query, indices)
    with pytest.raises(ValueError, match="outside"):
        rank(bounded, "foobar", [0])
