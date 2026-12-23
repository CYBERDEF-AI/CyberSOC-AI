"""Operational bounds for the frozen full-original universe.

Metadata budgets allow up to 256 bytes per selection reference and 4 KiB per
embedding mapping row. Preparation allows 8 KiB on average per eligible record,
with headroom for individual long sources. Bounds reject oversized candidates.
"""

FULL_CORPUS_RECORDS = 49_405
FULL_DOMAINS = {"internal": 2_352, "external": 7_665, "ait": 38_809}
FULL_ROWS = sum(FULL_DOMAINS.values())

FULL_SELECTION_BYTES = FULL_CORPUS_RECORDS * 256 + 4096
FULL_DOCUMENT_BYTES = FULL_CORPUS_RECORDS * 8192
FULL_DOCUMENT_LINE_BYTES = 512 * 1024
FULL_MAPPING_BYTES = FULL_CORPUS_RECORDS * 4096
FULL_MAPPING_LINE_BYTES = 16 * 1024
FULL_METADATA_BYTES = 4 * 1024**2
