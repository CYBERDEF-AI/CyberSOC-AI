"""The ids that a model cites. The evaluation and the monitoring page count them in the same way."""

import re

CITATION = re.compile(r"\[([^\]]+)\]")
CITED_ID = re.compile(r"^[EFS][0-9]+$")


def cited_ids(text: str) -> tuple[str, ...]:
    """Ids in square brackets: [E1], [F2] or [E1, F2]. Other bracket text is not a citation."""
    return tuple(
        token.strip()
        for group in CITATION.findall(text)
        for token in group.split(",")
        if CITED_ID.fullmatch(token.strip())
    )
