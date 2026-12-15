"""Test native semantics using altered files with recomputed artifact hashes."""

import json
from hashlib import sha256

import pytest
from test_investigations import DATA, RECORDS, RELEASE, ROOT

from cybersoc.data.schemas import DatasetManifest
from cybersoc.data.validators import SOCContext
from cybersoc.data.validators.soc import REVIEW_CUTOFF, REVIEW_MANIFEST
from cybersoc.data.validators.soc_sources import SOURCE_FILES, validate_sources


@pytest.fixture(scope="module")
def records():
    return SOCContext(ROOT, REVIEW_CUTOFF).validate_history(RECORDS.validate_json(DATA))


@pytest.fixture
def native(tmp_path, records):
    context = SOCContext(ROOT, REVIEW_CUTOFF)
    context.root = tmp_path
    manifest = DatasetManifest.model_validate_json((ROOT / REVIEW_MANIFEST).read_bytes())
    (tmp_path / RELEASE).mkdir(parents=True)
    for name in SOURCE_FILES:
        (tmp_path / RELEASE / name).write_bytes((ROOT / RELEASE / name).read_bytes())

    def validate(name=None, modify=None):
        if name:
            path = tmp_path / RELEASE / name
            lines = path.read_text().splitlines()
            path.write_text("\n".join(modify(lines)) + "\n")
            artifact = next(a for a in manifest.artifacts if a.path == (RELEASE / name).as_posix())
            artifact.sha256 = sha256(path.read_bytes()).hexdigest()
        validate_sources(context, manifest, records)

    return validate, manifest


def test_guard_unexpected_artifact(native):
    validate, manifest = native
    manifest.artifacts[1].record_count = 196
    with pytest.raises(ValueError, match="unexpected native source artifact"):
        validate()


def test_guard_missing_artifact(native):
    validate, manifest = native
    manifest.artifacts = [a for a in manifest.artifacts if not a.path.endswith("/eve.json")]
    with pytest.raises(ValueError, match="incomplete native source seal"):
        validate()


def test_guard_duplicate_key(native):
    validate, _ = native
    with pytest.raises(ValueError, match="duplicate native JSON field"):
        validate("archives.json", lambda lines: ['{"id":"fake",' + lines[0][1:], *lines[1:]])


def test_guard_unbound_line(native):
    validate, _ = native
    with pytest.raises(ValueError, match="incomplete native source bindings"):
        validate("archives.json", lambda rows: [*rows, rows[0]])


def set_field(rows, variant, field, value):
    for i, row in enumerate(rows):
        obj = json.loads(row)
        if variant and obj.get("event_type") != variant:
            continue
        names = field.split(".")
        target = obj
        for key in names[:-1]:
            target = target[key]
        target[names[-1]] = value
        return [*rows[:i], json.dumps(obj), *rows[i + 1 :]]
    raise AssertionError("native mutation fixture not found")


@pytest.mark.parametrize(
    ("name", "variant", "field", "value", "message"),
    [
        pytest.param(
            "source-index.jsonl",
            None,
            "unexpected",
            1,
            "unexpected native binding field",
            id="binding-field",
        ),
        pytest.param(
            "source-index.jsonl",
            None,
            "line",
            True,
            "incorrect native source binding",
            id="binding-line-type",
        ),
        pytest.param(
            "source-index.jsonl",
            None,
            "product_version",
            "4.0.0",
            "native source product version mismatch",
            id="binding-version",
        ),
        pytest.param(
            "archives.json",
            None,
            "decoder.name",
            "different",
            "invalid Wazuh record or source mismatch",
            id="wazuh-decoder",
        ),
        pytest.param(
            "alerts.json", None, "id", 42, "non-string Wazuh identifier", id="wazuh-id-type"
        ),
        pytest.param(
            "eve.json", "flow", "timestamp", None, "non-string EVE timestamp", id="eve-time-type"
        ),
        pytest.param(
            "alerts.json",
            None,
            "id",
            "0.1",
            "invalid Wazuh event identifier",
            id="wazuh-id",
        ),
        pytest.param(
            "alerts.json",
            None,
            "rule.level",
            13,
            "incompatible Wazuh detection metadata",
            id="wazuh-level",
        ),
        pytest.param(
            "alerts.json",
            None,
            "rule.firedtimes",
            123,
            "inconsistent Wazuh rule counter",
            id="wazuh-counter",
        ),
        pytest.param(
            "archives.json",
            None,
            "rule.firedtimes",
            123,
            "Wazuh alert and archive disagree",
            id="wazuh-pair",
        ),
        pytest.param(
            "eve.json",
            "alert",
            "src_port",
            False,
            "invalid EVE event or source mismatch",
            id="eve-port",
        ),
        pytest.param(
            "eve.json",
            "alert",
            "alert.gid",
            True,
            "incompatible EVE alert metadata",
            id="eve-gid-type",
        ),
        pytest.param(
            "eve.json",
            "alert",
            "alert.signature_id",
            9000102,
            "incompatible EVE alert metadata",
            id="eve-signature-id",
        ),
        pytest.param(
            "eve.json",
            "alert",
            "alert.severity",
            1,
            "incompatible EVE alert metadata",
            id="eve-native-priority",
        ),
        pytest.param(
            "eve.json",
            "flow",
            "flow.bytes_toserver",
            61,
            "incompatible EVE flow metadata",
            id="eve-flow-bytes",
        ),
        pytest.param(
            "eve.json",
            "flow",
            "flow.alerted",
            1,
            "incompatible EVE flow metadata",
            id="eve-flow-alerted",
        ),
        pytest.param(
            "eve.json",
            "flow",
            "timestamp",
            "2026-01-01T00:00:00+00:00",
            "incompatible EVE flow metadata",
            id="eve-flow-time",
        ),
        pytest.param(
            "eve.json",
            "alert",
            "flow_id",
            1,
            "EVE alert does not bind to its anchor flow",
            id="eve-pair",
        ),
    ],
)
def test_guard_native_fields(native, name, variant, field, value, message):
    validate, _ = native
    with pytest.raises(ValueError, match=message):
        validate(name, lambda rows: set_field(rows, variant, field, value))
