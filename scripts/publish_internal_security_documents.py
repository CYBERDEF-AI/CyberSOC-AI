"""Validate and reproduce Aster Vale's sealed internal security release."""

import argparse
import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from pydantic import TypeAdapter

from cybersoc.data.schemas import (
    ENVIRONMENT_RECORD_TYPES,
    CompanyProfile,
    DatasetManifest,
    MonitoringSource,
    SecurityPolicy,
    SOCPlaybook,
)
from cybersoc.data.schemas.contracts import DatasetArtifact, Provenance
from cybersoc.data.schemas.security_documents import SecurityDocument

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_VERSION = "aster-vale-2026.2"
INVENTORY_MANIFEST = Path(f"data/manifests/internal-environment-{INVENTORY_VERSION}.json")
INVENTORY_SHA256 = "8730fb26074a9816a2b5a88930aa22329a2174e5afb9c71fe075b3450181f225"
PREVIOUS = Path("data/manifests/internal-aster-vale-security-2026.1.json")
PREVIOUS_SHA256 = "59d0964959a9526b3aa54102ed864320d8ab4ecdd33f504eecfffdec54fd4293"
DOCUMENT_RELEASE = "aster-vale-security-2026.2"
MANIFEST = Path(f"data/manifests/internal-{DOCUMENT_RELEASE}.json")
PUBLICATION_TIME = datetime(2026, 12, 15, tzinfo=UTC)
SEALED_CONTENT_SHA256 = "f209d5f456f23a175ae6cb74d8c4b4d9ef7a065fa7eeb880ef138e7a09435bc5"
DOCUMENT_DIRS = {
    Path("data/raw/internal/policies") / DOCUMENT_RELEASE: SecurityPolicy,
    Path("data/raw/internal/playbooks") / DOCUMENT_RELEASE: SOCPlaybook,
}
INVENTORY_TABLES = {
    "companies": "company",
    "hosts": "host",
    "users": "user",
    "networks": "network",
    "ip_assignments": "ip_assignment",
    "software": "software",
    "software_installations": "software_installation",
    "access_permissions": "access_permission",
}


def read_pinned_artifacts(path: Path, digest: str, version: str) -> dict[str, bytes]:
    manifest_bytes = (ROOT / path).read_bytes()
    if sha256(manifest_bytes).hexdigest() != digest:
        raise ValueError(f"pinned manifest checksum mismatch: {path}")
    manifest = DatasetManifest.model_validate_json(manifest_bytes)
    if (manifest.dataset, manifest.partition, manifest.dataset_version) != (
        "internal",
        "raw",
        version,
    ):
        raise ValueError(f"inconsistent pinned release metadata: {path}")
    artifacts = {}
    for entry in manifest.artifacts:
        content = (ROOT / entry.path).read_bytes()
        if sha256(content).hexdigest() != entry.sha256:
            raise ValueError(f"artifact checksum mismatch: {entry.path}")
        artifacts[entry.path] = content
    return artifacts


def load_inventory():
    sources = read_pinned_artifacts(INVENTORY_MANIFEST, INVENTORY_SHA256, INVENTORY_VERSION)
    directory = Path("data/raw/internal/environment")
    entities = set()
    users = {}
    for table, kind in INVENTORY_TABLES.items():
        model, _ = ENVIRONMENT_RECORD_TYPES[kind]
        rows = TypeAdapter(list[model]).validate_json(
            sources[(directory / f"{table}.json").as_posix()]
        )
        entities.update(
            (kind, row.entity_id, getattr(row, "company_id", row.entity_id)) for row in rows
        )
        if kind == "user":
            users = {row.entity_id: row for row in rows}

    (profile,) = TypeAdapter(list[CompanyProfile]).validate_json(
        sources[(directory / "company_profile.json").as_posix()]
    )
    monitors = TypeAdapter(list[MonitoringSource]).validate_json(
        sources[(directory / "monitoring_sources.json").as_posix()]
    )
    for monitor in monitors:
        if ("software_installation", monitor.installation_id, profile.company_id) not in entities:
            raise ValueError(f"monitoring installation is missing: {monitor.installation_id}")
        entities.add(("monitoring_source", monitor.installation_id, profile.company_id))
    return profile, users, entities


def validate_release(documents: list[SecurityDocument]) -> None:
    profile, users, entities = load_inventory()
    predecessors = {
        row["document_id"]: row["version"]
        for content in read_pinned_artifacts(
            PREVIOUS, PREVIOUS_SHA256, "aster-vale-security-2026.1"
        ).values()
        for row in [json.loads(content)]
    }
    by_id = {doc.document_id: doc for doc in documents}
    if len(by_id) != len(documents) or set(by_id) != predecessors.keys():
        raise ValueError("release must contain one successor for every archived document")
    departments = {role: users[uid].department for uid, role in profile.roles.items()}
    policies = {key: doc for key, doc in by_id.items() if isinstance(doc, SecurityPolicy)}
    priorities = [doc.precedence for doc in documents if isinstance(doc, SOCPlaybook)]
    if len(set(priorities)) != len(priorities):
        raise ValueError("playbook precedence must be unique")

    for doc in documents:
        if (doc.company_id, doc.inventory_version, doc.supersedes_version) != (
            profile.company_id,
            INVENTORY_VERSION,
            predecessors[doc.document_id],
        ):
            raise ValueError(f"inconsistent release metadata for {doc.document_id}")
        approval = doc.approval
        if doc.approval_status != "approved" or approval is None:
            raise ValueError(f"only approved documents may be published: {doc.document_id}")
        if (
            approval.approver_role != "General Manager"
            or profile.roles.get(approval.approver_id) != approval.approver_role
            or not doc.valid_from <= approval.approved_at <= PUBLICATION_TIME
            or (doc.valid_to is not None and approval.approved_at >= doc.valid_to)
        ):
            raise ValueError(f"inconsistent approval metadata for {doc.document_id}")
        if any(
            departments.get(role) != doc.responsible_department for role in doc.responsible_roles
        ):
            raise ValueError(f"invalid responsible role for {doc.document_id}")
        for ref in doc.applicable_entities:
            if (ref.entity_type, ref.entity_id, doc.company_id) not in entities:
                raise ValueError(
                    f"unresolved inventory entity {ref.entity_id} in {doc.document_id}"
                )
        if isinstance(doc, SecurityPolicy):
            links = [link.policy_id for link in doc.related_policies]
            if any(
                responsibility.role not in departments
                for responsibility in doc.sections.responsibilities
            ):
                raise ValueError(f"unresolved responsibility role in {doc.document_id}")
            governance = doc.sections.independent_review
            if governance and any(
                role not in departments
                for role in (
                    governance.primary_role,
                    governance.backup_role,
                    governance.referral_role,
                )
            ):
                raise ValueError(f"unresolved independent review role in {doc.document_id}")
        else:
            links = doc.policy_ids
            review = policies.get(doc.review_policy_id)
            if review is None or not (
                review.sections.independent_review and review.sections.assessment_standards
            ):
                raise ValueError(f"unresolved review standards in {doc.document_id}")
        for policy_id in links:
            policy = policies.get(policy_id)
            if (
                policy is None
                or policy.valid_from > doc.valid_from
                or (
                    policy.valid_to is not None
                    and (doc.valid_to is None or policy.valid_to < doc.valid_to)
                )
            ):
                raise ValueError(
                    f"unresolved or ineffective policy {policy_id} in {doc.document_id}"
                )


def render_release() -> dict[Path, bytes]:
    files = {}
    artifacts = []
    documents = []
    for directory, model in DOCUMENT_DIRS.items():
        for source in sorted((ROOT / directory).glob("*.json")):
            document = model.model_validate_json(source.read_bytes())
            if source.stem != document.document_id:
                raise ValueError(f"document ID does not match its filename: {source}")
            documents.append(document)
            path = directory / source.name
            content = (document.model_dump_json(indent=2, exclude_none=True) + "\n").encode("utf-8")
            files[path] = content
            artifacts.append(
                DatasetArtifact(
                    path=path.as_posix(), sha256=sha256(content).hexdigest(), record_count=1
                )
            )
    validate_release(documents)

    generator_digest = sha256(Path(__file__).read_bytes()).hexdigest()
    manifest = DatasetManifest(
        dataset="internal",
        dataset_version=DOCUMENT_RELEASE,
        schema_version="1.0.0",
        partition="raw",
        provenance=Provenance(
            origin="simulated",
            source=(
                f"Aster Vale documents using {INVENTORY_VERSION} SHA-256 {INVENTORY_SHA256}. "
                f"Supersedes aster-vale-security-2026.1 SHA-256 {PREVIOUS_SHA256}."
            ),
            source_version=f"1.1.0+sha256.{generator_digest}",
            recorded_at=PUBLICATION_TIME,
        ),
        artifacts=artifacts,
    )
    files[MANIFEST] = (manifest.model_dump_json(indent=2) + "\n").encode("utf-8")
    return files


def publish_release(output_root: Path) -> None:
    files = render_release()
    seal = ROOT / MANIFEST
    if (
        content_digest(files) != SEALED_CONTENT_SHA256
        or not seal.is_file()
        or seal.read_bytes() != files[MANIFEST]
    ):
        raise ValueError(
            "release does not match the sealed manifest; assign a new release identity"
        )
    for path, content in files.items():
        destination = output_root / path
        if destination.exists() and destination.read_bytes() != content:
            raise ValueError(f"refusing to replace an immutable release artifact: {path}")
    for path, content in files.items():
        destination = output_root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with destination.open("xb") as stream:
                stream.write(content)
        except FileExistsError:
            if destination.read_bytes() != content:
                raise ValueError(f"immutable release artifact changed during publication: {path}")


def content_digest(files: dict[Path, bytes]) -> str:
    """Seal the normalized artifact paths and hashes independently of manifest bytes."""
    entries = "".join(
        f"{path.as_posix()} {sha256(content).hexdigest()}\n"
        for path, content in sorted(files.items())
        if path != MANIFEST
    )
    return sha256(entries.encode("utf-8")).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT, help="root for published paths")
    args = parser.parse_args()
    publish_release(args.output_root)


if __name__ == "__main__":
    main()
