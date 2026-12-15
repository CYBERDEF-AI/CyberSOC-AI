"""Build additional simulated SOC cases and retain historical source readings."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random

from publish_internal_soc import INVENTORY_LINKS, WORK_LINKS, ref, timing

from cybersoc.data.schemas import Alert, Evidence, Observation
from cybersoc.data.validators.operations import RELEASE
from cybersoc.data.validators.soc import REVIEW_RELEASE, effective
from cybersoc.data.validators.soc_sources import FLOW_SAMPLE_VERSION, sample_endpoints

SCENARIOS = Path(__file__).with_name("soc_scenarios.psv")
HISTORICAL = Path(__file__).with_name("soc_historical_assessments.psv")
MINUTE = timedelta(minutes=1)
# Groups of four, three and one alerts in a common case window.
CASE_SIZES = {
    "authentication_anomaly": (3, 6, 6),
    "endpoint_security": (3, 5, 6),
    "network_anomaly": (2, 6, 4),
    "unauthorized_software": (2, 3, 7),
    "maintenance_activity": (1, 3, 5),
    "evidence_gap": (1, 2, 3),
}
# Match each operational record to a monitoring category on the same host.
# The work order contributes context and establishes an authorized scope only.
WORK_CONTEXT = {
    "authentication_anomaly": (2, 12, 17, 21),
    "endpoint_security": (8, 10, 13, 14, 15, 19),
    "network_anomaly": (3, 20, 23),
    "unauthorized_software": (5, 6, 7, 16, 24),
    "maintenance_activity": (1, 4, 9, 11, 18, 22),
    "evidence_gap": (25, 26, 27),
}


def current_ref(row):
    return ref(row, REVIEW_RELEASE)


def numbers(items):
    return " ".join(item.stable_id.split("-")[1] for item in items)


def uncovered_history(items, carried, annotations):
    used = {int(i) for row in carried for i in row["alerts"].split()}
    judgment = {int(row["alert"]): row for row in annotations}
    telemetry = defaultdict(list)
    for item in items.values():
        if isinstance(item, Evidence):
            for link in item.source_refs:
                telemetry[link.record_id].append(item)
    rows = []
    for alert in sorted(
        (a for a in items.values() if isinstance(a, Alert)), key=lambda a: a.stable_id
    ):
        number = int(alert.alert_id.split("-")[1])
        if number in used:
            continue
        observations = [items[r.record_id.split(":")[0]] for r in alert.observation_refs]
        evidence = {e.stable_id: e for r in alert.observation_refs for e in telemetry[r.record_id]}
        for key, category in ((INVENTORY_LINKS, "inventory"), (WORK_LINKS, "work_order")):
            if number not in key:
                continue
            source = key[number] if category == "inventory" else f"ACT-{key[number]:04}"
            for item in items.values():
                if (
                    isinstance(item, Evidence)
                    and item.evidence_type == category
                    and item.source_refs[0].record_id.startswith(f"{source}:")
                    and (
                        category == "work_order"
                        or item.description.startswith(
                            f"Register as of {observations[0].occurred_at:%Y-%m-%d}."
                        )
                    )
                ):
                    evidence[item.stable_id] = item
        leading = observations[0].observed_facts[0]
        last = observations[-1].observed_facts[0]
        limits = [note for obs in observations for note in obs.limitations]
        question = (
            limits[0] if limits else f"Which independent record explains {alert.title.lower()}?"
        )
        annotation = judgment.get(number, {})
        reading_controller = next(iter(evidence.values())).controller_id
        rows.append(
            {
                "alerts": str(number),
                "support": numbers(evidence.values()),
                "contrary": "",
                "assessor": reading_controller.split("-")[1],
                "finding": " ".join(dict.fromkeys([leading, last])),
                "hypothesis": f"The available reading is local to {observations[0].host_id}. "
                f"The relation between the initial signal and later state requires checking.",
                "question": question,
                "classification": annotation.get("classification", "undetermined"),
                "confidence": "medium" if annotation else "low",
                "rationale": annotation.get(
                    "rationale",
                    f"{leading} {last} The surviving readings do not settle cause or attribution. "
                    f"{question}",
                ),
            }
        )
    return rows


def expand_history(ctx, items, carried, profiles, annotations):
    rows = uncovered_history(items, carried, annotations)
    work = {item.activity_id: item for (v, _), (item, _) in ctx.catalog.items() if v == RELEASE}
    profiles = {(p["category"], p["classification"]): p for p in profiles}
    distributions = (
        (7, 4, 4, 0),
        (6, 4, 3, 1),
        (5, 3, 3, 1),
        (5, 3, 3, 1),
        (3, 3, 2, 1),
        (2, 1, 3, 0),
    )
    categories = ("true_positive", "benign_positive", "false_positive", "undetermined")
    rng = Random(20261215)
    case_index, alert_number, obs_number, evidence_number = 0, 87, 1001, 4201

    def save(item):
        if item.stable_id in items:
            raise ValueError(f"duplicate generated identity: {item.stable_id}")
        items[item.stable_id] = item
        return item

    def extract(records, owner, reliability, limitations=(), *, order=None):
        nonlocal evidence_number
        when = order.available_at if order else max(r.available_at for r in records) + 5 * MINUTE
        result = save(
            Evidence(
                evidence_id=f"EVD-{evidence_number:04}",
                controller_id=owner,
                evidence_type="work_order" if order else "telemetry",
                source_refs=[ref(order, RELEASE)] if order else [current_ref(r) for r in records],
                collected_at=when,
                description=(
                    f"{order.title} on {order.host_id}. {order.outcome}"
                    if order
                    else " ".join(
                        f"{r.occurred_at:%m-%d %H:%M} UTC: {r.observed_facts[0]}" for r in records
                    )
                ),
                reliability=reliability,
                limitations=list(limitations),
                **timing(
                    "retained work order" if order else "controlled source extract",
                    when,
                    0 if order else 20,
                ),
            )
        )
        evidence_number += 1
        return result

    for (category, size_counts), counts in zip(CASE_SIZES.items(), distributions, strict=True):
        labels = [
            label for label, count in zip(categories, counts, strict=True) for _ in range(count)
        ]
        rng.shuffle(labels)
        sizes = [
            size for size, count in zip((4, 3, 1), size_counts, strict=True) for _ in range(count)
        ]
        rng.shuffle(sizes)
        for index, (label, size) in enumerate(zip(labels, sizes, strict=True)):
            profile = profiles[category, label]
            operation_ids = WORK_CONTEXT[category]
            order = work[f"ACT-{operation_ids[index]:04}"] if index < len(operation_ids) else None
            network = category == "network_anomaly"
            if order:
                host = order.host_id
                when = (order.actual or order.planned).start + MINUTE
            else:
                host_number = 11 + case_index % 4 if network else 1 + case_index % 14
                host = f"HOST-{host_number:04}"
                month = 1 + (case_index * 7) % 11
                when = datetime(2026, month, 3 + case_index % 23, 7 + case_index % 12, tzinfo=UTC)
            entity = ctx.entity(host, when)
            (assignment,) = [
                row
                for row in ctx.context.rows
                if row.entity_type == "ip_assignment"
                and row.host_id == host
                and effective(row, when)
            ]
            agent = "INST-1114" if host == "HOST-0014" else f"INST-13{host[-2:]}"
            source = "INST-1214" if network else agent
            user = entity.primary_user_id if category == "authentication_anomaly" else None
            assessor = "USR-0008" if network or category == "evidence_gap" else "USR-0007"
            priorities = ("medium", "low", "medium", "high", "low", "critical", "medium")
            priority = priorities[case_index % len(priorities)]
            correlated = network and label in {"true_positive", "benign_positive"}
            related, support, contrary = [], [], []
            if order:
                support.append(
                    extract(
                        [],
                        order.executor_id,
                        "medium",
                        [
                            "Work scope is contextual. Timing alone does not attribute "
                            "the detection."
                        ],
                        order=order,
                    )
                )
            for step in range(size):
                offset = when + step * 12 * MINUTE
                checkpoint = f"{entity.hostname}, sample at {offset:%m-%d %H:%M} UTC."
                signal = profile["signal"]
                readings = [
                    (source, signal, profile["initial_result"], profile["detection"], []),
                    (
                        agent,
                        profile["second_signal"],
                        profile["second_result"],
                        profile["check"],
                        ["Control extract has limited scope."]
                        if (case_index + step) % 7 == 0
                        else [],
                    ),
                    (
                        agent,
                        "file_metadata",
                        "present",
                        "The host journal retained the collection interval and local "
                        "record identifiers.",
                        [],
                    ),
                    (
                        agent,
                        "monitoring_health",
                        "present",
                        "A receipt marks the end of the retained sample interval.",
                        [],
                    ),
                ]
                if network:
                    src_ip, src_port, dest_port = sample_endpoints(obs_number)
                    endpoints = f"{src_ip}:{src_port} to {assignment.address}:{dest_port} TCP."
                    readings[0] = (
                        source,
                        "network_flow",
                        "present",
                        f"{profile['detection']} {endpoints}",
                        [],
                    )
                    readings[1] = (
                        agent,
                        profile["second_signal"],
                        profile["second_result"],
                        f"{profile['check']} Filter used for that check: {endpoints}",
                        readings[1][4],
                    )
                    if correlated:
                        readings[2] = (
                            agent,
                            "network_flow",
                            "present",
                            f"The host interface journal independently records {endpoints}",
                            [],
                        )
                if alert_number < 99:
                    readings.append(
                        (
                            agent,
                            "service_state",
                            "present",
                            "The host time source is recorded in the local status entry.",
                            [],
                        )
                    )
                observed = []
                for lag, (installation, signal, result, fact, limits) in enumerate(readings):
                    at = offset + lag * MINUTE
                    observed.append(
                        save(
                            Observation(
                                observation_id=f"OBS-{obs_number:04}",
                                monitoring_source_id=installation,
                                host_id=host,
                                network_id=assignment.network_id,
                                user_id=user if lag == 0 else None,
                                occurred_at=at,
                                observed_facts=[f"{checkpoint} {fact}"],
                                limitations=limits,
                                attributes={"signal": signal, "result": result},
                                **timing(
                                    f"{installation} {signal} register",
                                    at,
                                    75 if installation == "INST-1214" else 5,
                                    FLOW_SAMPLE_VERSION,
                                ),
                            )
                        )
                    )
                    obs_number += 1
                anchors = [o for o in observed if o.monitoring_source_id == source]
                detected = max(o.available_at for o in anchors) + timedelta(seconds=25)
                related.append(
                    save(
                        Alert(
                            alert_id=f"ALT-{alert_number:04}",
                            category=category,
                            title=profile["title"],
                            description=observed[0].observed_facts[0],
                            initial_severity=priority,
                            monitoring_source_id=source,
                            observation_refs=[current_ref(o) for o in anchors],
                            affected_host_ids=[host],
                            detected_at=detected,
                            **timing(f"SOC detection register for {source}", detected, 15),
                        )
                    )
                )
                original = extract([observed[0]], assessor, "medium")
                owner = "USR-0007" if network else assessor
                split = alert_number < 160
                check = extract(
                    observed[1:2] if split else observed[1:],
                    owner,
                    "low" if label == "undetermined" else "high",
                    observed[1].limitations,
                )
                if label == "false_positive":
                    contrary.append(original)
                else:
                    support.append(original)
                support.append(check)
                if split:
                    support.append(extract(observed[2:], owner, "medium"))
                alert_number += 1
            scope = f"{entity.hostname} at {when:%Y-%m-%d %H:%M} UTC"
            rows.append(
                {
                    "alerts": numbers(related),
                    "support": numbers(support),
                    "contrary": numbers(contrary),
                    "assessor": assessor.split("-")[1],
                    "finding": f"{scope}. {profile['detection']} {profile['check']}",
                    "hypothesis": f"{profile['title']} on {entity.hostname} may recur. "
                    "Compare the next collection interval.",
                    "question": profile["question"],
                    "classification": label,
                    "severity": ("medium" if priority == "high" else "low")
                    if label == "true_positive"
                    and category in {"endpoint_security", "evidence_gap"}
                    else None,
                    "confidence": (
                        "high" if correlated else "low" if label == "undetermined" else "medium"
                    ),
                    "rationale": (
                        f"{scope}. {profile['rationale']}"
                        + (
                            f" {order.activity_id} provides contemporaneous change scope."
                            if order
                            else ""
                        )
                    ),
                }
            )
            case_index += 1
    return rows
