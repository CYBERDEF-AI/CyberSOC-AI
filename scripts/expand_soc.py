"""Build additional simulated SOC cases and retain historical source readings."""

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from publish_internal_soc import INVENTORY_LINKS, WORK_LINKS, ref, timing

from cybersoc.data.schemas import Alert, Evidence, Observation
from cybersoc.data.validators.operations import RELEASE
from cybersoc.data.validators.soc import REVIEW_RELEASE, effective
from cybersoc.data.validators.soc_sources import FLOW_SAMPLE_VERSION, sample_endpoints

SCENARIOS = Path(__file__).with_name("soc_scenarios.psv")
MINUTE = timedelta(minutes=1)
ALERT_TITLES = {
    "authentication_anomaly": "Console session activity",
    "endpoint_security": "Protected filesystem activity",
    "network_anomaly": "Possible application listener contact",
    "unauthorized_software": "Managed package scan",
    "maintenance_activity": "Service state near maintenance",
    "evidence_gap": "Monitoring continuity signal",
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


def uncovered_history(items, carried):
    used = {int(i) for row in carried for i in row["alerts"].split()}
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
        limits = [note for obs in observations for note in obs.limitations]
        question = (
            limits[0] if limits else f"Which independent record explains {alert.title.lower()}?"
        )
        reading_controller = next(iter(evidence.values())).controller_id
        rows.append(
            {
                "alerts": str(number),
                "support": numbers(evidence.values()),
                "contrary": "",
                "assessor": reading_controller.split("-")[1],
                "hypothesis": question,
                "question": question,
            }
        )
    return rows


def expand_history(ctx, items, carried, profiles, judgments):
    rows = uncovered_history(items, carried)
    work = {item.activity_id: item for (v, _), (item, _) in ctx.catalog.items() if v == RELEASE}
    schedule = sorted(
        (int(first), int(size), profile)
        for profile in profiles
        for span in profile["alert_spans"].split()
        for first, size in [span.split("/")]
    )
    category_counts = Counter()
    alert_number, obs_number, evidence_number = 87, 1001, 4201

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
                    f"{order.title} on {order.host_id} ({order.status}). {order.outcome}"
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

    for case_index, (first, size, profile) in enumerate(schedule):
        if first != alert_number:
            raise ValueError(f"invalid alert span for {profile['pattern']}")
        category = profile["category"]
        index = category_counts[category]
        category_counts[category] += 1
        judgment = judgments[f"{first:04}"]
        if profile["pattern"] != judgment["pattern"]:
            raise ValueError("source pattern differs from case register")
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
            if row.entity_type == "ip_assignment" and row.host_id == host and effective(row, when)
        ]
        agent = "INST-1114" if host == "HOST-0014" else f"INST-13{host[-2:]}"
        source = "INST-1214" if network else agent
        user = entity.primary_user_id if category == "authentication_anomaly" else None
        assessor = "USR-0008" if network or category == "evidence_gap" else "USR-0007"
        priorities = ("medium", "low", "medium", "high", "low", "critical", "medium")
        priority = priorities[case_index % len(priorities)]
        correlated = profile["host_flow_match"] == "yes"
        related, support, contrary, context = [], [], [], []
        if order:
            support.append(
                extract(
                    [],
                    order.executor_id,
                    "medium",
                    ["Work scope is contextual. Timing alone does not attribute the detection."],
                    order=order,
                )
            )
        for step in range(size):
            offset = when + step * 12 * MINUTE
            checkpoint = f"{entity.hostname}, sample at {offset:%m-%d %H:%M} UTC."
            signal = profile["signal"]
            readings = [
                (
                    source,
                    signal,
                    profile["initial_result"],
                    profile["detection"]
                    .replace("a workstation outside", "a source outside")
                    .replace("on the assigned workstation", "on the assigned host"),
                    [],
                ),
                (
                    agent,
                    profile["second_signal"],
                    profile["second_result"],
                    profile["check"].replace("workstation management", "host management"),
                    ["Control extract has limited scope."] if (case_index + step) % 7 == 0 else [],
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
                    f"One TCP packet was observed toward a monitored port. {endpoints}",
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
                        title=ALERT_TITLES[category],
                        description=anchors[0].observed_facts[0],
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
                "medium" if observed[1].limitations else "high",
                observed[1].limitations,
            )
            if profile["leading_reading"] == "contrary":
                contrary.append(original)
            else:
                support.append(original)
            support.append(check)
            if split:
                (support if correlated else context).append(extract(observed[2:], owner, "medium"))
            alert_number += 1
        rows.append(
            {
                "alerts": numbers(related),
                "support": numbers(support),
                "context": numbers(context),
                "contrary": numbers(contrary),
                "assessor": assessor.split("-")[1],
                "hypothesis": judgment["question"],
                "question": judgment["question"],
                "severity": ("medium" if priority == "high" else "low")
                if category in {"endpoint_security", "evidence_gap"}
                else None,
            }
        )
    return rows
