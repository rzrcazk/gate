"""Rolling observations carried by the same Pages publication as nodes.txt."""

import math
import re
from datetime import datetime, timezone
from hashlib import sha256

DAY = 86400
SAMPLE_WINDOW = 7 * DAY
RECORD_TTL = 30 * DAY
HISTORY_VERSION = 1
DISCOVERY_COOLDOWNS = (4 * 3600, 12 * 3600, 24 * 3600)
DISCOVERY_TTL = 7 * DAY
_DIGEST_RE = re.compile(r"^[0-9a-f]{32}$")


def timestamp(stamp):
    try:
        parsed = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid generated_at") from exc
    return int(parsed.timestamp())


def fingerprint(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Cannot digest an empty value")
    return sha256(value.encode("utf-8")).hexdigest()[:32]


def identity(host, port):
    if not isinstance(host, str) or not host.strip():
        raise ValueError("Invalid node host")
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Invalid node port")
    return fingerprint(f"{host.strip().lower().rstrip('.')}:{port}")


def new_state():
    return {"version": HISTORY_VERSION, "next": 1, "records": {}, "discovery": {}}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _score(samples):
    if not samples:
        return 0
    hits = sum(outcome > 0 for _, outcome in samples)
    changes = sum(outcome == 2 for _, outcome in samples)
    streak = 0
    for _, outcome in reversed(samples):
        if outcome != 1:
            break
        streak += 1
    value = 80 * (hits + 1) / (len(samples) + 2) + 20 * min(streak / 12, 1) - min(20, changes * 5)
    return round(max(0.0, min(100.0, value)), 2)


def _validate_state(state):
    if not isinstance(state, dict):
        raise ValueError("History must be an object")
    version = state.get("version")
    if not _is_int(version) or version != HISTORY_VERSION:
        raise ValueError("Unsupported history version")
    next_id = state.get("next")
    if not _is_int(next_id) or next_id < 1:
        raise ValueError("Invalid history counter")
    records = state.get("records")
    if not isinstance(records, dict):
        raise ValueError("Invalid history records")
    discovery = state.get("discovery", {})
    if not isinstance(discovery, dict):
        raise ValueError("Invalid discovery state")

    numbers = set()
    for key, record in records.items():
        if not isinstance(key, str) or not _DIGEST_RE.fullmatch(key):
            raise ValueError("Invalid node identity in history")
        if not isinstance(record, dict):
            raise ValueError("Invalid history record")
        number = record.get("number")
        if not _is_int(number) or not 1 <= number < next_id or number in numbers:
            raise ValueError("Invalid or duplicate stable node number")
        numbers.add(number)
        country = record.get("country")
        if not isinstance(country, str) or not country.strip():
            raise ValueError("Invalid history country")
        last_ok = record.get("last_ok")
        if not _is_int(last_ok) or last_ok < 0:
            raise ValueError("Invalid history timestamp")
        if "exit" in record:
            digest = record["exit"]
            if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
                raise ValueError("Invalid exit digest in history")
        samples = record.get("samples")
        if not isinstance(samples, list):
            raise ValueError("Invalid history samples")
        for sample in samples:
            if not isinstance(sample, list) or len(sample) != 2:
                raise ValueError("Invalid history sample")
            sample_time, outcome = sample
            if not _is_int(sample_time) or sample_time < 0:
                raise ValueError("Invalid sample timestamp")
            if not _is_int(outcome) or outcome not in (0, 1, 2):
                raise ValueError("Invalid sample outcome")
        score = record.get("score")
        if (
            not isinstance(score, (int, float))
            or isinstance(score, bool)
            or not math.isfinite(score)
            or not 0 <= score <= 100
        ):
            raise ValueError("Invalid stability score")

    for key, entry in discovery.items():
        if not isinstance(key, str) or not _DIGEST_RE.fullmatch(key):
            raise ValueError("Invalid discovery identity")
        if key in records:
            raise ValueError("Node cannot be both known and in discovery cooldown")
        if not isinstance(entry, dict):
            raise ValueError("Invalid discovery record")
        attempts = entry.get("attempts")
        last_failed = entry.get("last_failed")
        retry_after = entry.get("retry_after")
        if not _is_int(attempts) or attempts < 1:
            raise ValueError("Invalid discovery attempt count")
        if not _is_int(last_failed) or last_failed < 0:
            raise ValueError("Invalid discovery failure time")
        if not _is_int(retry_after) or retry_after < last_failed:
            raise ValueError("Invalid discovery retry time")
    return state


def _prune(state, now):
    for key, record in list(state["records"].items()):
        if now - record["last_ok"] > RECORD_TTL:
            del state["records"][key]
            continue
        samples = [sample for sample in record["samples"] if now - sample[0] <= SAMPLE_WINDOW]
        record["samples"] = samples
        record["score"] = _score(samples)
    discovery = state.setdefault("discovery", {})
    for key, entry in list(discovery.items()):
        if now - entry["last_failed"] > DISCOVERY_TTL:
            del discovery[key]


def restore(feed, now=None):
    if not isinstance(feed, dict):
        raise ValueError("Previous feed must be an object")
    if "history" in feed:
        state = _validate_state(feed["history"])
        state.setdefault("discovery", {})
        if now is not None:
            _prune(state, now)
        return state

    stamp = timestamp(feed.get("generated_at"))
    countries = feed.get("countries")
    if not isinstance(countries, dict) or not countries:
        raise ValueError("Previous feed has no countries")

    # Match the legacy subscription order so existing published numbers survive migration.
    groups = []
    for code, group in countries.items():
        if not isinstance(code, str) or not code or not isinstance(group, dict):
            raise ValueError("Invalid country group in previous feed")
        nodes = group.get("nodes")
        if not isinstance(nodes, list) or not nodes:
            raise ValueError("Empty country group in previous feed")
        count = group.get("count")
        if not _is_int(count):
            count = len(nodes)
        groups.append((code, group, nodes, count))
    groups.sort(key=lambda item: (-item[3], str(item[1].get("code") or item[0])))

    ordered = []
    for _, _, nodes, _ in groups:

        def legacy_order(node):
            if not isinstance(node, dict):
                raise ValueError("Invalid node in previous feed")
            latency = node.get("latency_ms")
            if latency is not None and (isinstance(latency, bool) or not isinstance(latency, (int, float))):
                raise ValueError("Invalid latency in previous feed")
            return (
                node.get("residential") != "residential",
                latency is None,
                latency or 0,
            )

        ordered.extend(sorted(nodes, key=legacy_order))

    for node in ordered:
        exit_info = node.get("exit")
        if not isinstance(exit_info, dict) or not isinstance(exit_info.get("ip"), str) or not exit_info["ip"]:
            raise ValueError("Previous node is missing its measured exit IP")
        if node.get("success") is not True:
            raise ValueError("Published country contains a failed node")
        identity(node.get("host"), node.get("port"))

    state = new_state()
    observe(state, ordered, stamp, legacy=True)
    if now is not None:
        _prune(state, now)
    return state


def _host_port(node):
    if isinstance(node, dict):
        return node.get("host"), node.get("port")
    return getattr(node, "host", None), getattr(node, "port", None)


def prioritize_known(nodes, state, limit, now=None):
    """Put verified nodes first while keeping a discovery share when the batch is capped."""
    if now is not None:
        discovery = state.get("discovery", {})
        nodes = [
            node
            for node in nodes
            if not ((entry := discovery.get(identity(*_host_port(node)))) and now < entry["retry_after"])
        ]
    if limit <= 0 or len(nodes) <= limit:
        return nodes
    records = state["records"]
    keys = [identity(*_host_port(node)) for node in nodes]
    known = []
    for index, (node, key) in enumerate(zip(nodes, keys)):
        record = records.get(key)
        if record and record["score"] > 0:
            known.append((-record["score"], index, node, key))
    known.sort(key=lambda item: (item[0], item[1]))

    preferred = []
    chosen_indexes = set()
    chosen_keys = set()
    for _, index, node, key in known:
        if len(preferred) >= limit // 2:
            break
        if key in chosen_keys:
            continue
        chosen_indexes.add(index)
        chosen_keys.add(key)
        preferred.append(node)

    discovery = []
    discovery_budget = limit - len(preferred)
    for index, (node, key) in enumerate(zip(nodes, keys)):
        if len(discovery) >= discovery_budget:
            break
        if index in chosen_indexes or key in chosen_keys:
            continue
        record = records.get(key)
        if record is None or record["score"] <= 0:
            chosen_indexes.add(index)
            chosen_keys.add(key)
            discovery.append(node)

    rest = [node for index, node in enumerate(nodes) if index not in chosen_indexes]
    return preferred + discovery + rest


def _country_code(node):
    exit_info = node.get("exit")
    code = exit_info.get("country_code") if isinstance(exit_info, dict) else None
    if not code:
        code = node.get("country_code")
    return str(code or "").strip().upper() or "??"


def observe(state, results, now, legacy=False):
    _validate_state(state)
    if not _is_int(now) or now < 0:
        raise ValueError("Invalid observation time")
    _prune(state, now)
    records = state["records"]
    discovery = state.setdefault("discovery", {})
    ordered = results if legacy else sorted(results, key=lambda node: (str(node.get("host") or ""), int(node["port"])))

    for node in ordered:
        if not isinstance(node, dict):
            raise ValueError("Invalid check result")
        key = identity(node.get("host"), node.get("port"))
        record = records.get(key)
        if not node.get("success"):
            if node.get("worker_error") or node.get("rate_limited") or node.get("attempts") == 0:
                continue
            if record is not None:
                samples = record["samples"]
                samples.append([now, 0])
                record["score"] = _score(samples)
            else:
                previous = discovery.get(key)
                attempts = (previous["attempts"] if previous else 0) + 1
                delay = DISCOVERY_COOLDOWNS[min(attempts - 1, len(DISCOVERY_COOLDOWNS) - 1)]
                discovery[key] = {
                    "attempts": attempts,
                    "last_failed": now,
                    "retry_after": now + delay,
                }
            continue

        country = _country_code(node)
        if record is None or record["country"] != country:
            discovery.pop(key, None)
            record = records[key] = {
                "number": state["next"],
                "country": country,
                "samples": [],
            }
            state["next"] += 1

        exit_info = node.get("exit")
        exit_ip = exit_info.get("ip") if isinstance(exit_info, dict) else None
        address = fingerprint(exit_ip) if isinstance(exit_ip, str) and exit_ip else None
        if address is not None:
            outcome = 2 if "exit" in record and record["exit"] != address else 1
            record["exit"] = address
        else:
            outcome = 1
        record["last_ok"] = now
        samples = record["samples"]
        samples.append([now, outcome])
        record["score"] = _score(samples)
        hits = sum(value > 0 for _, value in samples)
        changes = sum(value == 2 for _, value in samples)
        node.update(
            stable_id=record["number"],
            stability_score=record["score"],
            checks_7d=len(samples),
            passed_7d=hits,
            ip_changes_7d=changes,
        )
