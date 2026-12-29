import copy
import json
from types import SimpleNamespace

import pytest

import gate_history
import vpngate
from vpngate import Node

T0 = 1_800_000_000


def result(
    host,
    *,
    success=True,
    exit_ip="198.51.100.7",
    country="JP",
    latency=100,
    port=443,
    **extra,
):
    node = {
        "host": host,
        "port": port,
        "ip": "203.0.113.10",
        "country": "Japan",
        "country_code": country,
        "ping": 10,
        "score": 100,
        "success": success,
        "residential": "residential",
        "latency_ms": latency if success else None,
        "exit": {"ip": exit_ip, "country_code": country} if success else None,
        "worker_error": False,
        "rate_limited": False,
        "attempts": 1,
    }
    node.update(extra)
    return node


def record(state, host, port=443):
    return state["records"].get(gate_history.identity(host, port))


def discovery(state, host, port=443):
    return state["discovery"].get(gate_history.identity(host, port))


def test_stable_ids_survive_latency_reorder_and_new_nodes():
    state = gate_history.new_state()
    first = [result("b.opengw.net", latency=50), result("a.opengw.net", latency=20)]
    gate_history.observe(state, first, T0)
    assert {node["host"]: node["stable_id"] for node in first} == {
        "a.opengw.net": 1,
        "b.opengw.net": 2,
    }

    second = [result("b.opengw.net", latency=10), result("a.opengw.net", latency=500)]
    gate_history.observe(state, second, T0 + 7200)
    assert {node["host"]: node["stable_id"] for node in second} == {
        "a.opengw.net": 1,
        "b.opengw.net": 2,
    }

    third = [
        result("0.opengw.net", latency=5),
        result("b.opengw.net", latency=30),
        result("a.opengw.net", latency=400),
    ]
    gate_history.observe(state, third, T0 + 14400)
    assert {node["host"]: node["stable_id"] for node in third} == {
        "0.opengw.net": 3,
        "a.opengw.net": 1,
        "b.opengw.net": 2,
    }

    data = vpngate.build_outputs(
        results=third,
        raw_count=3,
        sstp_count=3,
        source="test",
        worker_host="worker.example",
        duration_s=1.0,
        timed_out=0,
    )
    assert [node["host"] for node in data["countries"]["JP"]["nodes"]] == [
        "b.opengw.net",
        "a.opengw.net",
        "0.opengw.net",
    ]
    cfg = SimpleNamespace(
        max_residential_per_country=50,
        max_datacenter_per_country=30,
        edge_per_node=1,
        fast_latency_ms=1500,
    )
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    remarks = {}
    for line in text.strip().splitlines():
        remark, link = line.split("$", 1)
        host = link.rsplit("@", 1)[1].rsplit(":", 1)[0]
        remarks[host] = remark.split("#", 1)[1]
    assert remarks == {
        "a.opengw.net": "日本-住宅-01",
        "b.opengw.net": "日本-住宅-02",
        "0.opengw.net": "日本-住宅-03",
    }


def test_failure_recovery_exit_change_and_expired_number_are_not_reused():
    state = gate_history.new_state()
    initial = [result("a.opengw.net"), result("b.opengw.net")]
    gate_history.observe(state, initial, T0)
    assert record(state, "a.opengw.net")["number"] == 1
    assert record(state, "b.opengw.net")["number"] == 2

    failure = result("a.opengw.net", success=False)
    gate_history.observe(state, [failure], T0 + 7200)
    assert record(state, "a.opengw.net")["samples"][-1] == [T0 + 7200, 0]
    failed_score = record(state, "a.opengw.net")["score"]
    assert failed_score < 55

    recovered = result("a.opengw.net")
    gate_history.observe(state, [recovered], T0 + 14400)
    assert recovered["stable_id"] == 1
    assert recovered["passed_7d"] == 2
    assert recovered["checks_7d"] == 3
    assert recovered["stability_score"] > failed_score

    changed_exit = result("a.opengw.net", exit_ip="198.51.100.8")
    gate_history.observe(state, [changed_exit], T0 + 21600)
    assert changed_exit["stable_id"] == 1
    assert changed_exit["ip_changes_7d"] == 1
    assert record(state, "a.opengw.net")["samples"][-1] == [T0 + 21600, 2]

    gate_history.observe(state, [result("b.opengw.net")], T0 + 10 * gate_history.DAY)
    after_expiry = result("a.opengw.net")
    gate_history.observe(state, [after_expiry], T0 + 31 * gate_history.DAY)
    assert record(state, "b.opengw.net")["number"] == 2
    assert after_expiry["stable_id"] == 3
    assert state["next"] == 4

    another = result("b.opengw.net")
    gate_history.observe(state, [another], T0 + 42 * gate_history.DAY)
    assert another["stable_id"] == 4
    assert state["next"] == 5


def test_worker_failures_do_not_pollute_node_history():
    state = gate_history.new_state()
    gate_history.observe(state, [result("a.opengw.net")], T0)
    original = copy.deepcopy(record(state, "a.opengw.net"))

    ignored_failures = [
        result("a.opengw.net", success=False, worker_error=True),
        result("a.opengw.net", success=False, worker_error=True, rate_limited=True),
        result("a.opengw.net", success=False, attempts=0),
        result("unknown-http.opengw.net", success=False, worker_error=True),
        result("unknown-429.opengw.net", success=False, rate_limited=True),
        result("unknown-timeout.opengw.net", success=False, attempts=0),
    ]
    gate_history.observe(state, ignored_failures, T0 + 7200)
    assert record(state, "a.opengw.net") == original
    assert state["discovery"] == {}

    gate_history.observe(state, [result("a.opengw.net", success=False)], T0 + 14400)
    assert record(state, "a.opengw.net")["samples"][-1] == [T0 + 14400, 0]


def test_discovery_failure_backoff_skips_probes_then_clears_on_success():
    state = gate_history.new_state()
    failed = result("new.opengw.net", success=False, error="sstp handshake timeout")
    gate_history.observe(state, [failed], T0)

    entry = discovery(state, "new.opengw.net")
    assert entry["attempts"] == 1
    assert entry["retry_after"] == T0 + 4 * 3600
    assert record(state, "new.opengw.net") is None

    nodes = [
        Node("new.opengw.net", 443, "203.0.113.10", "Japan", "JP"),
        Node("other.opengw.net", 443, "203.0.113.11", "Japan", "JP"),
    ]
    cooling = gate_history.prioritize_known(nodes, state, 10, now=T0 + 4 * 3600 - 1)
    assert [node.host for node in cooling] == ["other.opengw.net"]

    retry_at = T0 + 4 * 3600
    retry_nodes = gate_history.prioritize_known(nodes, state, 10, now=retry_at)
    assert {node.host for node in retry_nodes} == {"new.opengw.net", "other.opengw.net"}

    gate_history.observe(state, [result("new.opengw.net", success=False)], retry_at)
    entry = discovery(state, "new.opengw.net")
    assert entry["attempts"] == 2
    assert entry["retry_after"] == retry_at + 12 * 3600

    gate_history.observe(state, [result("new.opengw.net")], retry_at + 12 * 3600)
    assert record(state, "new.opengw.net")["number"] == 1
    assert discovery(state, "new.opengw.net") is None


def test_discovery_cooldown_expires_after_seven_days():
    state = gate_history.new_state()
    gate_history.observe(state, [result("new.opengw.net", success=False)], T0)
    assert discovery(state, "new.opengw.net") is not None

    restored = gate_history.restore(
        {"history": json.loads(json.dumps(state))},
        now=T0 + gate_history.DISCOVERY_TTL + 1,
    )
    assert restored["discovery"] == {}
    assert restored["next"] == 1


def test_country_change_assigns_a_new_number_without_reusing_the_old_one():
    state = gate_history.new_state()
    first = result("a.opengw.net", country="JP")
    second = result("a.opengw.net", country="KR", exit_ip="198.51.100.20")
    third = result("a.opengw.net", country="JP", exit_ip="198.51.100.30")

    gate_history.observe(state, [first], T0)
    gate_history.observe(state, [second], T0 + 7200)
    gate_history.observe(state, [third], T0 + 14400)

    assert [first["stable_id"], second["stable_id"], third["stable_id"]] == [1, 2, 3]
    assert state["next"] == 4
    assert record(state, "a.opengw.net")["country"] == "JP"
    assert record(state, "a.opengw.net")["number"] == 3


def test_limited_candidate_batch_keeps_best_known_and_discovery_slots():
    state = gate_history.new_state()
    known = [Node(f"known-{index:03d}.opengw.net", 443, "203.0.113.1", "Japan", "JP") for index in range(120)]
    unknown = [Node(f"new-{index:03d}.opengw.net", 443, "203.0.113.2", "Japan", "JP") for index in range(100)]
    for index, node in enumerate(known):
        state["records"][gate_history.identity(node.host, node.port)] = {
            "number": index + 1,
            "country": "JP",
            "last_ok": T0,
            "samples": [[T0, 1]],
            "score": 100 - index * 0.5,
        }
    state["next"] = len(known) + 1
    nodes = unknown[:80] + list(reversed(known)) + unknown[80:]

    ordered = gate_history.prioritize_known(nodes, state, 150)

    assert len(ordered) == len(nodes)
    assert {node.host for node in ordered[:75]} == {node.host for node in known[:75]}
    assert {node.host for node in ordered[75:150]} == {node.host for node in unknown[:75]}


def legacy_feed():
    def node(host, latency):
        return {
            "host": host,
            "port": 443,
            "success": True,
            "residential": "residential",
            "latency_ms": latency,
            "country_code": "JP",
            "exit": {"ip": "198.51.100.7", "country_code": "JP"},
        }

    return {
        "schema_version": 1,
        "generated_at": "2026-12-29 13:53:38 UTC",
        "countries": {
            "JP": {
                "code": "JP",
                "count": 3,
                "nodes": [node("c.opengw.net", 300), node("a.opengw.net", 100), node("b.opengw.net", 200)],
            }
        },
    }


def test_legacy_feed_migrates_in_old_subscription_order_and_round_trips():
    state = gate_history.restore(legacy_feed())
    assert state["next"] == 4
    assert [record(state, f"{name}.opengw.net")["number"] for name in ("a", "b", "c")] == [1, 2, 3]
    assert all(record(state, f"{name}.opengw.net")["score"] == 55.0 for name in ("a", "b", "c"))

    serialized = json.loads(json.dumps(state))
    restored = gate_history.restore({"history": serialized})
    assert restored == state


def test_restore_prunes_expired_legacy_records_without_resetting_counter():
    stamp = gate_history.timestamp("2026-12-29 13:53:38 UTC")
    state = gate_history.restore(legacy_feed(), now=stamp + 31 * gate_history.DAY)
    assert state["records"] == {}
    assert state["next"] == 4


@pytest.mark.parametrize(
    "broken",
    [
        {"version": 2, "next": 1, "records": {}},
        {"version": 1, "next": 0, "records": {}},
        {"version": 1, "next": 2, "records": "broken"},
        {
            "version": 1,
            "next": 2,
            "records": {
                "a" * 32: {
                    "number": 1,
                    "country": "JP",
                    "last_ok": T0,
                    "samples": [[T0, 9]],
                    "score": 50,
                }
            },
        },
        {
            "version": 1,
            "next": 3,
            "records": {
                "a" * 32: {"number": 2, "country": "JP", "last_ok": T0, "samples": [], "score": 0},
                "b" * 32: {"number": 2, "country": "JP", "last_ok": T0, "samples": [], "score": 0},
            },
        },
        {
            "version": 1,
            "next": 1,
            "records": {},
            "discovery": {"a" * 32: {"attempts": 0, "last_failed": T0, "retry_after": T0}},
        },
        {
            "version": 1,
            "next": 2,
            "records": {
                "a" * 32: {"number": 1, "country": "JP", "last_ok": T0, "samples": [], "score": 0},
            },
            "discovery": {"a" * 32: {"attempts": 1, "last_failed": T0, "retry_after": T0 + 1}},
        },
    ],
)
def test_invalid_history_fails_closed(broken):
    with pytest.raises(ValueError):
        gate_history.restore({"history": broken})


def test_legacy_feed_requires_measured_exit_ip():
    feed = legacy_feed()
    del feed["countries"]["JP"]["nodes"][0]["exit"]
    with pytest.raises(ValueError):
        gate_history.restore(feed)


def test_explicit_empty_history_is_valid_and_legacy_empty_feed_is_not():
    state = gate_history.restore({"history": gate_history.new_state()})
    assert state == {"version": 1, "next": 1, "records": {}, "discovery": {}}
    with pytest.raises(ValueError):
        gate_history.restore({"generated_at": "2026-12-29 13:53:38 UTC", "countries": {}})
