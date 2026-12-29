from datetime import datetime, timedelta, timezone

import gate_schedule

NOW = datetime(2026, 12, 29, 16, 0, tzinfo=timezone.utc)


def run(conclusion, completed_at):
    stamp = completed_at.isoformat().replace("+00:00", "Z") if completed_at else None
    return {"conclusion": conclusion, "updated_at": stamp}


def test_fresh_feed_skips_without_cooldown():
    published = NOW - timedelta(hours=1)
    refresh, reason = gate_schedule.decide_refresh(NOW, published, [])
    assert refresh is False
    assert "1:00:00" in reason


def test_first_failure_cools_for_thirty_minutes():
    published = NOW - timedelta(hours=3)
    failed = run("failure", NOW - timedelta(minutes=10))
    refresh, reason = gate_schedule.decide_refresh(NOW, published, [failed])
    assert refresh is False
    assert "1 consecutive" in reason

    later = NOW + timedelta(minutes=21)
    refresh, reason = gate_schedule.decide_refresh(later, published, [failed])
    assert refresh is True
    assert "cooldown expired" in reason


def test_repeated_failures_extend_cooldown_to_sixty_minutes():
    published = NOW - timedelta(hours=4)
    runs = [
        run("failure", NOW - timedelta(minutes=45)),
        run("success", NOW - timedelta(minutes=30)),  # skipped schedule run
        run("timed_out", NOW - timedelta(minutes=10)),
    ]
    refresh, reason = gate_schedule.decide_refresh(NOW, published, runs)
    assert refresh is False
    assert "2 consecutive" in reason

    refresh, _ = gate_schedule.decide_refresh(NOW + timedelta(minutes=51), published, runs)
    assert refresh is True


def test_failures_before_last_success_do_not_carry_over():
    published = NOW - timedelta(hours=2, minutes=1)
    runs = [
        run("failure", published - timedelta(minutes=20)),
        run("failure", published - timedelta(minutes=5)),
        run("success", published + timedelta(minutes=2)),
    ]
    assert gate_schedule.compute_cooldown(NOW, published, runs) is None
    refresh, _ = gate_schedule.decide_refresh(NOW, published, runs)
    assert refresh is True


def test_manual_dispatch_bypasses_freshness_and_cooldown():
    published = NOW
    runs = [run("failure", NOW)]
    refresh, reason = gate_schedule.decide_refresh(NOW, published, runs, force=True)
    assert refresh is True
    assert reason == "manual run"


def test_missing_feed_uses_recent_failure_window():
    runs = [
        run("failure", NOW - timedelta(minutes=10)),
        run("failure", NOW - timedelta(hours=4)),
    ]
    cooldown = gate_schedule.compute_cooldown(NOW, None, runs)
    assert cooldown is not None
    assert cooldown["streak"] == 1


def test_parse_feed_timestamp_requires_utc_format():
    parsed = gate_schedule.parse_utc("2026-12-29 14:40:59 UTC")
    assert parsed == datetime(2026, 12, 29, 14, 40, 59, tzinfo=timezone.utc)


def test_main_writes_refresh_false_during_failure_cooldown(monkeypatch, tmp_path, capsys):
    now = datetime.now(timezone.utc)
    published = now - timedelta(hours=3)
    failed = run("failure", now - timedelta(minutes=5))
    output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("FEED_URL", "https://example.invalid/data.json")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr(gate_schedule, "fetch_published", lambda *args: published)
    monkeypatch.setattr(gate_schedule, "fetch_recent_runs", lambda *args: [failed])

    gate_schedule.main()

    assert output.read_text(encoding="utf-8").strip() == "refresh=false"
    assert "failure cooldown active" in capsys.readouterr().out


def test_main_manual_dispatch_skips_feed_and_api(monkeypatch, tmp_path):
    output = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    def unexpected(*args):
        raise AssertionError("manual dispatch must not query feed or Actions API")

    monkeypatch.setattr(gate_schedule, "fetch_published", unexpected)
    monkeypatch.setattr(gate_schedule, "fetch_recent_runs", unexpected)
    gate_schedule.main()

    assert output.read_text(encoding="utf-8").strip() == "refresh=true"
