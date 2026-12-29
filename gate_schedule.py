#!/usr/bin/env python3
"""Decide whether the published Gate feed is due for a refresh."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

REFRESH_INTERVAL = timedelta(hours=2)
FAILURE_COOLDOWNS = (30 * 60, 60 * 60)
FAILURE_LOOKBACK_WITHOUT_FEED = timedelta(hours=3)
FAILED_CONCLUSIONS = frozenset({"failure", "timed_out", "startup_failure"})
MAX_RUNS = 50


def parse_utc(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)


def parse_api_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def fetch_published(feed_url: str, run_id: str, attempt: str) -> datetime:
    request = Request(
        f"{feed_url}?gate={run_id}-{attempt}",
        headers={"Cache-Control": "no-cache", "Pragma": "no-cache"},
    )
    with urlopen(request, timeout=15) as response:
        feed = json.load(response)
    return parse_utc(feed["generated_at"])


def fetch_recent_runs(api_base: str, repository: str, token: str, branch: str = "") -> list[dict]:
    url = (
        f"{api_base.rstrip('/')}/repos/{repository}/actions/workflows/check.yml/runs"
        f"?status=completed&per_page={MAX_RUNS}"
    )
    if branch:
        url += f"&branch={quote(branch, safe='')}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "gate-schedule",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urlopen(Request(url, headers=headers), timeout=15) as response:
        payload = json.load(response)
    runs = payload.get("workflow_runs")
    if not isinstance(runs, list):
        raise ValueError("GitHub Actions response has no workflow_runs list")
    return runs


def compute_cooldown(
    now: datetime,
    published: datetime | None,
    runs: list[dict],
) -> dict | None:
    """Return active/expired cooldown info for failed attempts since the last publication."""
    cutoff = published if published is not None else now - FAILURE_LOOKBACK_WITHOUT_FEED
    failures = []
    for run in runs:
        if not isinstance(run, dict) or run.get("conclusion") not in FAILED_CONCLUSIONS:
            continue
        failed_at = parse_api_time(run.get("updated_at") or run.get("created_at"))
        if failed_at is not None and cutoff < failed_at <= now + timedelta(minutes=5):
            failures.append(failed_at)
    if not failures:
        return None
    streak = len(failures)
    latest = max(failures)
    delay = FAILURE_COOLDOWNS[min(streak - 1, len(FAILURE_COOLDOWNS) - 1)]
    return {
        "streak": streak,
        "latest_failure": latest,
        "cooldown_seconds": delay,
        "retry_at": latest + timedelta(seconds=delay),
    }


def decide_refresh(
    now: datetime,
    published: datetime | None,
    runs: list[dict],
    *,
    force: bool = False,
) -> tuple[bool, str]:
    if force:
        return True, "manual run"
    if published is not None and now - published < REFRESH_INTERVAL:
        return False, f"published {now - published} ago"
    cooldown = compute_cooldown(now, published, runs)
    if cooldown is not None:
        retry_at = cooldown["retry_at"]
        if now < retry_at:
            return (
                False,
                f"failure cooldown active ({cooldown['streak']} consecutive, retry after {retry_at.isoformat()})",
            )
        return True, f"cooldown expired after {cooldown['streak']} failure(s)"
    if published is None:
        return True, "published feed unavailable"
    return True, f"published {now - published} ago"


def main() -> None:
    now = datetime.now(timezone.utc)
    if os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch":
        refresh = True
        reason = "manual run"
        published = None
    else:
        feed_url = os.environ["FEED_URL"]
        run_id = os.environ.get("GITHUB_RUN_ID", "local")
        attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
        published = None
        try:
            published = fetch_published(feed_url, run_id, attempt)
        except (HTTPError, URLError, OSError, ValueError, KeyError, TypeError) as exc:
            print(f"::warning::Cannot verify published feed ({type(exc).__name__}), checking failure history")

        runs = []
        if published is None or now - published >= REFRESH_INTERVAL:
            try:
                runs = fetch_recent_runs(
                    os.environ.get("GITHUB_API_URL", "https://api.github.com"),
                    os.environ.get("GITHUB_REPOSITORY", ""),
                    os.environ.get("GH_TOKEN", ""),
                    os.environ.get("GITHUB_REF_NAME", ""),
                )
            except (HTTPError, URLError, OSError, ValueError, TypeError) as exc:
                print(
                    f"::warning::Cannot load recent workflow runs ({type(exc).__name__}), refreshing without cooldown"
                )
        refresh, reason = decide_refresh(now, published, runs)

    stamp = published.isoformat() if published is not None else "unavailable"
    print(f"Published: {stamp}, {reason}, refresh: {refresh}")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="utf-8") as handle:
            print(f"refresh={str(refresh).lower()}", file=handle)


if __name__ == "__main__":
    main()
