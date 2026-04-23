#!/usr/bin/env python3
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from src.core import http_client
from src.core.models import (
    HttpRequest,
    HttpResponse,
    TestMode,
    TestResult,
    capture_output,
)

_RL_HEADERS = [
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "retry-after",
    "ratelimit-limit",
    "ratelimit-remaining",
]

_BLOCK_CODES = {429, 503, 403}


def _result(name: str, passed: bool, msg: str, **details: Any) -> TestResult:
    return TestResult(
        test_mode=TestMode.RATE_LIMIT,
        test_name=name,
        passed=passed,
        message=msg,
        details=details,
    )


def _extract_rl_headers(resp: HttpResponse) -> Dict[str, str]:
    """Return any rate-limit-related headers found in the response."""
    found: Dict[str, str] = {}
    for k, v in (resp.headers or {}).items():
        if k.lower() in _RL_HEADERS:
            found[k] = v
    return found


def _status_bucket(code: int) -> str:
    if 200 <= code < 300:
        return "2xx"
    if 300 <= code < 400:
        return "3xx"
    if code == 429:
        return "429"
    if 400 <= code < 500:
        return "4xx"
    if 500 <= code < 600:
        return "5xx"
    return "err"


def _median(values: List[float]) -> float:
    s = sorted(values)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2 == 0:
        return (s[mid - 1] + s[mid]) / 2.0
    return s[mid]


def _mean(values: List[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _print_report(
    results: List[TestResult],
    count: int,
    request_url: str,
    baseline_status: int,
    rl_headers_seen: Dict[str, str],
    latencies: List[float],
    status_dist: Dict[str, int],
    blocked_at: Optional[int],
    has_429: bool,
    has_block: bool,
    has_latency_spike: bool,
    error_count: int,
) -> None:
    W = 70
    protected = all(r.passed for r in results)

    print("\n" + "=" * W)
    print("  RATE LIMIT, ", "LIMITING DETECTED" if protected else "NOT DETECTED")
    print("=" * W)
    print(f"  Target  : {request_url}  ({count} requests, baseline {baseline_status})")
    print("-" * W)

    for bucket, cnt in sorted(status_dist.items()):
        bar = "#" * int((cnt / count) * 30) if count else ""
        pct = cnt / count * 100 if count else 0
        print(f"  {bucket:>4s} : {cnt:>4d} ({pct:4.0f}%)  {bar}")

    if latencies:
        print(
            f"\n  Latency : min={min(latencies):.0f}ms  "
            f"median={_median(latencies):.0f}ms  "
            f"mean={_mean(latencies):.0f}ms  "
            f"max={max(latencies):.0f}ms"
        )

    if rl_headers_seen:
        print(
            f"\n  Headers : {', '.join(f'{k}: {v}' for k, v in rl_headers_seen.items())}"
        )

    findings = []
    if has_429:
        findings.append(
            f"429 received (first at #{blocked_at})" if blocked_at else "429 received"
        )
    elif has_block and blocked_at:
        findings.append(f"blocking at request #{blocked_at} (403/503)")
    if has_latency_spike:
        findings.append("latency spike (throttling hint)")
    if rl_headers_seen:
        findings.append("rate-limit headers present")
    if error_count:
        findings.append(f"{error_count} connection error(s)")

    print()
    if findings:
        print("  Findings: " + " | ".join(findings))
    else:
        print("  No rate limiting detected (endpoint accepted all requests).")
    print("=" * W)


def run_rate_limit_tests(
    request: HttpRequest,
    *,
    count: int = 50,
    workers: int = 10,
    output_path: Optional[str] = None,
) -> List[TestResult]:
    """
    Send *count* identical requests concurrently and analyse the
    responses for rate-limiting behaviour.
    """
    results: List[TestResult] = []

    if count < 1:
        return [_result("rate_limit_precheck", False, "rate-count must be >= 1")]

    responses: List[Tuple[int, HttpResponse]] = []  # (1-based index, resp)
    latencies: List[float] = []
    error_count = 0

    # Build a clean request (no test markers needed for rate limiting)
    clean_req = HttpRequest(
        method=request.method,
        url=request.url,
        headers=dict(request.headers or {}),
        body=dict(request.body) if request.body else {},
        cookies=dict(request.cookies or {}),
        timeout=request.timeout,
        test_mode=request.test_mode,
        verbose=False,  # suppress per-request http_client noise; we show our own progress
    )

    if request.verbose:
        print(f"  Target : {request.url}  ({count} requests, {workers} workers)")

    raw_responses = http_client.send_many(clean_req, count, workers=workers)

    responses: List[Tuple[int, HttpResponse]] = [
        (i + 1, resp) for i, resp in enumerate(raw_responses)
    ]
    for _, resp in responses:
        if resp.status_code == 0:
            error_count += 1
        else:
            latencies.append(resp.duration_ms)

    baseline_status = responses[0][1].status_code if responses else 0

    # Status distribution
    status_dist: Dict[str, int] = {}
    for _, resp in responses:
        bucket = _status_bucket(resp.status_code)
        status_dist[bucket] = status_dist.get(bucket, 0) + 1

    # 429 detection
    has_429 = False
    first_429_idx: Optional[int] = None
    for idx, resp in responses:
        if resp.status_code == 429:
            has_429 = True
            if first_429_idx is None:
                first_429_idx = idx
            break

    # Any blocking code (429/403/503) that wasn't in the baseline
    has_block = False
    blocked_at: Optional[int] = None
    for idx, resp in responses:
        if resp.status_code in _BLOCK_CODES and resp.status_code != baseline_status:
            has_block = True
            if blocked_at is None:
                blocked_at = idx
            break

    # Rate-limit headers (collect from all responses, keep first seen)
    rl_headers_seen: Dict[str, str] = {}
    for _, resp in responses:
        for k, v in _extract_rl_headers(resp).items():
            if k not in rl_headers_seen:
                rl_headers_seen[k] = v

    # Latency spike detection: compare first 20% mean vs last 20% mean
    has_latency_spike = False
    if len(latencies) >= 10:
        split = max(1, len(latencies) // 5)
        early = latencies[:split]
        late = latencies[-split:]
        early_mean = _mean(early)
        late_mean = _mean(late)
        if early_mean > 0 and late_mean / early_mean >= 3.0:
            has_latency_spike = True

    rate_limited = has_429 or has_block or has_latency_spike or bool(rl_headers_seen)

    if has_429:
        msg = f"Rate limiting active (429 received at request #{first_429_idx})"
        results.append(
            _result(
                "rate_limit_429",
                True,
                msg,
                first_429=first_429_idx,
                total_requests=count,
            )
        )

    if has_block and blocked_at is not None:
        block_code = None
        for idx, resp in responses:
            if idx == blocked_at:
                block_code = resp.status_code
                break
        results.append(
            _result(
                "rate_limit_block",
                True,
                f"Blocking started at request #{blocked_at} (status {block_code})",
                blocked_at=blocked_at,
                block_status=block_code,
            )
        )

    if rl_headers_seen:
        results.append(
            _result(
                "rate_limit_headers",
                True,
                "Rate-limit headers detected in responses",
                headers=rl_headers_seen,
            )
        )

    if has_latency_spike:
        split = max(1, len(latencies) // 5)
        results.append(
            _result(
                "rate_limit_throttle",
                True,
                "Latency spike detected (throttling hint)",
                early_mean_ms=round(_mean(latencies[:split]), 1),
                late_mean_ms=round(_mean(latencies[-split:]), 1),
            )
        )

    if error_count > 0:
        results.append(
            _result(
                "rate_limit_errors",
                True,
                f"{error_count} connection error(s) during burst",
                error_count=error_count,
                total_requests=count,
            )
        )

    if not rate_limited:
        results.append(
            _result(
                "rate_limit_missing",
                False,
                f"No rate limiting detected after {count} requests",
                total_requests=count,
                baseline_status=baseline_status,
                status_distribution=status_dist,
            )
        )

    with capture_output(output_path):
        _print_report(
            results=results,
            count=count,
            request_url=request.url,
            baseline_status=baseline_status,
            rl_headers_seen=rl_headers_seen,
            latencies=latencies,
            status_dist=status_dist,
            blocked_at=blocked_at,
            has_429=has_429,
            has_block=has_block,
            has_latency_spike=has_latency_spike,
            error_count=error_count,
        )

    if output_path:
        print(f"  Report saved to: {output_path}")

    return results
