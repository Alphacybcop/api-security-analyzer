#!/usr/bin/env python3
from __future__ import annotations

from typing import List

from src.core import db
from src.core.cli_parser import BodyIntent, BodyKind, CliConfig
from src.core.models import HttpRequest, TestMode, TestResult, capture_output


def _convert_cli_to_request(config: CliConfig) -> HttpRequest:
    body: dict = {}

    if config.body_intent:
        intent: BodyIntent = config.body_intent

        if intent.kind in (BodyKind.JSON, BodyKind.FORM):
            # JSON object or form data: expect/normalize to a dict
            if isinstance(intent.value, dict):
                body = intent.value
            else:
                # Non-dict JSON (e.g. list) is not supported as a body shape here.
                # Normalize by placing it under a fixed key for downstream tests.
                body = {"_value": intent.value}

    # Parse cookies
    cookies = {}
    if config.cookie_string:
        # Parse "a=1; b=2" format
        for part in config.cookie_string.split(";"):
            part = part.strip()
            if "=" in part:
                name, value = part.split("=", 1)
                cookies[name.strip()] = value.strip()

    return HttpRequest(
        method=config.method,
        url=config.url,
        headers=config.headers,
        body=body,
        cookies=cookies,
        test_mode=config.mode,
        verbose=config.verbose,
    )


def _route_to_test_module(config: CliConfig, request: HttpRequest) -> List[TestResult]:

    if request.verbose:
        print(f"[DEBUG] Routing to test module: mode={config.mode.value}")

    if config.mode is TestMode.BASIC:
        from src.tests.basic_test import basic_test

        if request.verbose:
            print("[DEBUG] Running BASIC test via basic_test")

        resp = basic_test(request, cookie_jar_path=config.cookie_jar)
        result = TestResult(
            test_mode=TestMode.BASIC,
            test_name="basic_http_request",
            passed=True,
            message="Basic HTTP request executed",
            details={
                "status_code": resp.status_code,
                "duration_ms": resp.duration_ms,
                "response_size": len(resp.body),
                "body": resp.body,
            },
        )
        return [result]

    if config.mode is TestMode.SQLI:
        from src.tests.sqli_scanner import run_sqli_tests

        if request.verbose:
            print("[DEBUG] Running SQLI tests via run_sqli_tests")

        return run_sqli_tests(request, output_path=config.output)

    if config.mode is TestMode.XSS:
        from src.tests.xss_scanner import run_xss_tests

        if request.verbose:
            print("[DEBUG] Running XSS tests via run_xss_tests")

        return run_xss_tests(request, output_path=config.output)

    if config.mode is TestMode.RATE_LIMIT:
        from src.tests.rate_limit_checker import run_rate_limit_tests

        if request.verbose:
            print("[DEBUG] Running RATE_LIMIT tests via run_rate_limit_tests")

        return run_rate_limit_tests(
            request,
            count=config.rate_count,
            workers=config.workers,
            output_path=config.output,
        )

    if config.mode is TestMode.AUTH:
        # Placeholder: auth tests not implemented yet.
        if request.verbose:
            print("[DEBUG] AUTH mode selected but not implemented")

        return [
            TestResult(
                test_mode=TestMode.AUTH,
                test_name="auth_tester",
                passed=False,
                message="Auth tester not yet implemented",
            )
        ]

    # Fallback for unknown/unsupported modes
    if request.verbose:
        print(f"[DEBUG] Unsupported test mode encountered: {config.mode.value}")

    return [
        TestResult(
            test_mode=config.mode,
            test_name="unknown_mode",
            passed=False,
            message=f"Unsupported test mode: {config.mode.value}",
        )
    ]


def orchestrate(config: CliConfig) -> List[TestResult]:
    request = _convert_cli_to_request(config)

    if config.verbose:
        print(f"[DEBUG] Orchestrating request: {request.method} {request.url}")
        print(f"[DEBUG] Headers: {request.headers}")
        if request.body:
            print(f"[DEBUG] Body: {request.body}")
        if request.cookies:
            print(f"[DEBUG] Cookies: {request.cookies}")

    results = _route_to_test_module(config, request)

    # Persist findings to SQLite (best-effort — never fails the scan)
    if config.db_path:
        try:
            db.init_db(config.db_path)
            db.save_results(
                results,
                mode=config.mode,
                endpoint=request.url,
                method=request.method,
                path=config.db_path,
            )
        except Exception as e:
            print(f"[warn] DB write failed: {e}")

    return results


def print_results(results: List[TestResult], output_path: str | None = None) -> None:
    # Scanners that print their own structured report — skip the generic dump.
    _SELF_REPORTING_MODES = {TestMode.SQLI, TestMode.XSS, TestMode.RATE_LIMIT}

    modes_present = {r.test_mode for r in results}

    # If every result comes from a self-reporting scanner, the report is
    # already printed — nothing more to do.
    if modes_present and modes_present.issubset(_SELF_REPORTING_MODES):
        return

    # Otherwise fall back to the generic layout for other modes (BASIC, etc.)
    with capture_output(output_path):
        print("\n" + "=" * 70)
        print("TEST RESULTS")
        print("=" * 70)

        for result in results:
            # Skip self-reporting scanner results — already displayed.
            if result.test_mode in _SELF_REPORTING_MODES:
                continue

            print(f"\n{result}")

            if result.details:
                print("  Details:")
                for key, value in result.details.items():
                    print(f"    {key}: {value}")

        # Summary only for non-scanner results
        other = [r for r in results if r.test_mode not in _SELF_REPORTING_MODES]
        if other:
            passed_count = sum(1 for r in other if r.passed)
            failed_count = len(other) - passed_count
            print("\n" + "=" * 70)
            print(f"Summary: {passed_count} passed, {failed_count} failed")
            print("=" * 70)

    if output_path:
        print(f"  Report saved to: {output_path}")
