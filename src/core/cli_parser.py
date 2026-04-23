#!/usr/bin/env python3
import argparse
import json
import sys
from dataclasses import dataclass
from enum import Enum, auto
from json.decoder import JSONDecodeError
from typing import Any, Dict, List, Optional, Union
from urllib.parse import parse_qsl

from src.core.models import TestMode


class BodyKind(Enum):
    JSON = auto()
    FORM = auto()


@dataclass(frozen=True)
class BodyIntent:
    """Represents the parsed body data and its type."""

    kind: BodyKind
    value: Union[Dict[str, Any], List[Any]]


@dataclass
class CliConfig:
    """Configuration parsed from CLI arguments."""

    url: str
    method: str
    headers: Dict[str, str]
    body_intent: Optional[BodyIntent] = None
    cookie_string: Optional[str] = None
    cookie_jar: Optional[str] = None
    verbose: bool = False

    # Test mode for orchestration
    mode: TestMode = TestMode.BASIC

    # Number of requests for rate-limit testing
    rate_count: int = 50

    # Concurrent workers for rate-limit burst
    workers: int = 10

    # SQLite DB path (None = don't persist)
    db_path: Optional[str] = None

    # Output file path for saving the report
    output: Optional[str] = None


def _add_common_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--mode",
        "-m",
        choices=[mode.value for mode in TestMode],
        default=TestMode.BASIC.value,
        help="Test mode: basic, sqli, xss, rate_limit, auth (default: basic)",
    )
    p.add_argument(
        "--rate-count",
        type=int,
        default=50,
        help="Requests for rate-limit testing (default: 50)",
    )
    p.add_argument(
        "--workers",
        type=int,
        default=10,
        metavar="N",
        help="Concurrent workers for rate-limit burst (default: 10)",
    )
    p.add_argument(
        "--db",
        metavar="FILE",
        default=None,
        help="SQLite database file to persist findings (e.g. results.db)",
    )
    p.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Save report to file",
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable verbose output",
    )


# ── scan subparser (existing curl-style interface) ────────────────────────────


def _build_scan_parser(sub: argparse._SubParsersAction) -> None:  # noqa: SLF001
    p = sub.add_parser(
        "scan",
        help="Test a URL directly (curl-style)",
        description="Provide a URL, mark injection points with *, and choose a mode.",
    )

    p.add_argument("positional_url", nargs="?", help="Target URL (positional)")
    p.add_argument("--url", "-u", help="Target URL (alternative)")
    p.add_argument(
        "--request",
        "-X",
        dest="method",
        default="GET",
        choices=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
        help="HTTP method (default: GET)",
    )
    p.add_argument(
        "-d",
        "--data",
        action="append",
        help="Request body (JSON or form-encoded). Use @file or @- for stdin.",
    )
    p.add_argument(
        "--header",
        "-H",
        action="append",
        metavar="KEY:VALUE",
        help="Custom header, repeatable",
    )
    p.add_argument("-b", "--cookie", help="Send cookies (name=value; ...)")
    p.add_argument("-c", "--cookie-jar", help="Save received cookies to file")

    _add_common_flags(p)


def _build_spec_parser(sub: argparse._SubParsersAction) -> None:  # noqa: SLF001
    p = sub.add_parser(
        "spec",
        help="Test an endpoint from an OpenAPI spec file",
        description=(
            "Load an OpenAPI JSON/YAML spec, resolve an endpoint by name, "
            "and run a security test against it."
        ),
    )

    p.add_argument(
        "--file",
        "-f",
        required=True,
        metavar="PATH",
        help="Path to OpenAPI JSON or YAML spec file",
    )
    p.add_argument(
        "--endpoint",
        "-e",
        required=True,
        metavar="NAME",
        help="Endpoint to test — path (/login), last segment (login), or summary text",
    )
    p.add_argument(
        "--param",
        "-p",
        metavar="NAME",
        default=None,
        help="Parameter to target with * marker (default: all body/query params)",
    )
    p.add_argument(
        "--base-url",
        metavar="URL",
        default=None,
        help="Override the base URL from the spec (e.g. http://127.0.0.1:5000)",
    )

    _add_common_flags(p)


# top-level parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="api-sec-analyzer",
        description=(
            "API security and performance analyzer.\n\n"
            "  scan  — test a URL directly (curl-style)\n"
            "  spec  — test an endpoint from an OpenAPI spec file"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")
    _build_scan_parser(sub)
    _build_spec_parser(sub)
    return parser


def _parse_headers(raw_headers: Optional[List[str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if not raw_headers:
        return headers
    for item in raw_headers:
        if ":" not in item:
            raise ValueError(f"Invalid header format '{item}'. Use 'Key: Value'")
        key, value = item.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise ValueError(f"Empty header key in '{item}'")
        normalized = "-".join(part.capitalize() for part in key.split("-"))
        headers[normalized] = value
    return headers


def _parse_form_encoded(data: str) -> Dict[str, str]:
    pairs = parse_qsl(data, keep_blank_values=True)
    return {k: v for k, v in pairs}


def _is_json(text: str) -> bool:
    stripped = text.strip()
    return stripped.startswith(("{", "["))


def _resolve_data_parts(parts: List[str]) -> List[str]:
    resolved: List[str] = []
    for part in parts:
        if not part:
            continue
        if part.startswith("@"):
            path = part[1:]
            if path == "-":
                try:
                    content = sys.stdin.read()
                except Exception as e:
                    raise ValueError(f"Failed to read from stdin: {e}") from e
            else:
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        content = f.read()
                except OSError as e:
                    raise ValueError(f"Failed to read file '{path}': {e}") from e
            resolved.append(content)
        else:
            resolved.append(part)
    return resolved


def _parse_data(parts: List[str]) -> Optional[BodyIntent]:
    if not parts:
        return None
    resolved = _resolve_data_parts(parts)
    if len(resolved) == 1:
        raw = resolved[0].strip()
        if not raw:
            return None
        if _is_json(raw):
            try:
                value = json.loads(raw)
                return BodyIntent(BodyKind.JSON, value)
            except JSONDecodeError as e:
                raise ValueError(f"Invalid JSON: {e}") from e
        if "=" in raw:
            return BodyIntent(BodyKind.FORM, _parse_form_encoded(raw))
        raise ValueError(
            "Unsupported body format. Only JSON and form-encoded data are allowed."
        )
    form_data: Dict[str, str] = {}
    for part in resolved:
        if "=" in part:
            form_data.update(_parse_form_encoded(part))
        else:
            raise ValueError(
                f"Multi-part data must be form-encoded (key=value), got: '{part}'"
            )
    return BodyIntent(BodyKind.FORM, form_data)


def _has_content_type(headers: Dict[str, str]) -> bool:
    return any(k.lower() == "content-type" for k in headers.keys())


# public entry point
def parse_cli_args(argv: Optional[List[str]] = None) -> CliConfig:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "spec":
        from src.core.openapi_loader import load_and_build

        return load_and_build(
            spec_file=args.file,
            endpoint=args.endpoint,
            base_url=args.base_url,
            target_param=args.param,
            mode=TestMode(args.mode),
            rate_count=args.rate_count,
            workers=args.workers,
            db_path=args.db,
            output=args.output,
            verbose=args.verbose,
        )

    # scan path
    url = args.positional_url or args.url
    if not url:
        parser.error("URL is required (provide positionally or with -u/--url)")

    try:
        headers = _parse_headers(args.header)
    except ValueError as e:
        parser.error(str(e))

    try:
        body_intent = _parse_data(args.data or [])
    except ValueError as e:
        parser.error(str(e))

    if body_intent and not _has_content_type(headers):
        if body_intent.kind == BodyKind.JSON:
            headers["Content-Type"] = "application/json"
        elif body_intent.kind == BodyKind.FORM:
            headers["Content-Type"] = "application/x-www-form-urlencoded"

    rate_count: int = args.rate_count
    if rate_count < 1:
        parser.error("--rate-count must be at least 1")

    return CliConfig(
        url=url,
        method=args.method,
        headers=headers,
        body_intent=body_intent,
        cookie_string=args.cookie,
        cookie_jar=args.cookie_jar,
        mode=TestMode(args.mode),
        verbose=args.verbose,
        rate_count=rate_count,
        workers=args.workers,
        db_path=args.db,
        output=args.output,
    )
