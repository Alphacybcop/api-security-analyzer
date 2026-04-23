#!/usr/bin/env python3

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, Tuple

from src.core.models import TestMode

# spec loading


def _load_json(path: str) -> Dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        _die(f"File not found: {path}")
    except json.JSONDecodeError as e:
        _die(f"Invalid JSON in '{path}': {e}")


def load_spec(path: str) -> Dict:
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml  # type: ignore

            with open(path, encoding="utf-8") as f:
                return yaml.safe_load(f)
        except FileNotFoundError:
            _die(f"File not found: {path}")
        except Exception as e:
            _die(f"Failed to parse YAML '{path}': {e}")
    return _load_json(path)


#  endpoint resolution


def _endpoint_names(spec: Dict) -> List[str]:
    """Return a sorted list of path strings for error messages."""
    return sorted(spec.get("paths", {}).keys())


def find_endpoint(spec: Dict, name: str) -> Tuple[str, str, Dict]:
    """
    Match *name* against path strings, last path segment, or operation summary.
    Returns (path, method, operation_dict).
    """
    needle = name.strip().lower().lstrip("/")
    paths: Dict = spec.get("paths", {})

    for path, path_item in paths.items():
        for method, operation in path_item.items():
            if not isinstance(operation, dict):
                continue
            if (
                path.lower().lstrip("/") == needle
                or path.lower().lstrip("/").split("/")[-1] == needle
                or operation.get("summary", "").lower() == needle
            ):
                return path, method.upper(), operation

    available = ", ".join(_endpoint_names(spec)) or "(none)"
    _die(f"Endpoint '{name}' not found.\nAvailable paths: {available}")


# parameter extraction


def _example_value(prop: Dict) -> str:
    """Pick the best placeholder value for a property."""
    if "example" in prop:
        return str(prop["example"])
    t = prop.get("type", "string")
    if t == "integer":
        return "1"
    if t == "number":
        return "1.0"
    if t == "boolean":
        return "true"
    return "test"


def extract_body_params(operation: Dict) -> Dict[str, str]:
    """Extract requestBody properties → {name: example_value}."""
    try:
        content = operation["requestBody"]["content"]
        # Prefer JSON, fall back to first available
        schema = content.get("application/json", next(iter(content.values()))).get(
            "schema", {}
        )
        props: Dict = schema.get("properties", {})
        return {k: _example_value(v) for k, v in props.items()}
    except (KeyError, StopIteration):
        return {}


def extract_query_params(operation: Dict) -> Dict[str, str]:
    """Extract query-string parameters → {name: example_value}."""
    result: Dict[str, str] = {}
    for p in operation.get("parameters", []):
        if p.get("in") == "query":
            result[p["name"]] = _example_value(p.get("schema", {}))
    return result


def _fill_path_params(path: str, operation: Dict) -> str:
    """Replace {placeholders} with example values from path parameters."""
    for p in operation.get("parameters", []):
        if p.get("in") == "path":
            placeholder = "{" + p["name"] + "}"
            value = _example_value(p.get("schema", {}))
            path = path.replace(placeholder, value)
    return path


#  CliConfig builder
def build_config(
    *,
    spec: Dict,
    path: str,
    method: str,
    operation: Dict,
    base_url: Optional[str],
    target_param: Optional[str],
    mode: TestMode,
    rate_count: int,
    workers: int = 10,
    db_path: Optional[str] = None,
    output: Optional[str],
    verbose: bool,
) -> "CliConfig":  # noqa: F821  (imported lazily to avoid circular)
    from src.core.cli_parser import BodyIntent, BodyKind, CliConfig

    # Resolve base URL from spec servers if not overridden
    if not base_url:
        servers = spec.get("servers", [])
        base_url = servers[0]["url"].rstrip("/") if servers else ""
        if not base_url:
            _die("No base URL found in spec and --base-url not provided.")

    resolved_path = _fill_path_params(path, operation)
    url = base_url.rstrip("/") + resolved_path

    body_params = extract_body_params(operation)
    query_params = extract_query_params(operation)

    has_body = bool(body_params)
    has_query = bool(query_params)

    if not has_body and not has_query:
        _warn(f"No injectable parameters found for '{path}'. Running without markers.")

    # Apply injection marker
    if target_param:
        all_params = {**body_params, **query_params}
        if target_param not in all_params:
            available = ", ".join(all_params.keys()) or "(none)"
            _die(
                f"Parameter '{target_param}' not found in endpoint '{path}'.\n"
                f"Available: {available}"
            )
        if target_param in body_params:
            body_params[target_param] = body_params[target_param] + "*"
        else:
            query_params[target_param] = query_params[target_param] + "*"
    else:
        body_params = {k: v + "*" for k, v in body_params.items()}
        query_params = {k: v + "*" for k, v in query_params.items()}

    if query_params:
        from urllib.parse import urlencode

        url = url + "?" + urlencode(query_params)

    headers: Dict[str, str] = {}
    if has_body and method not in ("GET", "HEAD"):
        headers["Content-Type"] = "application/json"

    body_intent = None
    if body_params and method not in ("GET", "HEAD"):
        body_intent = BodyIntent(kind=BodyKind.JSON, value=body_params)

    return CliConfig(
        url=url,
        method=method,
        headers=headers,
        body_intent=body_intent,
        mode=mode,
        rate_count=rate_count,
        workers=workers,
        db_path=db_path,
        output=output,
        verbose=verbose,
    )


def load_and_build(
    *,
    spec_file: str,
    endpoint: str,
    base_url: Optional[str],
    target_param: Optional[str],
    mode: TestMode,
    rate_count: int,
    workers: int = 10,
    db_path: Optional[str] = None,
    output: Optional[str],
    verbose: bool,
) -> "CliConfig":  # noqa: F821
    spec = load_spec(spec_file)
    path, method, operation = find_endpoint(spec, endpoint)
    return build_config(
        spec=spec,
        path=path,
        method=method,
        operation=operation,
        base_url=base_url,
        target_param=target_param,
        mode=mode,
        rate_count=rate_count,
        workers=workers,
        db_path=db_path,
        output=output,
        verbose=verbose,
    )


def _die(msg: str) -> None:
    print(f"[spec] error: {msg}", file=sys.stderr)
    sys.exit(1)


def _warn(msg: str) -> None:
    print(f"[spec] warning: {msg}", file=sys.stderr)
