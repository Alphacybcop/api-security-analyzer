#!/usr/bin/env python3
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

import httpx

from src.core.models import HttpRequest, HttpResponse


def _get_header(headers: Dict[str, str], name: str) -> Optional[str]:
    """
    Return a header value by name, case-insensitively.
    """
    target = name.lower()
    for k, v in (headers or {}).items():
        if k.lower() == target:
            return v
    return None


def _is_form_content_type(content_type: str) -> bool:
    """
    Detect application/x-www-form-urlencoded even if charset is present.
    """
    if not content_type:
        return False
    return "application/x-www-form-urlencoded" in content_type.lower()


def _normalize_cookies(resp: httpx.Response) -> Dict[str, str]:
    """
    Convert httpx cookie jar to a simple dict.
    """
    return {name: value for name, value in resp.cookies.items()}


def save_cookies_to_jar(cookie_jar_path: str, cookies: Dict[str, str]) -> None:
    """
    Persist cookies to a simple "name=value" per line file.
    """
    if not cookie_jar_path:
        return
    if not cookies:
        return

    with open(cookie_jar_path, "w", encoding="utf-8") as f:
        for name, value in cookies.items():
            f.write(f"{name}={value}\n")


# Execute http request
def send(
    request: HttpRequest,
    *,
    cookie_jar_path: Optional[str] = None,
    client: Optional[httpx.Client] = None,
) -> HttpResponse:

    headers = request.headers or {}
    content_type = _get_header(headers, "Content-Type") or ""

    data: Optional[Dict[str, Any]] = None
    json_body: Optional[Any] = None

    body = request.body or {}

    if body:
        # Body is expected to be a dict produced from JSON or form-encoded data.
        if isinstance(body, dict):
            if _is_form_content_type(content_type):
                data = body
            else:
                json_body = body
        else:
            json_body = body

    kwargs: Dict[str, Any] = {
        "method": request.method,
        "url": request.url,
        "headers": headers,
        "timeout": request.timeout,
    }
    if data is not None:
        kwargs["data"] = data
    if json_body is not None:
        kwargs["json"] = json_body

    start = time.time()

    try:
        if client is not None:
            resp = client.request(**kwargs)
        else:
            with httpx.Client(cookies=request.cookies or None) as c:
                resp = c.request(**kwargs)

        duration_ms = (time.time() - start) * 1000.0
        cookies = _normalize_cookies(resp)

        # Cookie persistence
        if cookie_jar_path and cookies:
            try:
                save_cookies_to_jar(cookie_jar_path, cookies)
            except OSError:
                if request.verbose:
                    print(
                        "[ERROR] Failed to save cookies to jar '{}': OSError occurred".format(
                            cookie_jar_path
                        )
                    )

        return HttpResponse(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body=resp.text,
            duration_ms=duration_ms,
            cookies=cookies,
        )

    except httpx.RequestError as e:
        duration_ms = (time.time() - start) * 1000.0
        if request.verbose:
            print(f"[ERROR] Request error after {duration_ms:.2f} ms: {e}")
        return HttpResponse(
            status_code=0,
            headers={},
            body=f"Request failed: {e}",
            duration_ms=duration_ms,
            cookies={},
        )


def send_many(
    request: HttpRequest,
    count: int,
    *,
    workers: int = 10,
) -> List[HttpResponse]:
    """Send *count* copies of *request* concurrently via a thread pool.

    Returns responses in completion order (not submission order).
    """
    with ThreadPoolExecutor(max_workers=min(workers, count)) as pool:
        futures = [pool.submit(send, request) for _ in range(count)]
        return [f.result() for f in as_completed(futures)]
