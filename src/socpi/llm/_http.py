"""Tiny HTTP helper used by the network providers.

Prefers ``httpx`` and falls back to ``requests``; raises a clear error if
neither is installed so the CLI can surface a helpful message and the user can
switch back to the offline mock provider.
"""

from __future__ import annotations

from typing import Any


def post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    headers = headers or {}
    try:
        import httpx

        resp = httpx.post(url, json=payload, headers=headers, timeout=timeout)
        resp.raise_for_status()
        return resp.json()
    except ImportError:
        pass

    try:
        import requests

        resp = requests.post(url, json=payload, headers=headers, timeout=timeout)
        resp.raise_for_status()
        return resp.json()
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "Network providers require 'httpx' or 'requests'. "
            "Install one, or use SOCPI_LLM_PROVIDER=mock."
        ) from exc
