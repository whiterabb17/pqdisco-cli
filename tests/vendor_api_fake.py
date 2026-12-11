"""Recorded-response fake for appliance adapter tests (fixtures from published API docs)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "vendor_api"


def fixture(name: str) -> Any:
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else text


Route = dict[str, Any] | Callable[[dict[str, Any]], dict[str, Any]]


class FakeAppliance:
    """Callable with the adapters' ``request(entry, method, port, path, headers, body)`` signature.

    ``routes`` maps ``(METHOD, path)`` to ``{"status", "json" | "text", "headers"}`` or a callable
    receiving the recorded call. Unknown routes answer 404. Every call is kept in ``calls``.
    """

    def __init__(self, routes: dict[tuple[str, str], Route]):
        self.routes = routes
        self.calls: list[dict[str, Any]] = []

    def __call__(self, entry, method, port, path, headers, body=None):
        call = {"method": method, "port": port, "path": path, "headers": dict(headers), "body": body}
        self.calls.append(call)
        route = self.routes.get((method, path)) or self.routes.get((method, path.split("?", 1)[0]))
        if route is None:
            return {"ok": False, "status": 404, "body_snippet": '{"error":"not found"}', "headers": {}}
        spec = route(call) if callable(route) else route
        status = int(spec.get("status", 200))
        text = json.dumps(spec["json"]) if "json" in spec else str(spec.get("text", ""))
        return {
            "ok": 200 <= status < 300,
            "status": status,
            "body_snippet": text,
            "headers": {k.lower(): v for k, v in (spec.get("headers") or {}).items()},
        }

    def paths(self, method: str | None = None) -> list[str]:
        return [c["path"] for c in self.calls if method is None or c["method"] == method]


def assert_no_secrets(obj: Any, *secrets: str) -> None:
    blob = json.dumps(obj, default=str)
    for s in secrets:
        assert s not in blob, f"secret leaked: {s[:4]}…"
