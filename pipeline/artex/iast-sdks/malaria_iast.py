"""Malaria Clean-Room Python IAST Runtime Sensor (WSGI / Flask / FastAPI).

Drop-in middleware for staging/UAT applications that observes runtime security
posture (cookies, headers, unhandled stack traces, and sink calls) and streams
non-blocking JSON telemetry to Malaria's Control-Plane IAST endpoint.
"""
from __future__ import annotations

import json
import os
import threading
import traceback
import urllib.request
from typing import Any, Callable


class MalariaIASTSensor:
    def __init__(self, endpoint_url: str | None = None, api_token: str | None = None, service_name: str = "python-app"):
        self.endpoint_url = (endpoint_url or os.getenv("MALARIA_IAST_URL", "")).strip()
        self.api_token = (api_token or os.getenv("MALARIA_IAST_TOKEN", "")).strip()
        self.service_name = service_name
        self._seen: set[str] = set()

    def emit(self, event: dict[str, Any]) -> None:
        if not self.endpoint_url:
            return
        dedup_key = f"{event.get('vulnclass')}|{event.get('route')}|{event.get('sink')}|{event.get('parameter')}"
        if dedup_key in self._seen:
            return
        self._seen.add(dedup_key)
        payload = {"runtime": "python", "service": self.service_name, **event}

        def _send() -> None:
            try:
                data = json.dumps(payload).encode("utf-8")
                headers = {"Content-Type": "application/json"}
                if self.api_token:
                    headers["Authorization"] = f"Bearer {self.api_token}"
                req = urllib.request.Request(self.endpoint_url, data=data, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=3):
                    pass
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    def report_sink(self, route: str, sink: str, vulnclass: str, parameter: str, evidence: str, severity: str = "high", sanitized: bool = False) -> None:
        """Call from instrumented DB/exec/file wrappers when runtime untrusted input reaches a sink."""
        self.emit({
            "route": route,
            "method": "RUNTIME",
            "vulnclass": vulnclass,
            "severity": severity,
            "sink": sink,
            "parameter": parameter,
            "evidence": evidence[:500],
            "stack_trace": "".join(traceback.format_stack(limit=6))[:800],
            "sanitized": sanitized,
        })

    def wsgi_middleware(self, app: Callable[..., Any]) -> Callable[..., Any]:
        def _wrapped(environ: dict[str, Any], start_response: Callable[..., Any]) -> Any:
            route = environ.get("PATH_INFO", "/")
            method = environ.get("REQUEST_METHOD", "GET")

            def _sr(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
                hdr_map = {k.lower(): v for k, v in headers}
                for k, v in headers:
                    if k.lower() == "set-cookie" and ("httponly" not in v.lower() or "samesite" not in v.lower()):
                        self.emit({
                            "route": route, "method": method, "vulnclass": "insecure-cookie", "severity": "low",
                            "sink": "Set-Cookie", "parameter": v.split("=", 1)[0],
                            "evidence": f"Runtime Set-Cookie on {method} {route} lacks HttpOnly/SameSite: {v[:120]}",
                            "sanitized": False,
                        })
                if status.startswith("5") and "text/html" in hdr_map.get("content-type", "").lower():
                    self.emit({
                        "route": route, "method": method, "vulnclass": "information-disclosure", "severity": "low",
                        "sink": "HTTP-5xx", "parameter": status,
                        "evidence": f"Runtime {status} HTML response observed on {method} {route}",
                        "sanitized": False,
                    })
                return start_response(status, headers, exc_info)

            return app(environ, _sr)

        return _wrapped
