"""Minimal Nessus REST API client for scan discovery and Nessus-format exports."""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import date, datetime, time as dt_time, timedelta, timezone
from typing import Any, Callable

import httpx


class NessusError(RuntimeError):
    pass


@dataclass(frozen=True)
class NessusReportRef:
    scan_id: str
    history_id: str | None
    name: str
    completed_at: datetime  # naive UTC

    @property
    def source_ref(self) -> str:
        if self.history_id:
            return f"nessus:{self.scan_id}:{self.history_id}"
        return f"nessus:{self.scan_id}"


@dataclass
class NessusExportStatus:
    file: str
    token: str | None = None


def _ts_to_utc(value: Any) -> datetime | None:
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number > 1e12:  # tolerate milliseconds
        number /= 1000.0
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


def _in_range(moment: datetime | None, date_from: date, date_to: date) -> bool:
    if moment is None:
        return False
    start = datetime.combine(date_from, dt_time.min)
    end_exclusive = datetime.combine(date_to + timedelta(days=1), dt_time.min)
    return start <= moment < end_exclusive


class NessusClient:
    def __init__(
        self,
        base_url: str,
        access_key: str,
        secret_key: str,
        *,
        verify_tls: bool = True,
        timeout: float = 30.0,
        poll_interval: float = 2.0,
        export_timeout: float = 600.0,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        client: httpx.Client | None = None,
    ) -> None:
        if not base_url:
            raise NessusError("Nessus URL is not configured")
        if not access_key or not secret_key:
            raise NessusError("Nessus API keys are not configured")
        self.base_url = base_url.rstrip("/")
        self.poll_interval = poll_interval
        self.export_timeout = export_timeout
        self._sleep = sleep
        headers = {
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
            "Accept": "application/json",
            "User-Agent": "Anubis/1.0",
        }
        self._client = client or httpx.Client(
            base_url=self.base_url,
            headers=headers,
            verify=verify_tls,
            timeout=timeout,
            transport=transport,
        )
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "NessusClient":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def _json(self, method: str, path: str, **kwargs) -> dict[str, Any]:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise NessusError(f"Nessus request failed: {exc}") from exc
        if response.status_code >= 400:
            raise NessusError(f"Nessus API returned HTTP {response.status_code} for {method} {path}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise NessusError(f"Nessus API returned non-JSON response for {method} {path}") from exc
        if not isinstance(payload, dict):
            raise NessusError("Unexpected Nessus API response shape")
        return payload

    def list_scans(self) -> list[dict[str, Any]]:
        payload = self._json("GET", "/scans")
        scans = payload.get("scans")
        if not isinstance(scans, list):
            return []
        return [scan for scan in scans if isinstance(scan, dict)]

    def get_scan(self, scan_id: str | int) -> dict[str, Any]:
        return self._json("GET", f"/scans/{scan_id}")

    def find_completed_reports(self, date_from: date, date_to: date) -> list[NessusReportRef]:
        """Return completed scan histories whose date falls in the inclusive range.

        The scan history's ``creation_date`` (scan start) is used when present,
        otherwise its ``last_modification_date``. Scans without a history array
        fall back to a completed scan-level timestamp.
        """
        refs: dict[str, NessusReportRef] = {}
        for scan in self.list_scans():
            scan_id = scan.get("id")
            if scan_id is None:
                continue
            detail = scan
            if not isinstance(scan.get("history"), list):
                try:
                    detail = self.get_scan(scan_id)
                except NessusError:
                    # A scan may have been deleted between list and detail; skip it.
                    continue
            name = str(detail.get("name") or scan.get("name") or f"Scan {scan_id}")
            histories = detail.get("history")
            if isinstance(histories, list) and histories:
                for item in histories:
                    if not isinstance(item, dict):
                        continue
                    if str(item.get("status", "")).lower() != "completed":
                        continue
                    moment = _ts_to_utc(item.get("creation_date")) or _ts_to_utc(item.get("last_modification_date"))
                    if not _in_range(moment, date_from, date_to):
                        continue
                    history_id = item.get("history_id")
                    history_key = str(history_id) if history_id is not None else None
                    ref = NessusReportRef(str(scan_id), history_key, name, moment)  # type: ignore[arg-type]
                    refs[ref.source_ref] = ref
            else:
                if str(detail.get("status", scan.get("status", ""))).lower() != "completed":
                    continue
                moment = _ts_to_utc(detail.get("creation_date")) or _ts_to_utc(detail.get("last_modification_date"))
                if not _in_range(moment, date_from, date_to):
                    continue
                ref = NessusReportRef(str(scan_id), None, name, moment)  # type: ignore[arg-type]
                refs[ref.source_ref] = ref
        return sorted(refs.values(), key=lambda ref: (ref.completed_at, ref.scan_id, ref.history_id or ""))

    def export_scan(self, ref: NessusReportRef) -> bytes:
        payload: dict[str, Any] = {"format": "nessus"}
        if ref.history_id:
            payload["history_id"] = int(ref.history_id) if ref.history_id.lstrip("-").isdigit() else ref.history_id
        export_info = self._json("POST", f"/scans/{ref.scan_id}/export", json=payload)
        file_id = export_info.get("file")
        if not file_id:
            raise NessusError("Nessus export did not return a file identifier")
        token = export_info.get("token")

        deadline = time.monotonic() + self.export_timeout
        while True:
            status_payload = self._json("GET", f"/scans/{ref.scan_id}/export/{file_id}/status")
            state = str(status_payload.get("status", "")).lower()
            if state in {"ready", "completed"}:
                break
            if state in {"error", "failed"} or "error" in status_payload:
                raise NessusError(f"Nessus export failed with status: {state or 'unknown'}")
            if time.monotonic() >= deadline:
                raise NessusError("Timed out waiting for Nessus export to become ready")
            self._sleep(self.poll_interval)

        try:
            response = self._client.get(
                f"/scans/{ref.scan_id}/export/{file_id}/download",
                headers={"X-ApiKeys": self._client.headers.get("X-ApiKeys", "")},
            )
        except httpx.HTTPError as exc:
            raise NessusError(f"Nessus report download failed: {exc}") from exc
        if response.status_code >= 400:
            raise NessusError(f"Nessus report download returned HTTP {response.status_code}")
        if not response.content:
            raise NessusError("Nessus report download was empty")
        return response.content
