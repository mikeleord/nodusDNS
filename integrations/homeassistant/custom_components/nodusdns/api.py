"""Minimal client for the nodusDNS REST API /api/v1."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

import aiohttp
from yarl import URL

from .const import REQUEST_TIMEOUT


class NodusDNSError(Exception):
    """Generic error: nodusDNS unreachable or unexpected answer."""


class NodusDNSAuthError(NodusDNSError):
    """Token missing, wrong or revoked (401)."""


class NodusDNSReadOnlyError(NodusDNSError):
    """The token is read-only (403)."""


class NodusDNSNotFoundError(NodusDNSError):
    """The address does not exist (404)."""


@dataclass(frozen=True, slots=True)
class TokenInfo:
    """What the token in use can do."""

    name: str
    full: bool


class NodusDNSClient:
    """Talks to the nodusDNS panel using an API token."""

    def __init__(
        self, session: aiohttp.ClientSession, url: str, token: str, verify_ssl: bool
    ) -> None:
        self._session = session
        self._base = URL(url.rstrip("/"))
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        # False turns off certificate verification (e.g. temporary certificate).
        self._ssl: bool | None = None if verify_ssl else False

    async def _request(
        self, method: str, path: str, *, json: dict[str, Any] | None = None
    ) -> Any:
        url = self._base.with_path(self._base.path.rstrip("/") + "/api/v1/" + path)
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT.total_seconds()):
                async with self._session.request(
                    method,
                    url,
                    headers=self._headers,
                    json=json,
                    ssl=self._ssl,
                    allow_redirects=False,
                ) as resp:
                    if resp.status == 401:
                        raise NodusDNSAuthError("invalid token")
                    if resp.status == 403:
                        raise NodusDNSReadOnlyError("read-only token")
                    if resp.status == 404:
                        raise NodusDNSNotFoundError(f"{path}: not found")
                    if resp.status == 204:
                        return None
                    if resp.status >= 300:
                        text = (await resp.text())[:200]
                        raise NodusDNSError(f"HTTP {resp.status}: {text}")
                    return await resp.json(content_type=None)
        except (TimeoutError, aiohttp.ClientError, ValueError) as err:
            raise NodusDNSError(str(err) or type(err).__name__) from err

    async def token(self) -> TokenInfo:
        """Name and type of the token (GET /api/v1/token)."""
        data = await self._request("GET", "token")
        return TokenInfo(name=str(data.get("name", "")), full=bool(data.get("full")))

    async def status(self) -> dict[str, Any]:
        return await self._request("GET", "status")

    async def stats(self) -> dict[str, Any]:
        return await self._request("GET", "stats")

    async def services(self) -> list[dict[str, Any]]:
        data = await self._request("GET", "services")
        return list(data.get("services") or [])

    async def lists(self) -> dict[str, Any]:
        return await self._request("GET", "lists")

    async def pause(self, minutes: int) -> dict[str, Any]:
        return await self._request("POST", "pause", json={"minutes": minutes})

    async def resume(self) -> dict[str, Any]:
        return await self._request("DELETE", "pause")

    async def set_service(self, service_id: str, blocked: bool) -> dict[str, Any]:
        return await self._request(
            "PUT", f"services/{service_id}", json={"blocked": blocked}
        )

    async def refresh_lists(self) -> None:
        await self._request("POST", "lists/refresh")
