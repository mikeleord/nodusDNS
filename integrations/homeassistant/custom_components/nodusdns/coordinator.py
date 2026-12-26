"""Collects status, statistics and services from nodusDNS at regular intervals."""

from __future__ import annotations

from collections.abc import Awaitable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .api import (
    TokenInfo,
    NodusDNSAuthError,
    NodusDNSClient,
    NodusDNSError,
    NodusDNSReadOnlyError,
)
from .const import (
    CONF_SCAN_INTERVAL,
    CONF_SERVICES,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    SLOW_INTERVAL,
)

_LOGGER = logging.getLogger(__name__)

type NodusDNSConfigEntry = ConfigEntry[NodusDNSCoordinator]


@dataclass(slots=True)
class NodusDNSData:
    """Last read from the API."""

    status: dict[str, Any]
    stats: dict[str, Any]
    services: dict[str, dict[str, Any]] = field(default_factory=dict)
    lists: dict[str, Any] = field(default_factory=dict)

    @property
    def checks(self) -> dict[str, dict[str, Any]]:
        """The health checks by ID. nodusDNS leaves out the ones with nothing to say."""
        return {c["id"]: c for c in self.status.get("checks") or [] if "id" in c}

    @property
    def problems(self) -> list[dict[str, Any]]:
        """The checks that are not fine, things only to check included."""
        return [c for c in self.checks.values() if is_problem(c)]


def is_problem(check: dict[str, Any]) -> bool:
    """In the first minutes after a restart a failure is only "starting: ..."."""
    return not check.get("ok") and not str(check.get("detail", "")).startswith("starting:")


class NodusDNSCoordinator(DataUpdateCoordinator[NodusDNSData]):
    """A single read for all the entities."""

    config_entry: NodusDNSConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        entry: NodusDNSConfigEntry,
        client: NodusDNSClient,
        token: TokenInfo,
    ) -> None:
        seconds = entry.options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(seconds=seconds),
        )
        self.client = client
        self.token = token
        self._slow_at: datetime | None = None  # last read of lists and services

    async def _async_update_data(self) -> NodusDNSData:
        try:
            status = await self.client.status()
            stats = await self.client.stats()
            services = self.data.services if self.data else {}
            lists = self.data.lists if self.data else {}
            now = dt_util.utcnow()
            slow = (
                self._slow_at is None
                or now - self._slow_at >= SLOW_INTERVAL
                or status.get("updating")
                or self.data.status.get("updating")
            )
            # the switches must follow at once what is changed in the panel
            if slow or (self.token.full and self.config_entry.options.get(CONF_SERVICES)):
                services = {s["id"]: s for s in await self.client.services() if "id" in s}
            if slow:
                lists = await self.client.lists()
                self._slow_at = now
        except NodusDNSAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except NodusDNSError as err:
            raise UpdateFailed(f"nodusDNS does not answer: {err}") from err
        return NodusDNSData(status=status, stats=stats, services=services, lists=lists)

    async def command(self, coro: Awaitable[Any]) -> None:
        """Runs a command (pause, service, lists) and then reads the status again."""
        try:
            await coro
        except NodusDNSReadOnlyError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="read_only"
            ) from err
        except NodusDNSError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="request_failed",
                translation_placeholders={"error": str(err)},
            ) from err
        self._slow_at = None
        await self.async_request_refresh()
