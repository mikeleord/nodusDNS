"""Collects status, statistics and services from nodusDNS at regular intervals."""

from __future__ import annotations

from collections.abc import Awaitable
from dataclasses import dataclass, field
from datetime import timedelta
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import (
    TokenInfo,
    NodusDNSAuthError,
    NodusDNSClient,
    NodusDNSError,
    NodusDNSReadOnlyError,
)
from .const import CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL, DOMAIN

_LOGGER = logging.getLogger(__name__)

type NodusDNSConfigEntry = ConfigEntry[NodusDNSCoordinator]


@dataclass(slots=True)
class NodusDNSData:
    """Last read from the API."""

    status: dict[str, Any]
    stats: dict[str, Any]
    services: dict[str, dict[str, Any]] = field(default_factory=dict)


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

    async def _async_update_data(self) -> NodusDNSData:
        try:
            status = await self.client.status()
            stats = await self.client.stats()
            services: dict[str, dict[str, Any]] = {}
            if self.token.full:
                services = {s["id"]: s for s in await self.client.services() if "id" in s}
        except NodusDNSAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except NodusDNSError as err:
            raise UpdateFailed(f"nodusDNS does not answer: {err}") from err
        return NodusDNSData(status=status, stats=stats, services=services)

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
        await self.async_request_refresh()
