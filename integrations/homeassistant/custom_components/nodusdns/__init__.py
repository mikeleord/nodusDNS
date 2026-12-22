"""Home Assistant integration for nodusDNS (REST API /api/v1)."""

from __future__ import annotations

import voluptuous as vol

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL, Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    ConfigEntryNotReady,
    ServiceValidationError,
)
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType

from .api import NodusDNSAuthError, NodusDNSClient, NodusDNSError
from .const import (
    ATTR_CONFIG_ENTRY,
    ATTR_MINUTES,
    DOMAIN,
    PAUSE_CHOICES,
    SERVICE_PAUSE,
    SERVICE_RESUME,
)
from .coordinator import NodusDNSConfigEntry, NodusDNSCoordinator

PLATFORMS = [Platform.BINARY_SENSOR, Platform.BUTTON, Platform.SENSOR, Platform.SWITCH]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

PAUSE_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_CONFIG_ENTRY): cv.string,
        vol.Required(ATTR_MINUTES): vol.All(vol.Coerce(int), vol.In(PAUSE_CHOICES)),
    }
)
RESUME_SCHEMA = vol.Schema({vol.Required(ATTR_CONFIG_ENTRY): cv.string})


def make_client(hass: HomeAssistant, data: dict) -> NodusDNSClient:
    verify = data.get(CONF_VERIFY_SSL, True)
    return NodusDNSClient(
        async_get_clientsession(hass, verify_ssl=verify),
        data[CONF_URL],
        data[CONF_TOKEN],
        verify,
    )


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """nodusdns.pause and nodusdns.resume actions, for automations."""

    def coordinator_for(call: ServiceCall) -> NodusDNSCoordinator:
        entry = hass.config_entries.async_get_entry(call.data[ATTR_CONFIG_ENTRY])
        if entry is None or entry.domain != DOMAIN:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="unknown_entry"
            )
        if entry.state is not ConfigEntryState.LOADED:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="not_loaded"
            )
        return entry.runtime_data

    async def pause(call: ServiceCall) -> None:
        c = coordinator_for(call)
        await c.command(c.client.pause(call.data[ATTR_MINUTES]))

    async def resume(call: ServiceCall) -> None:
        c = coordinator_for(call)
        await c.command(c.client.resume())

    hass.services.async_register(DOMAIN, SERVICE_PAUSE, pause, schema=PAUSE_SCHEMA)
    hass.services.async_register(DOMAIN, SERVICE_RESUME, resume, schema=RESUME_SCHEMA)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: NodusDNSConfigEntry) -> bool:
    client = make_client(hass, dict(entry.data))
    try:
        token = await client.token()
    except NodusDNSAuthError as err:
        raise ConfigEntryAuthFailed(str(err)) from err
    except NodusDNSError as err:
        raise ConfigEntryNotReady(str(err)) from err

    coordinator = NodusDNSCoordinator(hass, entry, client, token)
    await coordinator.async_config_entry_first_refresh()
    entry.runtime_data = coordinator

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    entry.async_on_unload(entry.add_update_listener(_reload))
    return True


async def _reload(hass: HomeAssistant, entry: NodusDNSConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: NodusDNSConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
