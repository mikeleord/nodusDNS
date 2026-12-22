"""Switches: "Blocking" (off = pause) and one for each service.

They exist only with a full token. The service switches are created
disabled: turn on in Home Assistant the ones you need.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import CONF_PAUSE_MINUTES, DEFAULT_PAUSE_MINUTES
from .coordinator import NodusDNSConfigEntry, NodusDNSCoordinator
from .entity import NodusDNSEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NodusDNSConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    if not coordinator.token.full:
        return
    async_add_entities([NodusDNSProtection(coordinator, "protection")])

    known: set[str] = set()

    @callback
    def add_services() -> None:
        new = [sid for sid in coordinator.data.services if sid not in known]
        known.update(new)
        if new:
            async_add_entities(NodusDNSService(coordinator, sid) for sid in new)

    add_services()
    entry.async_on_unload(coordinator.async_add_listener(add_services))


class NodusDNSProtection(NodusDNSEntity, SwitchEntity):
    """On = blocking active. Turning it off pauses for N minutes."""

    _attr_translation_key = "protection"

    @property
    def is_on(self) -> bool:
        return not (self.coordinator.data.status.get("pause") or {}).get("paused", False)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"paused_until": (self.coordinator.data.status.get("pause") or {}).get("until")}

    async def async_turn_off(self, **kwargs: Any) -> None:
        minutes = self.coordinator.config_entry.options.get(
            CONF_PAUSE_MINUTES, DEFAULT_PAUSE_MINUTES
        )
        await self.coordinator.command(self.coordinator.client.pause(int(minutes)))

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.coordinator.command(self.coordinator.client.resume())


class NodusDNSService(NodusDNSEntity, SwitchEntity):
    """On = service blocked on the whole network."""

    _attr_translation_key = "service"
    _attr_entity_registry_enabled_default = False

    def __init__(self, coordinator: NodusDNSCoordinator, service_id: str) -> None:
        super().__init__(coordinator, f"service_{service_id}")
        self._sid = service_id
        svc = coordinator.data.services[service_id]
        self._attr_translation_placeholders = {"service": str(svc.get("name") or service_id)}

    @property
    def available(self) -> bool:
        return super().available and self._sid in self.coordinator.data.services

    @property
    def is_on(self) -> bool | None:
        svc = self.coordinator.data.services.get(self._sid)
        return None if svc is None else bool(svc.get("blocked"))

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.coordinator.command(self.coordinator.client.set_service(self._sid, True))

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.coordinator.command(self.coordinator.client.set_service(self._sid, False))
