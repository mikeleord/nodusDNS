"""Switches: "Blocking" (off = pause) and one for each service.

They exist only with a full token. The services to have as switches are
chosen in the options of the integration.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import CONF_PAUSE_MINUTES, CONF_SERVICES, DEFAULT_PAUSE_MINUTES
from .coordinator import NodusDNSConfigEntry, NodusDNSCoordinator
from .entity import NodusDNSEntity


def _chosen_services(hass: HomeAssistant, entry: NodusDNSConfigEntry) -> list[str]:
    """The services in the options; the switches of all the others are removed.

    Version 1.0.0 created one for each service, disabled: the first time the
    choice is made of the ones turned on by hand.
    """
    reg = er.async_get(hass)
    prefix = f"{entry.entry_id}_service_"
    old = {
        e.unique_id.removeprefix(prefix): e
        for e in er.async_entries_for_config_entry(reg, entry.entry_id)
        if e.domain == "switch" and e.unique_id.startswith(prefix)
    }
    if CONF_SERVICES not in entry.options:
        on = sorted(sid for sid, e in old.items() if e.disabled_by is None)
        hass.config_entries.async_update_entry(entry, options={**entry.options, CONF_SERVICES: on})
    chosen = list(entry.options[CONF_SERVICES])
    for sid, e in old.items():
        if sid not in chosen:
            # Home Assistant remembers removed entities: if chosen again it must be on
            if e.disabled_by is er.RegistryEntryDisabler.INTEGRATION:
                reg.async_update_entity(e.entity_id, disabled_by=None)
            reg.async_remove(e.entity_id)
    return chosen


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NodusDNSConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    if not coordinator.token.full:
        return
    async_add_entities([NodusDNSProtection(coordinator, "protection")])

    chosen = _chosen_services(hass, entry)
    known: set[str] = set()

    @callback
    def add_services() -> None:
        new = [sid for sid in chosen if sid in coordinator.data.services and sid not in known]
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
