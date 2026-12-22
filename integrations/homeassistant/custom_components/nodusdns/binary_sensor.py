"""Binary sensor "Problems": on if a health check fails."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import NodusDNSConfigEntry
from .entity import NodusDNSEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NodusDNSConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_entities([NodusDNSHealth(entry.runtime_data, "health")])


class NodusDNSHealth(NodusDNSEntity, BinarySensorEntity):
    _attr_translation_key = "health"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    @property
    def is_on(self) -> bool:
        return not self.coordinator.data.status.get("ok", False)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        checks = self.coordinator.data.status.get("checks") or []
        return {
            "failed": [
                f"{c.get('name')}: {c.get('detail')}".rstrip(": ")
                for c in checks
                if not c.get("ok")
            ],
            "lists_updating": bool(self.coordinator.data.status.get("updating")),
        }
