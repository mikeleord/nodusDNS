"""Button "Download the lists again" (only with a full token)."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import NodusDNSConfigEntry
from .entity import NodusDNSEntity


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NodusDNSConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    if entry.runtime_data.token.full:
        async_add_entities([NodusDNSRefreshLists(entry.runtime_data, "refresh_lists")])


class NodusDNSRefreshLists(NodusDNSEntity, ButtonEntity):
    _attr_translation_key = "refresh_lists"
    _attr_entity_category = EntityCategory.CONFIG

    async def async_press(self) -> None:
        await self.coordinator.command(self.coordinator.client.refresh_lists())
