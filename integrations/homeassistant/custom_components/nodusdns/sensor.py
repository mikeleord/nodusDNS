"""Sensors: queries, blocked, percentage, domains on lists, pause, version."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.util import dt as dt_util

from .const import TOP_ATTRIBUTES
from .coordinator import NodusDNSConfigEntry, NodusDNSData
from .entity import NodusDNSEntity


def _time(value: Any) -> datetime | None:
    return dt_util.parse_datetime(value) if isinstance(value, str) else None


def _top(items: Any) -> list[dict[str, Any]]:
    return [
        {"name": i.get("name"), "count": i.get("count")}
        for i in (items or [])[:TOP_ATTRIBUTES]
        if isinstance(i, dict)
    ]


@dataclass(frozen=True, kw_only=True)
class NodusDNSSensorDescription(SensorEntityDescription):
    value: Callable[[NodusDNSData], Any]
    attrs: Callable[[NodusDNSData], dict[str, Any]] | None = None


SENSORS: tuple[NodusDNSSensorDescription, ...] = (
    NodusDNSSensorDescription(
        key="queries",
        translation_key="queries",
        state_class=SensorStateClass.TOTAL_INCREASING,
        value=lambda d: d.stats.get("all"),
        attrs=lambda d: {
            "since": d.stats.get("since"),
            "top_domains": _top(d.stats.get("top_domains")),
        },
    ),
    NodusDNSSensorDescription(
        key="blocked",
        translation_key="blocked",
        state_class=SensorStateClass.TOTAL_INCREASING,
        value=lambda d: d.stats.get("blocked"),
        attrs=lambda d: {"top_blocked": _top(d.stats.get("top_blocked"))},
    ),
    NodusDNSSensorDescription(
        key="blocked_pct",
        translation_key="blocked_pct",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value=lambda d: d.stats.get("blocked_pct"),
    ),
    NodusDNSSensorDescription(
        key="blocklist_domains",
        translation_key="blocklist_domains",
        state_class=SensorStateClass.MEASUREMENT,
        value=lambda d: d.status.get("domains"),
    ),
    NodusDNSSensorDescription(
        key="paused_until",
        translation_key="paused_until",
        device_class=SensorDeviceClass.TIMESTAMP,
        value=lambda d: _time((d.status.get("pause") or {}).get("until")),
    ),
    NodusDNSSensorDescription(
        key="version",
        translation_key="version",
        entity_category=EntityCategory.DIAGNOSTIC,
        value=lambda d: d.status.get("version"),
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NodusDNSConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_entities(NodusDNSSensor(entry.runtime_data, d) for d in SENSORS)


class NodusDNSSensor(NodusDNSEntity, SensorEntity):
    entity_description: NodusDNSSensorDescription
    # The rankings change often: we do not keep them in the history.
    _unrecorded_attributes = frozenset({"top_domains", "top_blocked", "since"})

    def __init__(self, coordinator, description: NodusDNSSensorDescription) -> None:
        super().__init__(coordinator, description.key)
        self.entity_description = description

    @property
    def native_value(self) -> Any:
        return self.entity_description.value(self.coordinator.data)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        if self.entity_description.attrs is None:
            return None
        return self.entity_description.attrs(self.coordinator.data)
