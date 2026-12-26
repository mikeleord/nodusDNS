"""Sensors: queries, rankings, lists, problems, certificate, disk, version."""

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
from homeassistant.const import PERCENTAGE, EntityCategory, UnitOfInformation, UnitOfTime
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


def _day(data: NodusDNSData, key: str) -> int | None:
    """Total of the last 24 hours, which nodusDNS keeps after a restart."""
    series = data.stats.get("series")
    return sum(p.get(key, 0) for p in series) if series else None


def _day_pct(data: NodusDNSData) -> float | None:
    total, blocked = _day(data, "total"), _day(data, "blocked")
    if total is None or blocked is None:
        return None
    return blocked * 100 / total if total else 0.0


def _first(items: Any) -> str | None:
    top = _top(items)
    return top[0]["name"] if top else None


def _failed_lists(data: NodusDNSData) -> list[str]:
    return [
        str(i.get("name"))
        for i in data.lists.get("lists") or []
        if i.get("enabled") and i.get("error")
    ]


def _blocked_services(data: NodusDNSData) -> list[str]:
    return sorted(str(s.get("name")) for s in data.services.values() if s.get("blocked"))


def _cert_days(data: NodusDNSData) -> int | None:
    expires = _time(data.status.get("cert_expires"))
    return None if expires is None else (expires - dt_util.utcnow()).days


@dataclass(frozen=True, kw_only=True)
class NodusDNSSensorDescription(SensorEntityDescription):
    value: Callable[[NodusDNSData], Any]
    attrs: Callable[[NodusDNSData], dict[str, Any]] | None = None
    # field of /status it needs: missing in nodusDNS before v0.1.0-beta.3
    needs: str | None = None


SENSORS: tuple[NodusDNSSensorDescription, ...] = (
    NodusDNSSensorDescription(
        key="queries",
        translation_key="queries",
        state_class=SensorStateClass.TOTAL_INCREASING,
        value=lambda d: d.stats.get("all"),
        attrs=lambda d: {
            "since": d.stats.get("since"),
            "top_domains": _top(d.stats.get("top_domains")),
            "types": _top(d.stats.get("by_type")),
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
        key="queries_24h",
        translation_key="queries_24h",
        state_class=SensorStateClass.MEASUREMENT,
        value=lambda d: _day(d, "total"),
    ),
    NodusDNSSensorDescription(
        key="blocked_24h",
        translation_key="blocked_24h",
        state_class=SensorStateClass.MEASUREMENT,
        value=lambda d: _day(d, "blocked"),
    ),
    NodusDNSSensorDescription(
        key="blocked_pct_24h",
        translation_key="blocked_pct_24h",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value=_day_pct,
    ),
    # Disabled at first: turned on, Home Assistant keeps the names in its history.
    NodusDNSSensorDescription(
        key="top_domain",
        translation_key="top_domain",
        entity_registry_enabled_default=False,
        value=lambda d: _first(d.stats.get("top_domains")),
    ),
    NodusDNSSensorDescription(
        key="top_blocked_domain",
        translation_key="top_blocked_domain",
        entity_registry_enabled_default=False,
        value=lambda d: _first(d.stats.get("top_blocked")),
    ),
    NodusDNSSensorDescription(
        key="blocked_services",
        translation_key="blocked_services",
        state_class=SensorStateClass.MEASUREMENT,
        value=lambda d: len(_blocked_services(d)),
        attrs=lambda d: {"services": _blocked_services(d)},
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
        key="open_problems",
        translation_key="open_problems",
        state_class=SensorStateClass.MEASUREMENT,
        value=lambda d: len(d.problems),
    ),
    NodusDNSSensorDescription(
        key="lists_updated",
        translation_key="lists_updated",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        value=lambda d: _time(d.lists.get("updated")),
    ),
    NodusDNSSensorDescription(
        key="lists_failed",
        translation_key="lists_failed",
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        value=lambda d: len(_failed_lists(d)),
        attrs=lambda d: {"lists": _failed_lists(d)},
    ),
    NodusDNSSensorDescription(
        key="cert_days",
        translation_key="cert_days",
        device_class=SensorDeviceClass.DURATION,
        native_unit_of_measurement=UnitOfTime.DAYS,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        needs="cert_expires",
        value=_cert_days,
    ),
    NodusDNSSensorDescription(
        key="disk_free",
        translation_key="disk_free",
        device_class=SensorDeviceClass.DATA_SIZE,
        native_unit_of_measurement=UnitOfInformation.BYTES,
        suggested_unit_of_measurement=UnitOfInformation.GIGABYTES,
        suggested_display_precision=1,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        needs="disk_free",
        value=lambda d: d.status.get("disk_free"),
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
    status = entry.runtime_data.data.status
    async_add_entities(
        NodusDNSSensor(entry.runtime_data, d)
        for d in SENSORS
        if d.needs is None or d.needs in status
    )


class NodusDNSSensor(NodusDNSEntity, SensorEntity):
    entity_description: NodusDNSSensorDescription
    # The rankings change often: we do not keep them in the history.
    _unrecorded_attributes = frozenset({"top_domains", "top_blocked", "types", "since"})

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
