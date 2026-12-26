"""Binary sensors: "Problems", on if any health check is not fine, and one per check."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import NodusDNSConfigEntry, NodusDNSCoordinator, is_problem
from .entity import NodusDNSEntity

# Checks with a translated name; a new one takes the name given by nodusDNS.
CHECKS = frozenset(
    {
        "backup",
        "cert",
        "crowdsec",
        "ddns",
        "disk",
        "dnsdist",
        "doh-panel",
        "forwarder",
        "internet",
        "lists",
        "query-log",
        "quic",
        "recursor",
        "stats",
    }
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: NodusDNSConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    async_add_entities([NodusDNSHealth(coordinator, "health")])

    known: set[str] = set()

    @callback
    def add_checks() -> None:
        checks = coordinator.data.checks
        if not checks:
            return
        # nodusDNS names the query log only when it has a problem
        checks.setdefault("query-log", {"name": "Query log"})
        new = [cid for cid in checks if cid not in known]
        known.update(new)
        if new:
            async_add_entities(
                NodusDNSCheck(coordinator, cid, str(checks[cid].get("name") or cid)) for cid in new
            )

    add_checks()
    entry.async_on_unload(coordinator.async_add_listener(add_checks))


def _level(check: dict[str, Any]) -> str:
    if not is_problem(check):
        return "ok"
    return "warning" if check.get("warn") else "failure"


class NodusDNSHealth(NodusDNSEntity, BinarySensorEntity):
    _attr_translation_key = "health"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    @property
    def is_on(self) -> bool:
        data = self.coordinator.data
        return not data.status.get("ok", False) or bool(data.problems)

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        data = self.coordinator.data
        level = "ok"
        if not data.status.get("ok", False):
            level = "failure"
        elif data.problems:
            level = "warning"
        return {
            "level": level,
            "failed": [f"{c.get('name')}: {c.get('detail')}".rstrip(": ") for c in data.problems],
            "lists_updating": bool(data.status.get("updating")),
        }


class NodusDNSCheck(NodusDNSEntity, BinarySensorEntity):
    """One health check: on = to look at."""

    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    # The detail changes at every read ("updated 3 minutes ago"): not in the history.
    _unrecorded_attributes = frozenset({"detail"})

    def __init__(self, coordinator: NodusDNSCoordinator, check_id: str, name: str) -> None:
        super().__init__(coordinator, f"check_{check_id}")
        self._cid = check_id
        if check_id in CHECKS:
            self._attr_translation_key = "check_" + check_id.replace("-", "_")
        else:
            self._attr_name = name

    @property
    def _check(self) -> dict[str, Any]:
        # not in the answer = fine and nothing to say
        return self.coordinator.data.checks.get(self._cid, {"ok": True})

    @property
    def is_on(self) -> bool | None:
        # just restarted: nothing has been checked yet
        return is_problem(self._check) if self.coordinator.data.checks else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"level": _level(self._check), "detail": self._check.get("detail", "")}
