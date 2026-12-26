"""Tests of the integration against a fake nodusDNS (aioclient_mock)."""

from datetime import timedelta
from http import HTTPStatus

import pytest
from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.nodusdns.const import CONF_SERVICES, DOMAIN

URL = "https://dns.test"
API = URL + "/api/v1/"

STATUS = {
    "version": "v0.1.0-beta.1-10",
    "ok": True,
    "pause": {"paused": False, "until": None},
    "domains": 123456,
    "updating": False,
    "checks": [
        {"id": "dnsdist", "name": "dnsdist", "ok": True, "warn": False, "detail": "answers in 1 ms"},
        {"id": "new-check", "name": "Something new", "ok": True, "warn": False, "detail": "fine"},
    ],
    "cert_expires": "2100-01-01T00:00:00Z",
    "disk_free": 5_000_000_000,
}
BACKUP = {"id": "backup", "name": "Backups", "ok": False, "warn": True, "detail": "no backup on the server"}
STATS = {
    "since": "2026-12-15T10:00:00Z",
    "total": 900,
    "blocked": 100,
    "blocked_pct": 10.0,
    "all": 1000,
    "top_domains": [{"name": "a.example", "count": 5}],
    "top_blocked": [{"name": "ads.example", "count": 9}],
    "by_type": [{"name": "A", "count": 700}],
    "series": [{"total": 300, "blocked": 30}, {"total": 100, "blocked": 70}],
}
SERVICES = {
    "services": [
        {"id": "tiktok", "name": "TikTok", "group": "social", "blocked": False},
        {"id": "9gag", "name": "9GAG", "group": "social", "blocked": True},
    ]
}
LISTS = {
    "updated": "2026-12-15T09:00:00Z",
    "updating": False,
    "lists": [
        {"name": "Good", "enabled": True, "domains": 10},
        {"name": "Broken", "enabled": True, "domains": 0, "error": "HTTP 404"},
        {"name": "Off", "enabled": False, "domains": 0, "error": "HTTP 404"},
    ],
}


def mock_api(aioclient_mock, full=True, token_status=HTTPStatus.OK, status=STATUS):
    aioclient_mock.get(API + "token", status=token_status, json={"name": "ha", "full": full})
    aioclient_mock.get(API + "status", json=status)
    aioclient_mock.get(API + "stats", json=STATS)
    aioclient_mock.get(API + "services", json=SERVICES)
    aioclient_mock.get(API + "lists", json=LISTS)


async def setup_entry(hass: HomeAssistant, options=None) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="nodusDNS dns.test",
        unique_id=URL,
        data={CONF_URL: URL, CONF_TOKEN: "nd_x", CONF_VERIFY_SSL: True},
        options=options or {},
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def test_flow_ok(hass, aioclient_mock):
    mock_api(aioclient_mock)
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    assert r["type"] is FlowResultType.FORM
    r = await hass.config_entries.flow.async_configure(
        r["flow_id"], {CONF_URL: "dns.test/", CONF_TOKEN: " nd_x ", CONF_VERIFY_SSL: True}
    )
    assert r["type"] is FlowResultType.CREATE_ENTRY
    assert r["data"][CONF_URL] == URL
    assert r["data"][CONF_TOKEN] == "nd_x"
    assert r["title"] == "nodusDNS dns.test"


async def test_flow_bad_token(hass, aioclient_mock):
    mock_api(aioclient_mock, token_status=HTTPStatus.UNAUTHORIZED)
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    r = await hass.config_entries.flow.async_configure(
        r["flow_id"], {CONF_URL: URL, CONF_TOKEN: "nd_no", CONF_VERIFY_SSL: True}
    )
    assert r["type"] is FlowResultType.FORM
    assert r["errors"] == {"base": "invalid_auth"}


async def test_flow_bad_url(hass, aioclient_mock):
    r = await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})
    r = await hass.config_entries.flow.async_configure(
        r["flow_id"], {CONF_URL: "ftp://x", CONF_TOKEN: "nd_x", CONF_VERIFY_SSL: True}
    )
    assert r["errors"] == {CONF_URL: "invalid_url"}


async def test_entities_full(hass, aioclient_mock):
    mock_api(aioclient_mock)
    entry = await setup_entry(hass)
    assert entry.state is ConfigEntryState.LOADED

    assert hass.states.get("sensor.nodusdns_dns_test_queries").state == "1000"
    assert hass.states.get("sensor.nodusdns_dns_test_blocked_queries").state == "100"
    assert hass.states.get("sensor.nodusdns_dns_test_blocked_share").state == "10.0"
    assert hass.states.get("binary_sensor.nodusdns_dns_test_problems").state == "off"
    assert hass.states.get("switch.nodusdns_dns_test_blocking").state == "on"
    assert hass.states.get("button.nodusdns_dns_test_reload_blocklists") is not None

    # no service chosen, no switch
    reg = er.async_get(hass)
    assert reg.async_get("switch.nodusdns_dns_test_block_tiktok") is None

    # turning "Blocking" off = 30-minute pause (default value)
    aioclient_mock.post(API + "pause", json={"paused": True, "until": "2026-12-15T21:00:00Z"})
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": "switch.nodusdns_dns_test_blocking"}, blocking=True
    )
    calls = [c for c in aioclient_mock.mock_calls if str(c[1]).endswith("/pause")]
    assert calls and calls[-1][0] == "POST" and calls[-1][2] == {"minutes": 30}
    assert calls[-1][3]["Authorization"] == "Bearer nd_x"

    # action nodusdns.pause
    await hass.services.async_call(
        DOMAIN, "pause", {"config_entry_id": entry.entry_id, "minutes": "5"}, blocking=True
    )
    calls = [c for c in aioclient_mock.mock_calls if str(c[1]).endswith("/pause")]
    assert calls[-1][2] == {"minutes": 5}

    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_entities_read_only(hass, aioclient_mock):
    mock_api(aioclient_mock, full=False)
    await setup_entry(hass)
    assert hass.states.get("sensor.nodusdns_dns_test_queries").state == "1000"
    assert hass.states.get("switch.nodusdns_dns_test_blocking") is None
    assert hass.states.get("button.nodusdns_dns_test_reload_blocklists") is None
    # the sensors are the same as with a full token
    assert hass.states.get("sensor.nodusdns_dns_test_blocked_services").state == "1"


async def test_auth_failed_starts_reauth(hass, aioclient_mock):
    mock_api(aioclient_mock, token_status=HTTPStatus.UNAUTHORIZED)
    entry = await setup_entry(hass)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress()
    assert any(f["context"]["source"] == "reauth" for f in flows)


async def test_sensors(hass, aioclient_mock):
    mock_api(aioclient_mock, full=False)
    await setup_entry(hass)

    def state(name):
        return hass.states.get("sensor.nodusdns_dns_test_" + name)

    assert state("queries_last_24_hours").state == "400"
    assert state("blocked_queries_last_24_hours").state == "100"
    assert state("blocked_share_last_24_hours").state == "25.0"
    assert state("open_problems").state == "0"
    assert state("blocklists_updated").state == "2026-12-15T09:00:00+00:00"
    assert state("blocklists_with_errors").state == "1"
    assert state("blocklists_with_errors").attributes["lists"] == ["Broken"]
    assert state("blocked_services").attributes["services"] == ["9GAG"]
    assert float(state("free_disk_space").state) == 5.0
    assert int(state("certificate_expires_in").state) > 20000
    assert state("queries").attributes["types"] == [{"name": "A", "count": 700}]

    # the names of the sites only for those who ask
    reg = er.async_get(hass)
    for name in ("most_requested_domain", "most_blocked_domain"):
        e = reg.async_get("sensor.nodusdns_dns_test_" + name)
        assert e.disabled_by is er.RegistryEntryDisabler.INTEGRATION


@pytest.mark.parametrize(
    ("checks", "ok", "state", "level", "count"),
    [
        ([], True, "off", "ok", "0"),
        ([BACKUP], True, "on", "warning", "1"),
        ([{**BACKUP, "warn": False}], False, "on", "failure", "1"),
        # just restarted: not a problem yet
        ([{**BACKUP, "detail": "starting: not answering"}], True, "off", "ok", "0"),
    ],
)
async def test_problems(hass, aioclient_mock, checks, ok, state, level, count):
    mock_api(aioclient_mock, status={**STATUS, "ok": ok, "checks": STATUS["checks"] + checks})
    await setup_entry(hass)
    problems = hass.states.get("binary_sensor.nodusdns_dns_test_problems")
    assert problems.state == state
    assert problems.attributes["level"] == level
    assert hass.states.get("sensor.nodusdns_dns_test_open_problems").state == count
    if checks:
        backup = hass.states.get("binary_sensor.nodusdns_dns_test_backups")
        assert backup.state == state
        assert backup.attributes["level"] == level
        assert backup.attributes["detail"] == checks[0]["detail"]
    assert hass.states.get("binary_sensor.nodusdns_dns_test_dns_for_the_devices_dnsdist").state == "off"
    assert hass.states.get("binary_sensor.nodusdns_dns_test_something_new").state == "off"
    # never in the answer when it is fine
    assert hass.states.get("binary_sensor.nodusdns_dns_test_query_log").state == "off"


async def test_older_nodusdns(hass, aioclient_mock):
    """Without the fields added in v0.1.0-beta.3."""
    old = {k: v for k, v in STATUS.items() if k not in ("cert_expires", "disk_free")}
    old["checks"] = [{k: v for k, v in BACKUP.items() if k != "warn"}]
    mock_api(aioclient_mock, status=old)
    await setup_entry(hass)
    assert hass.states.get("sensor.nodusdns_dns_test_free_disk_space") is None
    assert hass.states.get("sensor.nodusdns_dns_test_certificate_expires_in") is None
    assert hass.states.get("binary_sensor.nodusdns_dns_test_problems").state == "on"


async def test_slow_reads(hass, aioclient_mock):
    """Lists and services every 5 minutes; services always if they are switches."""
    mock_api(aioclient_mock)
    entry = await setup_entry(hass)

    def count(path):
        return sum(str(c[1]).endswith(path) for c in aioclient_mock.mock_calls)

    assert (count("/status"), count("/services"), count("/lists")) == (1, 1, 1)
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=31))
    await hass.async_block_till_done(wait_background_tasks=True)
    assert (count("/status"), count("/services"), count("/lists")) == (2, 1, 1)

    hass.config_entries.async_update_entry(entry, options={CONF_SERVICES: ["tiktok"]})
    await hass.async_block_till_done()
    before = count("/services"), count("/lists")
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=62))
    await hass.async_block_till_done(wait_background_tasks=True)
    assert (count("/services"), count("/lists")) == (before[0] + 1, before[1])


async def test_services_from_1_0_0(hass, aioclient_mock):
    """The switches turned on by hand stay, the hidden ones go away."""
    mock_api(aioclient_mock)
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="nodusDNS dns.test",
        unique_id=URL,
        data={CONF_URL: URL, CONF_TOKEN: "nd_x", CONF_VERIFY_SSL: True},
    )
    entry.add_to_hass(hass)
    reg = er.async_get(hass)
    kept = reg.async_get_or_create(
        "switch", DOMAIN, f"{entry.entry_id}_service_9gag", config_entry=entry,
        suggested_object_id="my_9gag",
    )
    reg.async_get_or_create(
        "switch", DOMAIN, f"{entry.entry_id}_service_tiktok", config_entry=entry,
        suggested_object_id="tiktok", disabled_by=er.RegistryEntryDisabler.INTEGRATION,
    )
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.options[CONF_SERVICES] == ["9gag"]
    assert hass.states.get(kept.entity_id).state == "on"
    assert reg.async_get("switch.tiktok") is None

    # chosen in the options: now it is there, and turned on
    r = await hass.config_entries.options.async_init(entry.entry_id)
    assert CONF_SERVICES in r["data_schema"].schema
    r = await hass.config_entries.options.async_configure(
        r["flow_id"], {"scan_interval": 60, "pause_minutes": "5", CONF_SERVICES: ["tiktok"]}
    )
    await hass.async_block_till_done()
    assert r["type"] is FlowResultType.CREATE_ENTRY
    tiktok = reg.async_get_entity_id("switch", DOMAIN, f"{entry.entry_id}_service_tiktok")
    assert hass.states.get(tiktok).state == "off"
    assert reg.async_get(kept.entity_id) is None

    aioclient_mock.put(API + "services/tiktok", json={})
    await hass.services.async_call("switch", "turn_on", {"entity_id": tiktok}, blocking=True)
    assert [c[2] for c in aioclient_mock.mock_calls if c[0] == "PUT"] == [{"blocked": True}]


async def test_options_read_only(hass, aioclient_mock):
    """With a read-only token the services are not asked, and the choice stays."""
    mock_api(aioclient_mock, full=False)
    entry = await setup_entry(hass, {CONF_SERVICES: ["tiktok"]})
    r = await hass.config_entries.options.async_init(entry.entry_id)
    assert CONF_SERVICES not in r["data_schema"].schema
    await hass.config_entries.options.async_configure(
        r["flow_id"], {"scan_interval": 60, "pause_minutes": "5"}
    )
    assert entry.options == {"scan_interval": 60, "pause_minutes": 5, CONF_SERVICES: ["tiktok"]}
