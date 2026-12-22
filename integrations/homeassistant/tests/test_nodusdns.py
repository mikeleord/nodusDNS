"""Tests of the integration against a fake nodusDNS (aioclient_mock)."""

from http import HTTPStatus

import pytest
from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.nodusdns.const import DOMAIN

URL = "https://dns.test"
API = URL + "/api/v1/"

STATUS = {
    "version": "v0.1.0-beta.1-10",
    "ok": True,
    "pause": {"paused": False, "until": None},
    "domains": 123456,
    "updating": False,
    "checks": [{"id": "dnsdist", "name": "dnsdist", "ok": True, "detail": ""}],
}
STATS = {
    "since": "2026-12-15T10:00:00Z",
    "total": 900,
    "blocked": 100,
    "blocked_pct": 10.0,
    "all": 1000,
    "top_domains": [{"name": "a.example", "count": 5}],
    "top_blocked": [{"name": "ads.example", "count": 9}],
    "series": [],
}
SERVICES = {"services": [{"id": "tiktok", "name": "TikTok", "group": "social", "blocked": False}]}


def mock_api(aioclient_mock, full=True, token_status=HTTPStatus.OK):
    aioclient_mock.get(API + "token", status=token_status, json={"name": "ha", "full": full})
    aioclient_mock.get(API + "status", json=STATUS)
    aioclient_mock.get(API + "stats", json=STATS)
    aioclient_mock.get(API + "services", json=SERVICES)


async def setup_entry(hass: HomeAssistant) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="nodusDNS dns.test",
        unique_id=URL,
        data={CONF_URL: URL, CONF_TOKEN: "nd_x", CONF_VERIFY_SSL: True},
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

    reg = er.async_get(hass)
    svc = reg.async_get("switch.nodusdns_dns_test_block_tiktok")
    assert svc is not None and svc.disabled_by is er.RegistryEntryDisabler.INTEGRATION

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
    assert not any(str(c[1]).endswith("/services") for c in aioclient_mock.mock_calls)


async def test_auth_failed_starts_reauth(hass, aioclient_mock):
    mock_api(aioclient_mock, token_status=HTTPStatus.UNAUTHORIZED)
    entry = await setup_entry(hass)
    assert entry.state is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress()
    assert any(f["context"]["source"] == "reauth" for f in flows)
