"""Configuration from the UI: panel address and API token."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import voluptuous as vol
from yarl import URL

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigEntryState,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.selector import (
    NumberSelector,
    NumberSelectorConfig,
    NumberSelectorMode,
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from . import make_client
from .api import TokenInfo, NodusDNSAuthError, NodusDNSError
from .const import (
    CONF_PAUSE_MINUTES,
    CONF_SCAN_INTERVAL,
    CONF_SERVICES,
    DEFAULT_PAUSE_MINUTES,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    MAX_SCAN_INTERVAL,
    MIN_SCAN_INTERVAL,
    PAUSE_CHOICES,
)

PASSWORD = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _normalize_url(raw: str) -> str | None:
    """https://host[:port][/path], without a trailing /. None if not valid."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    try:
        url = URL(raw)
    except ValueError:
        return None
    if url.scheme not in ("http", "https") or not url.host or url.query_string:
        return None
    return str(url.with_fragment(None)).rstrip("/")


async def _validate(hass: HomeAssistant, data: dict[str, Any]) -> tuple[TokenInfo, str]:
    client = make_client(hass, data)
    token = await client.token()
    status = await client.status()
    return token, str(status.get("version", ""))


class NodusDNSConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            url = _normalize_url(user_input[CONF_URL])
            if url is None:
                errors[CONF_URL] = "invalid_url"
            else:
                data = {**user_input, CONF_URL: url, CONF_TOKEN: user_input[CONF_TOKEN].strip()}
                await self.async_set_unique_id(url.lower())
                self._abort_if_unique_id_configured()
                try:
                    await _validate(self.hass, data)
                except NodusDNSAuthError:
                    errors["base"] = "invalid_auth"
                except NodusDNSError:
                    errors["base"] = "cannot_connect"
                else:
                    host = URL(url).host or url
                    return self.async_create_entry(title=f"nodusDNS {host}", data=data)

        schema = vol.Schema(
            {
                vol.Required(CONF_URL): str,
                vol.Required(CONF_TOKEN): PASSWORD,
                vol.Required(CONF_VERIFY_SSL, default=True): bool,
            }
        )
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(schema, user_input),
            errors=errors,
        )

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        entry = self._get_reauth_entry()
        if user_input is not None:
            data = {**entry.data, CONF_TOKEN: user_input[CONF_TOKEN].strip()}
            try:
                await _validate(self.hass, data)
            except NodusDNSAuthError:
                errors["base"] = "invalid_auth"
            except NodusDNSError:
                errors["base"] = "cannot_connect"
            else:
                return self.async_update_reload_and_abort(entry, data=data)
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_TOKEN): PASSWORD}),
            description_placeholders={"url": entry.data[CONF_URL]},
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return NodusDNSOptionsFlow()


class NodusDNSOptionsFlow(OptionsFlow):
    """How often to read, how long the switch pause lasts, which services to have."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        opts = self.config_entry.options
        if user_input is not None:
            return self.async_create_entry(
                data={
                    **opts,
                    **user_input,
                    CONF_SCAN_INTERVAL: int(user_input[CONF_SCAN_INTERVAL]),
                    CONF_PAUSE_MINUTES: int(user_input[CONF_PAUSE_MINUTES]),
                }
            )
        schema = vol.Schema(
            {
                vol.Required(
                    CONF_SCAN_INTERVAL,
                    default=opts.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
                ): NumberSelector(
                    NumberSelectorConfig(
                        min=MIN_SCAN_INTERVAL,
                        max=MAX_SCAN_INTERVAL,
                        step=5,
                        unit_of_measurement="s",
                        mode=NumberSelectorMode.BOX,
                    )
                ),
                vol.Required(
                    CONF_PAUSE_MINUTES,
                    default=str(opts.get(CONF_PAUSE_MINUTES, DEFAULT_PAUSE_MINUTES)),
                ): SelectSelector(
                    SelectSelectorConfig(
                        options=[str(m) for m in PAUSE_CHOICES],
                        mode=SelectSelectorMode.LIST,
                        translation_key="pause_minutes",
                    )
                ),
            }
        )
        # the services only with a full token and nodusDNS connected
        entry = self.config_entry
        if entry.state is ConfigEntryState.LOADED and entry.runtime_data.token.full:
            services = entry.runtime_data.data.services
            names = {sid: str(s.get("name") or sid) for sid, s in services.items()}
            # one no longer in nodusDNS stays visible, so it can be removed
            names.update({sid: sid for sid in opts.get(CONF_SERVICES, []) if sid not in names})
            schema = schema.extend(
                {
                    vol.Optional(
                        CONF_SERVICES, default=list(opts.get(CONF_SERVICES, []))
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=[
                                SelectOptionDict(value=sid, label=name)
                                for sid, name in sorted(names.items(), key=lambda i: i[1].lower())
                            ],
                            multiple=True,
                            mode=SelectSelectorMode.DROPDOWN,
                        )
                    )
                }
            )
        return self.async_show_form(step_id="init", data_schema=schema)
