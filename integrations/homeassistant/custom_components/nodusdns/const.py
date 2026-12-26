"""Constants of the nodusDNS integration."""

from datetime import timedelta
from typing import Final

DOMAIN: Final = "nodusdns"

CONF_PAUSE_MINUTES: Final = "pause_minutes"
CONF_SCAN_INTERVAL: Final = "scan_interval"
CONF_SERVICES: Final = "services"

# Durations accepted by POST /api/v1/pause.
PAUSE_CHOICES: Final = (5, 30, 60)
DEFAULT_PAUSE_MINUTES: Final = 30

DEFAULT_SCAN_INTERVAL: Final = 30  # seconds
MIN_SCAN_INTERVAL: Final = 10
MAX_SCAN_INTERVAL: Final = 3600

# Lists and services change rarely: they are read less often than the rest.
SLOW_INTERVAL: Final = timedelta(minutes=5)

TOP_ATTRIBUTES: Final = 10
REQUEST_TIMEOUT: Final = timedelta(seconds=15)

SERVICE_PAUSE: Final = "pause"
SERVICE_RESUME: Final = "resume"
ATTR_CONFIG_ENTRY: Final = "config_entry_id"
ATTR_MINUTES: Final = "minutes"
