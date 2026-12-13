"""Backward-compatibility shim forwarding to `nexus_rules.sonar_db`."""

import backend  # noqa: F401
from nexus_rules.sonar_db import *  # noqa: F403
