"""Import the plugin through its entry point, as Control Tower does, and build every registered monitor from its
defaults. Exits non-zero if the plugin fails to import, registers nothing, or has a monitor that cannot be built."""

import sys

from control_tower.monitors import Monitor
from control_tower.monitors.registry import monitors

PACKAGE = "services"

found = sorted(monitors.keys(PACKAGE))
for key in found:
    Monitor(monitor=key)
print(*(f"ok {key}" for key in found), sep="\n")
sys.exit(0 if found else f"{PACKAGE} registered nothing")
