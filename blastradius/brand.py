"""The product name and texts that people see, read from ``brand.json``.

The website reads the same file at build time (``web/vite.config.ts``). Technical
names stay as they are: the package, commands, environment variables, the GitHub
check name, the report marker and the SARIF tool name. See docs/branding.md.
"""

import json
from pathlib import Path

BRAND: dict[str, str] = json.loads(Path(__file__).with_name("brand.json").read_text(encoding="utf-8"))
NAME = BRAND["name"]
