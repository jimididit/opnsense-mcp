"""Clean admin-written text from the firewall before it is returned to a model."""

from __future__ import annotations

import re
from typing import Any

_TEXT_BAD = re.compile(r"[^A-Za-z0-9 .,:;_/()\[\]#@=+-]")


def clean_text(value: Any, max_len: int) -> str:
    """Letters, digits and basic punctuation only (anything else becomes '?'), cut to `max_len`."""
    return _TEXT_BAD.sub("?", str(value))[:max_len]
