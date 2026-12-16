"""Copy the last JSON value of a decrypted payload to the clipboard."""
# src/utils/clipboard.py

import json
import os
import shutil
import subprocess


def extract_last_value(content: bytes) -> str:
    """Equivalent of: jq -r 'to_entries | .[-1].value', without a trailing newline."""
    try:
        data = json.loads(content.decode("utf-8-sig"))
    except ValueError:
        # "from None" keeps the decrypted content out of chained tracebacks
        raise ValueError("decrypted content is not valid UTF-8 JSON") from None

    if not isinstance(data, (dict, list)) or not data:
        raise ValueError("JSON must be a non-empty object or array")

    value = list(data.values())[-1] if isinstance(data, dict) else data[-1]

    if isinstance(value, str):
        # Same as the 'copy' alias: drop only one final newline
        return value.removesuffix("\n")
    return json.dumps(value, indent=2, ensure_ascii=False)


def copy_to_clipboard(text: str) -> None:
    """Send text to the system clipboard through stdin (never through argv)."""
    if os.getenv("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        command = ["wl-copy"]
    elif shutil.which("xclip"):
        command = ["xclip", "-selection", "clipboard"]
    else:
        raise RuntimeError("no clipboard tool found (install xclip or wl-clipboard)")

    # xclip stays in the background to serve the selection, so its output
    # must not be piped or this call would hang.
    try:
        subprocess.run(command, input=text.encode("utf-8"), check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeError(f"{command[0]} failed: {type(e).__name__}") from None


def copy_last_value(content: bytes) -> None:
    copy_to_clipboard(extract_last_value(content))
