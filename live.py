"""Live monitoring: re-reads the newest lines of the watched log file."""
from collections import deque
from pathlib import Path

from detector import analyse
from parser import parse_log


def read_live(path, limit=2000, settings=None):
    file = Path(path)
    if not file.exists():
        return [], 0, 0
    with file.open(encoding="utf-8", errors="replace") as handle:
        text = "".join(deque(handle, maxlen=limit))
    events, skipped = parse_log(text)
    return analyse(events, settings), len(events), skipped
