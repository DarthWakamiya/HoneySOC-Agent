"""
monitor.py

Real-time ("tail -f" style) monitor for the Cowrie JSON log file.

Design notes:
- On startup, the monitor seeks to the END of the log file. It never
  reprocesses historical events -- only lines appended after the agent
  started are handled. This avoids spamming Discord with a backlog of
  old honeypot activity every time the agent restarts.
- The monitor tracks the file's inode so that log rotation (e.g. logrotate
  replacing cowrie.json with a fresh empty file) is detected and handled by
  reopening the file from the beginning, rather than silently going stale.
- Invalid JSON lines are skipped safely and logged at DEBUG level; they
  never crash the loop.
- Per-session command counts are tracked in memory so that
  parser.escalate_if_command_burst can upgrade severity to CRITICAL after
  repeated command execution, per the project spec.
"""

from __future__ import annotations

import json
import os
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable, Optional

from agent.logger import get_logger
from agent.parser import CowrieEvent, EventType, parse_event, escalate_if_command_burst

logger = get_logger(__name__)

# How long to sleep between polls when no new data is available.
_POLL_INTERVAL_SECONDS = 1.0

# Callback signature: invoked once per successfully parsed event.
EventHandler = Callable[[CowrieEvent], None]


class CowrieLogMonitor:
    """
    Tails a Cowrie JSON log file and dispatches parsed events to a handler.

    This class owns all file-handle and rotation-tracking state so that
    main.py only needs to construct it once and call run().
    """

    def __init__(self, log_path: Path, on_event: EventHandler) -> None:
        """
        Args:
            log_path: Path to the Cowrie JSON log file to monitor.
            on_event: Callback invoked with each successfully parsed
                CowrieEvent. Exceptions raised by this callback are caught
                and logged so one bad notification never stops monitoring.
        """
        self._log_path = log_path
        self._on_event = on_event
        self._file_handle: Optional[object] = None
        self._current_inode: Optional[int] = None
        # Tracks how many cowrie.command.input events have been seen per
        # session, to support the "multiple commands -> CRITICAL" rule.
        self._command_counts: defaultdict[str, int] = defaultdict(int)

    def _open_at_end(self) -> None:
        """Open the log file and seek to its current end (skip history)."""
        self._file_handle = open(self._log_path, "r", encoding="utf-8", errors="replace")
        self._file_handle.seek(0, os.SEEK_END)
        self._current_inode = os.fstat(self._file_handle.fileno()).st_ino
        logger.info("Opened Cowrie log '%s' at end of file (inode=%s).", self._log_path, self._current_inode)

    def _reopen_if_rotated(self) -> None:
        """
        Detect log rotation by comparing the on-disk inode to the one we
        currently have open, and transparently reopen from the start if
        the file was rotated/replaced.
        """
        try:
            disk_inode = os.stat(self._log_path).st_ino
        except FileNotFoundError:
            # File momentarily missing during rotation; try again next poll.
            return

        if disk_inode != self._current_inode:
            logger.info("Detected log rotation for '%s'; reopening.", self._log_path)
            if self._file_handle is not None:
                self._file_handle.close()
            self._file_handle = open(self._log_path, "r", encoding="utf-8", errors="replace")
            self._current_inode = disk_inode

    def _handle_line(self, line: str) -> None:
        """Parse a single raw log line and dispatch it, tolerating errors."""
        line = line.strip()
        if not line:
            return

        try:
            raw_event = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("Skipping invalid JSON line: %r", line)
            return

        event = parse_event(raw_event)
        if event is None:
            return

        if event.event_type is EventType.COMMAND_INPUT and event.session_id:
            self._command_counts[event.session_id] += 1
            event = escalate_if_command_burst(
                event, self._command_counts[event.session_id]
            )

        if event.event_type is EventType.SESSION_CLOSED and event.session_id:
            # Free memory for sessions that have ended.
            self._command_counts.pop(event.session_id, None)

        try:
            self._on_event(event)
        except Exception:
            # A failure to notify must never stop the monitor loop.
            logger.exception(
                "Event handler raised an exception while processing event '%s'.",
                event.raw_eventid,
            )

    def run(self) -> None:
        """
        Start monitoring the log file forever (blocking call).

        Intended to be called once from main.py. Runs until interrupted
        (e.g. Ctrl+C / SIGINT), at which point the caller should catch
        KeyboardInterrupt and shut down gracefully.
        """
        self._open_at_end()
        logger.info("HoneySOC monitor started. Watching for new Cowrie events...")

        while True:
            assert self._file_handle is not None
            line = self._file_handle.readline()

            if line:
                self._handle_line(line)
                continue

            # No new data right now: check for rotation, then wait briefly.
            self._reopen_if_rotated()
            time.sleep(_POLL_INTERVAL_SECONDS)

    def close(self) -> None:
        """Release the underlying file handle, if open."""
        if self._file_handle is not None:
            self._file_handle.close()
            self._file_handle = None
