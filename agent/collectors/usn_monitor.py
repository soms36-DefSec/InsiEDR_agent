"""Bounded, per-volume NTFS journal deletion telemetry for the legacy agent."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import platform
import struct
from typing import Any, Mapping

try:
    import win32api
    import win32file
    import pywintypes
    _HAS_WIN32 = True
except ImportError:
    _HAS_WIN32 = False

from agent.collectors.base import BaseCollector, CollectorResult

log = logging.getLogger("usn_monitor")
FSCTL_QUERY_USN_JOURNAL = 0x000900E4
FSCTL_READ_USN_JOURNAL = 0x000900BB
USN_REASON_FILE_DELETE = 0x00000200
WINDOWS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
MAX_READS_PER_VOLUME = 256


def _fixed_ntfs_volumes() -> list[str]:
    mask = win32file.GetLogicalDrives()
    volumes = []
    for index in range(26):
        if not mask & (1 << index):
            continue
        root = f"{chr(65 + index)}:\\"
        if win32file.GetDriveType(root) != win32file.DRIVE_FIXED:
            continue
        if win32api.GetVolumeInformation(root)[4].upper() == "NTFS":
            volumes.append(root[:2])
    if not volumes:
        raise RuntimeError("No local fixed NTFS volume found")
    return volumes


def _parse_records(buffer: bytes, counts: Counter[str]) -> int:
    offset = 8
    records = 0
    while offset < len(buffer):
        if len(buffer) - offset < 60:
            raise ValueError("Truncated USN record")
        length, major = struct.unpack_from("<IH", buffer, offset)
        if length > len(buffer) - offset or major not in (2, 3):
            raise ValueError("Invalid or unsupported USN record")
        minimum, timestamp_offset = (60, 32) if major == 2 else (76, 48)
        if length < minimum:
            raise ValueError("Short USN record")
        filetime, reason = struct.unpack_from("<qI", buffer, offset + timestamp_offset)
        if reason & USN_REASON_FILE_DELETE:
            day = (WINDOWS_EPOCH + timedelta(microseconds=filetime // 10)).date().isoformat()
            counts[day] += 1
        records += 1
        offset += length
    return records


class USNJournalMonitorCollector(BaseCollector):
    name = "usn-monitor"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        program_data = os.environ.get("PROGRAMDATA")
        self.state_file = Path(program_data) / "InsiEDR" / "usn_bookmarks_python.json" if program_data else None

    def _read_volume(self, volume: str, prior: dict[str, int] | None) -> tuple[dict[str, int], bool, Counter[str], int]:
        handle = win32file.CreateFile(
            rf"\\.\{volume}", win32file.GENERIC_READ,
            win32file.FILE_SHARE_READ | win32file.FILE_SHARE_WRITE,
            None, win32file.OPEN_EXISTING, 0, None,
        )
        try:
            info = win32file.DeviceIoControl(handle, FSCTL_QUERY_USN_JOURNAL, None, 80)
            if len(info) < 32:
                raise ValueError("Short USN journal metadata")
            journal_id, _, end_usn, lowest_valid_usn = struct.unpack_from("<Qqqq", info)
            gap = prior is None or prior["journal_id"] != journal_id or not lowest_valid_usn <= prior["next_usn"] <= end_usn
            cursor = end_usn if gap else prior["next_usn"]
            counts: Counter[str] = Counter()
            records = 0
            for _ in range(MAX_READS_PER_VOLUME):
                if cursor >= end_usn:
                    break
                request = struct.pack("<qIIQQQ", cursor, 0xFFFFFFFF, 0, 0, 0, journal_id)
                data = win32file.DeviceIoControl(handle, FSCTL_READ_USN_JOURNAL, request, 65536)
                if len(data) < 8:
                    raise ValueError("Short USN read")
                next_usn = struct.unpack_from("<q", data)[0]
                if next_usn <= cursor:
                    raise ValueError("USN read made no progress")
                records += _parse_records(data, counts)
                cursor = next_usn
            if cursor < end_usn:
                raise ValueError("USN backlog exceeded bounded read")
            return {"journal_id": journal_id, "next_usn": cursor,
                    "last_collected_unix": int(datetime.now(timezone.utc).timestamp())}, gap, counts, records
        finally:
            win32file.CloseHandle(handle)

    def collect(self, context: Mapping[str, Any] | None = None) -> CollectorResult:
        if platform.system() != "Windows" or not _HAS_WIN32:
            return self.unsupported("USN monitor requires Windows and pywin32")
        prior: dict[str, dict[str, int]] = {}
        if self.state_file and self.state_file.exists():
            try:
                prior = json.loads(self.state_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                log.warning("USN bookmarks unreadable; collector will mark a gap")
        next_state = prior.copy()
        daily: Counter[str] = Counter()
        records = 0
        volumes: dict[str, dict[str, int | bool]] = {}
        errors: list[str] = []
        gap = False
        try:
            for volume in _fixed_ntfs_volumes():
                try:
                    bookmark, volume_gap, counts, volume_records = self._read_volume(volume, prior.get(volume))
                    records += volume_records
                    next_state[volume] = bookmark
                    volumes[volume] = {**bookmark, "journal_gap_detected": volume_gap,
                                       "journal_gap_since_unix": prior.get(volume, {}).get("last_collected_unix") if volume_gap else None}
                    daily.update(counts)
                    gap |= volume_gap
                except (OSError, ValueError, pywintypes.error) as exc:
                    errors.append(f"{volume}: {exc}")
                    gap = True
        except (OSError, ValueError, pywintypes.error) as exc:
            errors.append(str(exc))
            gap = True
        if self.state_file:
            try:
                self.state_file.parent.mkdir(parents=True, exist_ok=True)
                temp = self.state_file.with_suffix(".tmp")
                temp.write_text(json.dumps(next_state), encoding="utf-8")
                os.replace(temp, self.state_file)
            except OSError as exc:
                errors.append(f"Cannot persist USN bookmarks: {exc}")
                gap = True
        else:
            errors.append("PROGRAMDATA unavailable")
            gap = True
        if gap:
            daily.clear()
        return self.success({
            "usn_records_captured": records, "daily_file_deletes_utc": dict(daily), "volumes": volumes,
            "journal_gap_detected": gap, "errors": errors,
        }, quality="heuristic" if gap else "exact")


def collect() -> dict[str, Any]:
    return USNJournalMonitorCollector().collect().as_dict()
