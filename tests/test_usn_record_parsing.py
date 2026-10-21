from collections import Counter
import struct

from agent.collectors.usn_monitor import _parse_records, USN_REASON_FILE_DELETE


def test_v2_and_v3_deletes_use_record_timestamp():
    filetime = 116_444_736_000_000_000 + 1_700_000_000 * 10_000_000
    data = bytearray(8 + 60 + 76)
    struct.pack_into("<IH", data, 8, 60, 2)
    struct.pack_into("<qI", data, 8 + 32, filetime, USN_REASON_FILE_DELETE)
    struct.pack_into("<IH", data, 68, 76, 3)
    struct.pack_into("<qI", data, 68 + 48, filetime, USN_REASON_FILE_DELETE)
    counts = Counter()
    assert _parse_records(data, counts) == 2
    assert counts == {"2023-11-14": 2}
