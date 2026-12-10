"""Worker subprocess for the multi-volume sparse performance test.

Protocol (binary frames on stdout, commands on stdin):

  frame  := <B Q> (type, payload length) payload
  types  := READY=1 OPENED=2 OPEN_ERROR=3 SEGMENT=4 END_READ=5 DONE=6
            CORRUPT_RESULT=7

The worker opens the corrupted set first (expected to fail), reports
the outcome, then waits for a one-byte go-ahead before opening the
good set, so the parent can take an RSS baseline right before the
open.  It then answers read commands (<Q I> offset/length pairs, offset
2**64-1 terminates) and finally reports its own ru_maxrss in DONE.
"""

import json
import os
import struct
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.append(os.path.join(_ROOT, 'tests', 'stubs'))

import bincopy

READY = 1
OPENED = 2
OPEN_ERROR = 3
SEGMENT = 4
END_READ = 5
DONE = 6
CORRUPT_RESULT = 7

TERMINATOR = 2**64 - 1


def write_frame(frame_type, payload=b''):
    os.write(1, struct.pack('<BQ', frame_type, len(payload)) + payload)


def read_exact(size):
    chunks = []

    while size > 0:
        chunk = os.read(0, size)
        if not chunk:
            raise EOFError('unexpected end of commands')
        chunks.append(chunk)
        size -= len(chunk)

    return b''.join(chunks)


def own_rss_kb():
    """Instantaneous VmRSS of this process (not the inherited
    high-water mark)."""

    with open('/proc/self/status', 'rb') as fin:
        for line in fin:
            if line.startswith(b'VmRSS:'):
                return int(line.split()[1])

    return 0


def main():
    with open(sys.argv[1], 'rb') as fin:
        config = json.load(fin)

    # A volume corrupted at its end must already fail at open.
    try:
        bincopy.SparseImageSet(config['corrupt'])
        write_frame(CORRUPT_RESULT, b'NO_ERROR')
        return 2
    except bincopy.SparseError as error:
        write_frame(CORRUPT_RESULT,
                    f'{type(error).__name__}: {error}'.encode())

    write_frame(READY)

    # Wait for the parent's go-ahead (it takes the RSS baseline first).
    read_exact(1)

    try:
        view = bincopy.SparseImageSet(config['good'])
    except bincopy.SparseError as error:
        write_frame(OPEN_ERROR,
                    f'{type(error).__name__}: {error}'.encode())
        return 2

    write_frame(OPENED, struct.pack('<QQ', view.logical_size,
                                    view.block_size))

    peak_rss_kb = own_rss_kb()

    while True:
        offset, length = struct.unpack('<QI', read_exact(12))

        if offset == TERMINATOR:
            break

        for segment in view.read(offset, length):
            if segment.data is None:
                write_frame(SEGMENT,
                            struct.pack('<QQB', segment.offset,
                                        segment.length, 0))
            else:
                write_frame(SEGMENT,
                            struct.pack('<QQB', segment.offset,
                                        segment.length, 1) + segment.data)

        write_frame(END_READ)
        peak_rss_kb = max(peak_rss_kb, own_rss_kb())

    write_frame(DONE, str(peak_rss_kb).encode())

    return 0


if __name__ == '__main__':
    sys.exit(main())
