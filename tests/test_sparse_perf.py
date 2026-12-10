"""Performance and memory test for the multi-volume sparse view.

Scenario (as required):

* 8 GiB partition, 4 KiB logical blocks.
* Two volumes, each with 96 MiB of RAW content, the rest FILL and
  DONT_CARE.
* The content spanning the 4 GiB mark is provided by both volumes with
  different record boundaries but identical bytes; holes and explicit
  zeros sit nearby.
* The set must pass open validation and serve repeated reads of windows
  up to 256 KiB, with the peak process-tree RSS delta from before open
  to after the last read within 32 MiB.
* A volume corrupted at its end must fail at open; afterwards the same
  process must still open and read the valid set.

Volume generation and result verification happen in this parent
process; only the worker (open + reads) is measured.
"""

import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.append(os.path.join(_ROOT, 'tests', 'stubs'))

import bincopy

try:
    from tests import sparsegen
except ImportError:
    import sparsegen

KiB = 1024
MiB = 1024 * 1024
GiB = 1024 * 1024 * 1024

BLOCK_SIZE = 4096
LOGICAL_SIZE = 8 * GiB
TOTAL_BLOCKS = LOGICAL_SIZE // BLOCK_SIZE

SHARED_START = 4 * GiB - 20 * MiB
SHARED_END = 4 * GiB + 12 * MiB

FILL_A = b'\x5a\xa5\x5a\xa5'
FILL_B = b'\x11\x22\x33\x44'
FILL_SHARED = b'\xde\xad\xbe\xef'
FILL_TAIL = b'\x7e\x7e\x7e\x7e'

# Merged expectation table: (start, end, kind, parameter).  kinds:
# 'raw' (SHAKE-256 content seeded by parameter, region-relative),
# 'zeros' (explicit zero bytes), 'fill' (tiled 4-byte pattern), 'hole'.
REGIONS = [
    (0, 40 * MiB, 'raw', b'A-raw-0'),
    (40 * MiB, 512 * MiB, 'hole', None),
    (512 * MiB, 512 * MiB + 8 * MiB, 'fill', FILL_A),
    (512 * MiB + 8 * MiB, 1 * GiB, 'hole', None),
    (1 * GiB, 1 * GiB + 4 * MiB, 'fill', FILL_B),
    (1 * GiB + 4 * MiB, 1 * GiB + 48 * MiB, 'raw', b'B-raw-1g'),
    (1 * GiB + 48 * MiB, 2 * GiB, 'hole', None),
    (2 * GiB, 2 * GiB + 4 * MiB, 'fill', FILL_SHARED),
    (2 * GiB + 4 * MiB, SHARED_START, 'hole', None),
    (SHARED_START, SHARED_END, 'raw', b'SHARED'),
    (4 * GiB + 12 * MiB, 4 * GiB + 16 * MiB, 'zeros', None),
    (4 * GiB + 16 * MiB, 4 * GiB + 20 * MiB, 'hole', None),
    (4 * GiB + 20 * MiB, 4 * GiB + 24 * MiB, 'fill', FILL_TAIL),
    (4 * GiB + 24 * MiB, 6 * GiB, 'hole', None),
    (6 * GiB, 6 * GiB + 20 * MiB, 'raw', b'A-raw-6g'),
    (6 * GiB + 20 * MiB, 7 * GiB, 'hole', None),
    (7 * GiB, 7 * GiB + 32 * MiB, 'raw', b'B-raw-7g'),
    (7 * GiB + 32 * MiB, 8 * GiB, 'hole', None),
]

WORKER = os.path.join(_ROOT, 'tests', 'sparse_worker.py')

READY = 1
OPENED = 2
OPEN_ERROR = 3
SEGMENT = 4
END_READ = 5
DONE = 6
CORRUPT_RESULT = 7

TERMINATOR = 2**64 - 1

MAX_WINDOW = 256 * KiB
RSS_BUDGET_KB = 32 * 1024


def fill_bytes(pattern, offset, size):
    phase = offset % 4
    rotated = pattern[phase:] + pattern[:phase]
    return (rotated * (size // 4 + 1))[:size]


def expected_segments(offset, length):
    """Expected read result derived from REGIONS, with adjacent data
    segments merged the same way the reader merges them."""

    if length <= 0 or offset >= LOGICAL_SIZE:
        return []

    end = min(offset + length, LOGICAL_SIZE)
    segments = []
    position = offset

    for region_start, region_end, kind, parameter in REGIONS:
        if region_end <= position or region_start >= end:
            continue

        start = max(position, region_start)
        stop = min(region_end, end)

        if kind == 'hole':
            data = None
        elif kind == 'zeros':
            data = b'\x00' * (stop - start)
        elif kind == 'fill':
            data = fill_bytes(parameter, start, stop - start)
        else:
            data = sparsegen.content_bytes(parameter,
                                           start - region_start,
                                           stop - start)

        segments.append((start, stop - start, data))
        position = stop

    assert position == end, 'region table does not cover the range'

    merged = []

    for start, size, data in segments:
        if merged and data is not None and merged[-1][2] is not None:
            prev_start, prev_size, prev_data = merged[-1]
            merged[-1] = (prev_start, prev_size + size, prev_data + data)
        else:
            merged.append((start, size, data))

    return merged


def make_reads():
    reads = [
        # RAW region and its edges.
        (0, MAX_WINDOW),
        (40 * MiB - MAX_WINDOW, MAX_WINDOW),
        (40 * MiB - 128 * KiB, MAX_WINDOW),          # RAW -> hole
        # FILL regions, unaligned.
        (512 * MiB + 13, 100 * KiB),
        (512 * MiB + 8 * MiB - 4, 8),
        (1 * GiB + 2 * MiB + 1, 64 * KiB),
        # RAW provided by volume B only.
        (1 * GiB + 20 * MiB + 3, 200 * KiB),
        # FILL provided identically by both volumes.
        (2 * GiB + 2 * MiB - 7, 64 * KiB),
        # Around the 4 GiB mark.
        (4 * GiB - MAX_WINDOW, MAX_WINDOW),          # crosses 4 GiB
        (4 * GiB - 20 * MiB - 4 * KiB, 8 * KiB),     # hole -> A-only RAW
        (4 * GiB - 8 * MiB - 4 * KiB, 8 * KiB),      # A-only -> overlap
        (4 * GiB - 4 * MiB - 2 * KiB, 4 * KiB),      # A's chunk boundary
        (4 * GiB - 2 * MiB - 2 * KiB, 4 * KiB),      # B's chunk boundary
        (4 * GiB + 7 * MiB - 2 * KiB, 4 * KiB),      # B's other boundary
        (4 * GiB + 12 * MiB - 4 * KiB, 8 * KiB),     # overlap -> zeros
        (4 * GiB + 16 * MiB - 4 * KiB, 8 * KiB),     # zeros -> hole
        (4 * GiB + 20 * MiB - 4 * KiB, 8 * KiB),     # hole -> FILL
        (4 * GiB + 24 * MiB - 4 * KiB, 8 * KiB),     # FILL -> hole
        (4 * GiB - 1, 2),                            # tiny, across 4 GiB
        # Far regions.
        (6 * GiB + 10 * MiB + 1, MAX_WINDOW - 2),
        (7 * GiB + 31 * MiB, MAX_WINDOW),            # RAW -> hole
        (8 * GiB - MAX_WINDOW, MAX_WINDOW),          # tail hole
        (8 * GiB - 128 * KiB, MAX_WINDOW),           # clipped at the end
    ]

    rng = random.Random(20261210)

    for _ in range(120):
        offset = rng.randrange(0, LOGICAL_SIZE - 1)
        length = rng.randrange(1, MAX_WINDOW + 1)
        reads.append((offset, length))

    return reads


def generate_volumes(directory):
    """Write the two volumes plus a copy of volume B corrupted at its
    end.  Returns (good_paths, corrupt_paths)."""

    path_a = os.path.join(directory, 'part-a.sparse')
    path_b = os.path.join(directory, 'part-b.sparse')
    path_bad = os.path.join(directory, 'part-b-corrupt.sparse')

    # Volume A: 40 + 16 + 16 + 4 + 20 = 96 MiB of RAW.
    builder = sparsegen.SparseVolumeBuilder(BLOCK_SIZE, TOTAL_BLOCKS)
    (builder
     .raw(sparsegen.content_bytes(b'A-raw-0', 0, 40 * MiB))
     .dont_care((512 * MiB - 40 * MiB) // BLOCK_SIZE)
     .fill(FILL_A, 8 * MiB // BLOCK_SIZE)
     .dont_care((1 * GiB - 512 * MiB - 8 * MiB) // BLOCK_SIZE)
     .fill(FILL_B, 4 * MiB // BLOCK_SIZE)
     .dont_care((2 * GiB - 1 * GiB - 4 * MiB) // BLOCK_SIZE)
     .fill(FILL_SHARED, 4 * MiB // BLOCK_SIZE)
     .dont_care((SHARED_START - 2 * GiB - 4 * MiB) // BLOCK_SIZE)
     # The content spanning 4 GiB, split at 4 GiB - 4 MiB.
     .raw(sparsegen.content_bytes(b'SHARED', 0, 16 * MiB))
     .raw(sparsegen.content_bytes(b'SHARED', 16 * MiB, 16 * MiB))
     .crc32_chunk()
     # Explicit zeros are actual data.
     .raw(b'\x00' * (4 * MiB))
     .dont_care(4 * MiB // BLOCK_SIZE)
     .fill(FILL_TAIL, 4 * MiB // BLOCK_SIZE)
     .dont_care((6 * GiB - 4 * GiB - 24 * MiB) // BLOCK_SIZE)
     .raw(sparsegen.content_bytes(b'A-raw-6g', 0, 20 * MiB))
     .dont_care((8 * GiB - 6 * GiB - 20 * MiB) // BLOCK_SIZE)
     .build(path_a))

    # Volume B: 44 + 6 + 9 + 5 + 32 = 96 MiB of RAW.  The content
    # spanning 4 GiB is identical to A's but split at 4 GiB - 2 MiB
    # and 4 GiB + 7 MiB.
    builder = sparsegen.SparseVolumeBuilder(BLOCK_SIZE, TOTAL_BLOCKS)
    (builder
     .dont_care((1 * GiB + 4 * MiB) // BLOCK_SIZE)
     .raw(sparsegen.content_bytes(b'B-raw-1g', 0, 44 * MiB))
     .dont_care((2 * GiB - 1 * GiB - 48 * MiB) // BLOCK_SIZE)
     .fill(FILL_SHARED, 4 * MiB // BLOCK_SIZE)
     .dont_care((4 * GiB - 8 * MiB - 2 * GiB - 4 * MiB) // BLOCK_SIZE)
     .raw(sparsegen.content_bytes(b'SHARED', 12 * MiB, 6 * MiB))
     .raw(sparsegen.content_bytes(b'SHARED', 18 * MiB, 9 * MiB))
     .raw(sparsegen.content_bytes(b'SHARED', 27 * MiB, 5 * MiB))
     .dont_care((7 * GiB - 4 * GiB - 12 * MiB) // BLOCK_SIZE)
     .raw(sparsegen.content_bytes(b'B-raw-7g', 0, 32 * MiB))
     .dont_care((8 * GiB - 7 * GiB - 32 * MiB) // BLOCK_SIZE)
     .build(path_b))

    # A volume corrupted at its end: flip the last RAW data byte (the
    # trailer after it is one DONT_CARE header and one CRC32 chunk).
    shutil.copyfile(path_b, path_bad)
    size = os.path.getsize(path_bad)

    with open(path_bad, 'r+b') as fout:
        fout.seek(size - 28 - 1)
        byte = fout.read(1)
        fout.seek(size - 28 - 1)
        fout.write(bytes([byte[0] ^ 0xff]))

    return [path_a, path_b], [path_a, path_bad]


def vmrss_kb(pid):
    try:
        with open(f'/proc/{pid}/status', 'rb') as fin:
            for line in fin:
                if line.startswith(b'VmRSS:'):
                    return int(line.split()[1])
    except OSError:
        pass

    return 0


def tree_rss_kb(root_pid):
    """Sum of VmRSS over the process tree rooted at root_pid."""

    children = {}

    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue

        pid = int(name)

        try:
            with open(f'/proc/{pid}/stat', 'rb') as fin:
                stat = fin.read()
        except OSError:
            continue

        rparen = stat.rfind(b')')

        if rparen < 0:
            continue

        fields = stat[rparen + 2:].split()
        children.setdefault(int(fields[1]), []).append(pid)

    total = 0
    seen = set()
    stack = [root_pid]

    while stack:
        pid = stack.pop()

        if pid in seen:
            continue

        seen.add(pid)
        total += vmrss_kb(pid)
        stack.extend(children.get(pid, ()))

    return total


class RssSampler(threading.Thread):

    def __init__(self, pid, interval=0.005):
        super().__init__(daemon=True)
        self.pid = pid
        self.interval = interval
        self.samples = []
        self._stopped = threading.Event()

    def run(self):
        while not self._stopped.is_set():
            self.samples.append(tree_rss_kb(self.pid))
            self._stopped.wait(self.interval)

    def stop(self):
        self._stopped.set()
        self.join()


def read_exact(fd, size):
    chunks = []

    while size > 0:
        chunk = os.read(fd, size)

        if not chunk:
            raise EOFError('worker closed its output unexpectedly')

        chunks.append(chunk)
        size -= len(chunk)

    return b''.join(chunks)


def read_frame(fd):
    frame_type, length = struct.unpack('<BQ', read_exact(fd, 9))
    payload = read_exact(fd, length) if length else b''

    return frame_type, payload


class SparsePerfTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.good_paths, cls.corrupt_paths = generate_volumes(cls.dir)
        cls.reads = make_reads()

        config = {
            'good': cls.good_paths,
            'corrupt': cls.corrupt_paths,
            'reads': cls.reads,
        }
        cls.config_path = os.path.join(cls.dir, 'config.json')

        with open(cls.config_path, 'w') as fout:
            json.dump(config, fout)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def test_region_table_covers_partition(self):
        position = 0

        for start, end, _kind, _parameter in REGIONS:
            self.assertEqual(start, position)
            position = end

        self.assertEqual(position, LOGICAL_SIZE)

    def test_open_read_and_memory_budget(self):
        proc = subprocess.Popen(
            [sys.executable, '-I', WORKER, self.config_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        out_fd = proc.stdout.fileno()

        try:
            # The corrupted set must already fail at open.
            frame_type, payload = read_frame(out_fd)
            self.assertEqual(frame_type, CORRUPT_RESULT)
            self.assertTrue(
                payload.decode().startswith('SparseChecksumError'),
                f'unexpected corrupt-open result: {payload!r}')

            frame_type, _ = read_frame(out_fd)
            self.assertEqual(frame_type, READY)

            # RSS baseline right before the open.
            baseline = tree_rss_kb(proc.pid)
            sampler = RssSampler(proc.pid)
            sampler.start()

            proc.stdin.write(b'G')
            proc.stdin.flush()

            frame_type, payload = read_frame(out_fd)
            self.assertEqual(
                frame_type, OPENED,
                f'worker failed to open the good set: {payload!r}')
            logical_size, block_size = struct.unpack('<QQ', payload)
            self.assertEqual((logical_size, block_size),
                             (LOGICAL_SIZE, BLOCK_SIZE))

            commands = b''.join(
                struct.pack('<QI', offset, length)
                for offset, length in self.reads)
            commands += struct.pack('<QI', TERMINATOR, 0)
            proc.stdin.write(commands)
            proc.stdin.flush()

            results = []

            for _ in self.reads:
                segments = []

                while True:
                    frame_type, payload = read_frame(out_fd)

                    if frame_type == SEGMENT:
                        offset, length, kind = struct.unpack(
                            '<QQB', payload[:17])
                        data = payload[17:] if kind == 1 else None
                        segments.append((offset, length, data))
                    elif frame_type == END_READ:
                        break
                    else:
                        self.fail(f'unexpected frame type {frame_type}')

                results.append(segments)

            # The measurement window ends when the last read returns.
            sampler.stop()

            frame_type, payload = read_frame(out_fd)
            self.assertEqual(frame_type, DONE)
            # The worker's own peak of instantaneous VmRSS over the
            # window (ru_maxrss is unusable here: the high-water mark
            # is inherited across fork).
            worker_peak = int(payload.decode())
        finally:
            proc.stdin.close()
            proc.wait(timeout=60)
            stderr = proc.stderr.read()
            proc.stdout.close()
            proc.stderr.close()

        self.assertEqual(proc.returncode, 0,
                         f'worker exited {proc.returncode}: {stderr!r}')

        # Verify every window against the expectation model.
        for (offset, length), actual in zip(self.reads, results):
            expected = expected_segments(offset, length)
            self.assertEqual(actual, expected,
                             f'offset {offset} length {length}')

        # Peak process-tree RSS delta over the window, combining the
        # external sampler with the worker's own instantaneous samples.
        peak = max([worker_peak] + sampler.samples)
        delta = peak - baseline

        self.assertLessEqual(
            delta, RSS_BUDGET_KB,
            f'RSS delta {delta} KiB exceeds budget '
            f'{RSS_BUDGET_KB} KiB (baseline {baseline} KiB, '
            f'peak {peak} KiB)')

        print(f'\nRSS: baseline {baseline} KiB, peak {peak} KiB, '
              f'delta {delta} KiB (budget {RSS_BUDGET_KB} KiB)')


if __name__ == '__main__':
    unittest.main()
