"""Tests for chained BSDIFF40 patch validation and composition."""

import os
import random
import shutil
import sys
import tempfile
import subprocess
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.append(os.path.join(_ROOT, 'tests', 'stubs'))

import bincopy

try:
    from tests import bsdiffgen
except ImportError:
    import bsdiffgen


MiB = 1024 * 1024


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
    """Sum of VmRSS over the process tree rooted at `root_pid`."""

    children = {}
    total = 0

    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue

        try:
            with open(f'/proc/{name}/stat', 'rb') as fin:
                stat = fin.read()
        except OSError:
            continue

        rparen = stat.rfind(b')')

        if rparen < 0:
            continue

        children.setdefault(int(stat[rparen + 2:].split()[1]),
                            []).append(int(name))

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


def patch(directory, name, target_size, records, diff_data, extra_data):
    return bsdiffgen.write_patch(
        os.path.join(directory, name + '.patch'),
        target_size,
        [bsdiffgen.record(*item) for item in records],
        diff_data,
        extra_data)


class BSDiffComposeTestCase(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)
        self.counter = 0

    def path(self, name):
        return os.path.join(self.directory, name)

    def compose(self, first, second, old_size=None, name='ac'):
        output = self.path(name + '.patch')

        while os.path.exists(output):
            self.counter += 1
            output = self.path(f'{name}-{self.counter}.patch')

        if old_size is None:
            old_size = getattr(self, 'old_size', 0)

        return bincopy.compose_bsdiff_patches(first, second,
                                              old_size, output)

    def chain(self, old, first, second):
        middle = bsdiffgen.apply_patch(old, first)
        return bsdiffgen.apply_patch(middle, second)

    def check_chain(self, old, first, second):
        """Compose and require equality with applying both patches."""

        output = self.compose(first, second, old_size=len(old))
        expected = self.chain(old, first, second)
        actual = bsdiffgen.apply_patch(old, output)

        self.assertEqual(actual, expected)
        return output

    def random_case(self, rng, sizes=(0, 1, 37, 4097, 20000, 65536)):
        A = rng.randbytes(rng.choice(sizes))
        B = rng.randbytes(rng.choice(sizes))
        C = rng.randbytes(rng.choice(sizes))
        first = patch(self.directory, 'ab', len(B),
                      [(len(B), 0, 0)] if B else [],
                      rng.randbytes(len(B)), b'')
        second = patch(self.directory, 'bc', len(C),
                       [(len(C), 0, 0)] if C else [],
                       rng.randbytes(len(C)), b'')
        return A, first, second


class BSDiffComposeEquivalenceTest(BSDiffComposeTestCase):

    def test_simple_chain(self):
        rng = random.Random(1)
        A = rng.randbytes(1000)
        B = rng.randbytes(1200)
        C = rng.randbytes(800)
        first = patch(self.directory, 'ab', len(B),
                      [(len(B), 0, 0)], rng.randbytes(len(B)), b'')
        second = patch(self.directory, 'bc', len(C),
                       [(len(C), 0, 0)], rng.randbytes(len(C)), b'')
        self.check_chain(A, first, second)

    def test_empty_images(self):
        A = b''
        rng = random.Random(2)
        B = rng.randbytes(100)
        C = random.Random(3).randbytes(7)
        first = patch(self.directory, 'ab', len(B),
                      [(len(B), 0, 0)], rng.randbytes(len(B)), b'')
        second = patch(self.directory, 'bc', len(C),
                       [(len(C), 0, 0)], random.Random(4).randbytes(len(C)),
                       b'')
        self.check_chain(A, first, second)

        # A -> empty B, then B -> C underflows to extra data only.
        first = patch(self.directory, 'ab2', 0, [], b'', b'')
        second = patch(self.directory, 'bc2', 9, [(9, 0, 0)],
                       bytes(range(9)), b'')
        self.check_chain(A, first, second)

    def test_extra_data_and_old_moves(self):
        rng = random.Random(5)
        A = rng.randbytes(500)
        B = rng.randbytes(700)
        C = rng.randbytes(600)
        first = patch(self.directory, 'ab', 900,
                      [(300, 100, 0), (0, 200, 0), (300, 0, 100)],
                      rng.randbytes(600), rng.randbytes(300))
        second = patch(self.directory, 'bc', len(C),
                       [(200, 100, 500), (0, 50, -900), (250, 0, 0)],
                       rng.randbytes(450), rng.randbytes(150))
        self.check_chain(A, first, second)

    def test_reads_far_before_and_after_intermediate_image(self):
        rng = random.Random(6)
        A = rng.randbytes(300)
        B = rng.randbytes(400)
        C = bytearray()
        records = []
        diff = bytearray()
        old_position = 0

        for position in [0, -4000, len(B) + 500, len(B) - 1, -1,
                         len(B) + 9000, 2]:
            records.append((1, 0, position - old_position))
            diff.append(rng.randrange(256))
            old_position = position + 1

        second = patch(self.directory, 'bc', len(records),
                       records, bytes(diff), b'')
        first = patch(self.directory, 'ab', len(B),
                      [(len(B), 0, 0)], rng.randbytes(len(B)), b'')
        self.check_chain(A, first, second)

    def test_mixed_records(self):
        rng = random.Random(7)
        A = rng.randbytes(50000)
        B = rng.randbytes(70000)
        C = rng.randbytes(60000)
        first = patch(self.directory, 'ab', len(B),
                      [(70000, 0, 0)], rng.randbytes(70000), b'')
        second = patch(self.directory, 'bc', len(C),
                       [(60000, 0, 0)], rng.randbytes(60000), b'')
        self.check_chain(A, first, second)

    def test_random_chains(self):
        rng = random.Random(8)

        for _ in range(20):
            A, first, second = self.random_case(rng)
            self.check_chain(A, first, second)

    def test_forward_backward_and_junction_crossing(self):
        rng = random.Random(9)
        A = rng.randbytes(40000)
        # B has a diff run, then an extra run at the same boundary.
        B = 40000
        first = patch(self.directory, 'ab', 60000,
                      [(20000, 0, 0), (0, 20000, 0), (20000, 0, 0)],
                      rng.randbytes(40000), rng.randbytes(20000))
        # Second patch reads ranges crossing both boundaries, both
        # directions, and beyond both ends.
        segments = [(15000, 20000), (45000, 20000), (60000, 5000),
                    (30000, 40000), (65000, 3000), (40000, 30000),
                    (0, 40000), (39000, 25000)]
        records = []
        old_position = 0

        for start, length in segments:
            records.append((length, 0, start - old_position))
            old_position = start + length

        second = patch(self.directory, 'bc', 183000,
                       records, rng.randbytes(183000), b'')
        self.check_chain(A, first, second)

    def test_many_control_records(self):
        rng = random.Random(10)
        A = rng.randbytes(5000)
        B = 5000
        first = patch(self.directory, 'ab', B, [(B, 0, 0)],
                      rng.randbytes(B), b'')

        records = []
        diff = bytearray()
        extra = bytearray()
        old_position = 0
        size = 0

        for index in range(500):
            if index % 3:
                length = 20
                records.append((length, 0, rng.randrange(-50, 50)))
                diff += rng.randbytes(length)
                old_position += length
                size += length
            else:
                length = 10
                records.append((0, length, 0))
                extra += rng.randbytes(length)
                size += length

        second = patch(self.directory, 'bc', size,
                       records, bytes(diff), bytes(extra))
        self.check_chain(A, first, second)


class BSDiffComposeResultTest(BSDiffComposeTestCase):

    def test_result_reports_sizes_and_path(self):
        rng = random.Random(11)
        A = rng.randbytes(300)
        B = rng.randbytes(400)
        C = rng.randbytes(350)
        first = patch(self.directory, 'ab', len(B),
                      [(len(B), 0, 0)], rng.randbytes(len(B)), b'')
        second = patch(self.directory, 'bc', len(C),
                       [(len(C), 0, 0)], rng.randbytes(len(C)), b'')
        output = self.path('ac.patch')
        result = bincopy.compose_bsdiff_patches(first, second, len(A),
                                                output)

        self.assertIsInstance(result, str)
        self.assertEqual(result, output)
        self.assertEqual(result.output_path, output)
        self.assertEqual(result.old_size, len(A))
        self.assertEqual(result.middle_size, len(B))
        self.assertEqual(result.new_size, len(C))
        self.assertEqual(result.control_record_count,
                         len(bsdiffgen.sections(output)[1]))
        self.assertEqual(os.path.dirname(result.first_patch),
                         os.path.dirname(first))

    def test_output_must_not_exist(self):
        first = patch(self.directory, 'ab', 10, [(10, 0, 0)],
                      b'\x00' * 10, b'')
        second = patch(self.directory, 'bc', 5, [(5, 0, 0)],
                       b'\x00' * 5, b'')
        output = self.path('ac.patch')
        open(output, 'wb').close()

        with self.assertRaisesRegex(bincopy.BSDiffError,
                                    'already exists'):
            bincopy.compose_bsdiff_patches(first, second, 10, output)

        self.assertEqual(os.stat(output).st_size, 0)

    def test_negative_and_non_integer_old_size(self):
        first = patch(self.directory, 'ab', 10, [(10, 0, 0)],
                      b'\x00' * 10, b'')
        second = patch(self.directory, 'bc', 5, [(5, 0, 0)],
                       b'\x00' * 5, b'')

        with self.assertRaisesRegex(bincopy.BSDiffError, 'negative'):
            bincopy.compose_bsdiff_patches(
                first, second, -1, self.path('neg.patch'))

        with self.assertRaises(TypeError):
            bincopy.compose_bsdiff_patches(
                first, second, 10.5, self.path('float.patch'))

        self.assertFalse(os.path.exists(self.path('neg.patch')))
        self.assertFalse(os.path.exists(self.path('float.patch')))


class BSDiffValidationTest(BSDiffComposeTestCase):
    """Bad input patches are reported precisely and leave no output."""

    def setUp(self):
        super().setUp()
        self.old_size = 100
        self.good_second = patch(
            self.directory, 'good-bc', 50, [(50, 0, 0)],
            b'\x22' * 50, b'')
        self.good_first = patch(
            self.directory, 'good-ab', 100, [(100, 0, 0)],
            b'\x11' * 100, b'')

    def reject(self, first_name, first, second=None, error=None,
               path=None, section=None, record=None):
        output = self.path('rejected.patch')

        with self.assertRaises(bincopy.BSDiffError) as context:
            bincopy.compose_bsdiff_patches(
                first, second or self.good_second, 100, output)

        exception = context.exception

        if error is not None:
            self.assertIsInstance(exception, error)

        message = str(exception)

        if path is not None:
            self.assertIn(path, message)
            self.assertEqual(exception.path, path)

        if section is not None:
            self.assertEqual(exception.section, section)

        if record is not None:
            self.assertEqual(exception.record_index, record)

        self.assertFalse(os.path.exists(output))

        return exception

    def patch_bytes(self, first):
        with open(first, 'rb') as fin:
            return fin.read()

    def rewrite(self, name, data):
        path = self.path(name)

        with open(path, 'wb') as fout:
            fout.write(data)

        return path

    def test_bad_magic(self):
        path = self.rewrite('bad-magic', b'BSDIFF41' + self.patch_bytes(
            self.good_first)[8:])
        self.reject('bad-magic', path, error=bincopy.BSDiffFormatError,
                    section='header')

    def test_short_file(self):
        path = self.rewrite('short', b'BSDIFF40')
        self.reject('short', path, error=bincopy.BSDiffFormatError,
                    section='header')

    def test_negative_lengths_in_header(self):
        original = self.patch_bytes(self.good_first)

        for offset, field in ((8, 'control stream length'),
                              (16, 'diff stream length'),
                              (24, 'target length')):
            data = (original[:offset]
                    + bsdiffgen.encode_int(-1)
                    + original[offset + 8:])
            path = self.rewrite(f'neg-{offset}', data)
            self.reject(f'neg-{offset}', path,
                        error=bincopy.BSDiffFormatError,
                        section='header')

    def test_section_lengths_beyond_file(self):
        original = self.patch_bytes(self.good_first)
        control = int.from_bytes(original[8:16], 'little')
        data = (original[:8]
                + bsdiffgen.encode_int(control + len(original))
                + original[16:])
        path = self.rewrite('long-control', data)
        self.reject('long-control', path,
                    error=bincopy.BSDiffFormatError, section='header')

    def test_truncated_bzip2_stream(self):
        original = self.patch_bytes(self.good_first)
        path = self.rewrite('truncated', original[:-2])
        self.reject('truncated', path,
                    error=bincopy.BSDiffFormatError, section='extra')

    def test_corrupt_bzip2_stream_in_each_section(self):
        original = self.patch_bytes(self.good_first)
        control = int.from_bytes(original[8:16], 'little')
        diff = int.from_bytes(original[16:24], 'little')
        starts = {'control': 32,
                  'diff': 32 + control,
                  'extra': 32 + control + diff}

        for section, start in starts.items():
            data = bytearray(original)
            data[start + 4] ^= 0xFF
            path = self.rewrite(f'corrupt-{section}', bytes(data))
            self.reject(f'corrupt-{section}', path,
                        error=bincopy.BSDiffFormatError,
                        section=section)

    def test_negative_diff_and_extra_lengths(self):
        for index, name in ((0, 'negative-diff'), (1, 'negative-extra')):
            controls = [(100, 0, 0)]
            broken = list(controls[0])
            broken[index] = -1
            path = bsdiffgen.write_patch(
                self.path(name), 100,
                [bsdiffgen.record(*broken)], b'\x00' * 100, b'')
            self.reject(name, path,
                        error=bincopy.BSDiffControlError,
                        section='control', record=0)

    def test_control_record_writes_past_target(self):
        path = bsdiffgen.write_patch(
            self.path('past-target'), 100,
            [bsdiffgen.record(50, 0, 0),
             bsdiffgen.record(0, 40, 0),
             bsdiffgen.record(20, 0, 0)],
            b'\x00' * 70, b'\x00' * 40)
        self.reject('past-target', path,
                    error=bincopy.BSDiffControlError, record=2)

    def test_target_reached_before_control_stream_ends(self):
        path = bsdiffgen.write_patch(
            self.path('extra-records'), 30,
            [bsdiffgen.record(30, 0, 0),
             bsdiffgen.record(10, 0, 0)],
            b'\x00' * 40, b'')
        self.reject('extra-records', path,
                    error=bincopy.BSDiffFormatError, section='control')

    def test_control_stream_ends_before_target(self):
        path = bsdiffgen.write_patch(
            self.path('short-control'), 100,
            [bsdiffgen.record(40, 10, 0)],
            b'\x00' * 40, b'\x00' * 10)
        self.reject('short-control', path,
                    error=bincopy.BSDiffControlError, record=1)

    def test_diff_data_short(self):
        path = bsdiffgen.write_patch(
            self.path('short-diff'), 100,
            [bsdiffgen.record(100, 0, 0)], b'\x00' * 99, b'')
        self.reject('short-diff', path,
                    error=bincopy.BSDiffControlError, section='control')

    def test_extra_data_short(self):
        path = bsdiffgen.write_patch(
            self.path('short-extra'), 100,
            [bsdiffgen.record(0, 100, 0)], b'', b'\x00' * 99)
        self.reject('short-extra', path,
                    error=bincopy.BSDiffControlError, record=0)

    def test_diff_data_unused(self):
        path = bsdiffgen.write_patch(
            self.path('unused-diff'), 100,
            [bsdiffgen.record(100, 0, 0)], b'\x00' * 101, b'')
        self.reject('unused-diff', path,
                    error=bincopy.BSDiffFormatError, section='diff')

    def test_extra_data_unused(self):
        path = bsdiffgen.write_patch(
            self.path('unused-extra'), 100,
            [bsdiffgen.record(100, 0, 0)], b'\x00' * 100,
            b'\x00' * 5)
        self.reject('unused-extra', path,
                    error=bincopy.BSDiffFormatError, section='extra')

    def test_unused_section_corruption_is_still_reported(self):
        """A corrupt section the second patch never reads must fail."""

        # First patch has an extra run, so its extra stream is used.
        first = patch(self.directory, 'used-extra', 120,
                      [(100, 0, 0), (0, 20, 0)],
                      b'\x11' * 100, b'\x33' * 20)
        second = patch(self.directory, 'second-diff', 10,
                       [(10, 0, 0)], b'\x00' * 10, b'')

        # Second patch reads only the first bytes of the intermediate
        # image, so the first patch's extra run is never needed.  The
        # corrupt extra stream must still be reported.
        original = self.patch_bytes(first)
        control = int.from_bytes(original[8:16], 'little')
        diff = int.from_bytes(original[16:24], 'little')
        data = bytearray(original)
        data[32 + control + diff + 4] ^= 0xFF
        path = self.rewrite('corrupt-unused-extra', bytes(data))
        self.reject('corrupt-unused-extra', path,
                    second=second,
                    error=bincopy.BSDiffFormatError, section='extra')

    def test_bad_second_patch_names_second_path(self):
        path = bsdiffgen.write_patch(
            self.path('bad-second'), 50,
            [bsdiffgen.record(50, 0, 0)], b'\x22' * 49, b'')
        self.reject('bad-second', self.good_first, second=path,
                    error=bincopy.BSDiffControlError,
                    path=path, section='control', record=0)

    def test_bad_patch_does_not_block_later_composition(self):
        bad = bsdiffgen.write_patch(
            self.path('bad-first'), 100,
            [bsdiffgen.record(100, 0, 0)], b'\x11' * 99, b'')

        with self.assertRaises(bincopy.BSDiffControlError):
            bincopy.compose_bsdiff_patches(bad, self.good_second,
                                           100, self.path('bad-out.patch'))

        self.assertFalse(os.path.exists(self.path('bad-out.patch')))

        output = self.path('after-bad.patch')
        bincopy.compose_bsdiff_patches(self.good_first, self.good_second,
                                       100, output)
        self.assertTrue(os.path.exists(output))
        self.assertEqual(
            bsdiffgen.apply_patch(b'\x00' * 100, output),
            bytes((0x11 + 0x22) & 0xFF for _ in range(50)))


class BSDiffCommandLineTest(BSDiffComposeTestCase):

    def test_bsdiff_compose_subcommand(self):
        A = b'\x00' * 100
        first = patch(self.directory, 'ab', 100, [(100, 0, 0)],
                      b'\x11' * 100, b'')
        second = patch(self.directory, 'bc', 50, [(50, 0, 0)],
                       b'\x22' * 50, b'')
        output = self.path('ac.patch')

        from io import StringIO
        from unittest.mock import patch as mock_patch

        stdout = StringIO()

        with mock_patch('sys.stdout', stdout):
            with mock_patch('sys.argv',
                            ['bincopy', 'bsdiff-compose',
                             first, second, str(len(A)), output]):
                bincopy._main()

        printed = stdout.getvalue()

        self.assertIn(output, printed)
        self.assertTrue(os.path.exists(output))


class BSDiffLargeComposeTest(BSDiffComposeTestCase):
    """128 MiB images whose patch payloads mostly do not compress.

    The composition runs in a worker process so the parent can sample
    the process tree RSS around the call, as the requirements demand.
    """

    SIZE = 128 * MiB
    DIFF_ONE = 64 * MiB
    EXTRA_ONE = 32 * MiB
    RSS_BUDGET_KB = 48 * 1024

    def test_junction_crossing_large_chain(self):
        A = bsdiffgen.does_not_compress(self.SIZE)

        first = bsdiffgen.build_streamed_patch(
            self.path('ab.patch'), self.directory, 'ab', self.SIZE,
            [bsdiffgen.record(self.DIFF_ONE, 0, 0),
             bsdiffgen.record(0, self.EXTRA_ONE, 0),
             bsdiffgen.record(self.SIZE - self.DIFF_ONE
                              - self.EXTRA_ONE, 0, 0)],
            [bsdiffgen.random_payload(21, self.DIFF_ONE),
             bsdiffgen.random_payload(22,
                                      self.SIZE - self.DIFF_ONE
                                      - self.EXTRA_ONE)],
            [bsdiffgen.random_payload(23, self.EXTRA_ONE)])

        # The second patch walks back and forth across the whole image,
        # crossing the diff/extra junctions of the first patch.
        segment = 128 * 1024
        count = self.SIZE // segment
        order = list(range(count))

        for start in range(0, count, 64):
            order[start:start + 64] = order[start:start + 64][::-1]

        records = []
        old_position = 0

        for index in order:
            start = index * segment
            records.append(bsdiffgen.record(segment, 0,
                                            start - old_position))
            old_position = start + segment

        second = bsdiffgen.build_streamed_patch(
            self.path('bc.patch'), self.directory, 'bc', self.SIZE,
            records,
            [bsdiffgen.random_payload(24, self.SIZE)],
            [])

        output = self.path('ac.patch')
        worker = os.path.join(_ROOT, 'tests', 'bsdiff_worker.py')
        process = subprocess.Popen(
            [sys.executable, '-I', worker, first, second,
             str(len(A)), output],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True)

        baseline = None

        try:
            line = process.stdout.readline().strip()
            parts = line.split()
            self.assertEqual(parts[0], 'READY')
            baseline = int(parts[1])
            process.stdin.write('G\n')
            process.stdin.flush()

            peak = 0
            result = None

            while True:
                line = process.stdout.readline()

                if not line:
                    break

                line = line.strip()

                if line.startswith('DONE '):
                    peak = int(line.split()[1])
                    result = True
                    break

                if line.startswith('ERROR '):
                    result = line
                    break

            stderr = process.stderr.read()
            process.wait(timeout=120)

            self.assertEqual(process.returncode, 0,
                             f'{result}\n{stderr}')
            self.assertIs(result, True, result)
        finally:
            process.stdin.close()
            process.stdout.close()
            process.stderr.close()

        # The worker's VmHWM covers the measured call window; the
        # baseline is its VmRSS right before the call.  The parent
        # process is unchanged while it waits, so this delta is the
        # process tree increase as well.
        delta = peak - baseline
        print(f'\nRSS: baseline {baseline} KiB, peak {peak} KiB, '
              f'delta {delta} KiB (budget {self.RSS_BUDGET_KB} KiB)')
        self.assertLessEqual(delta, self.RSS_BUDGET_KB,
                             f'peak RSS delta {delta} KiB exceeds budget '
                             f'{self.RSS_BUDGET_KB} KiB '
                             f'(baseline {baseline} KiB, peak {peak} KiB)')

        middle = bsdiffgen.apply_patch(A, first)
        expected = bsdiffgen.apply_patch(middle, second)
        actual = bsdiffgen.apply_patch(A, output)
        self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
