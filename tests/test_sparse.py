import os
import random
import shutil
import struct
import sys
import tempfile
import unittest
import zlib

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
# Stubs for bincopy's optional third-party dependencies, used only when
# the real packages are not installed.
sys.path.append(os.path.join(_ROOT, 'tests', 'stubs'))

import bincopy

try:
    from tests import sparsegen
except ImportError:
    import sparsegen

BS = 4096


def data(seed, size):
    return sparsegen.content_bytes(seed, 0, size)


class SparseCrc32HelpersTest(unittest.TestCase):
    """The O(log n) CRC-32 helpers must match zlib exactly."""

    def test_combine(self):
        rng = random.Random(1234)

        for _ in range(200):
            size_a = rng.randrange(0, 3000)
            size_b = rng.randrange(0, 3000)
            part_a = rng.randbytes(size_a)
            part_b = rng.randbytes(size_b)

            combined = bincopy._sparse_crc32_combine(
                zlib.crc32(part_a), zlib.crc32(part_b), size_b)

            self.assertEqual(combined, zlib.crc32(part_a + part_b))

    def test_zeros(self):
        sizes = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33,
                 63, 64, 65, 100, 127, 128, 129, 255, 256, 257, 1000,
                 4095, 4096, 4097, 65535, 65536, 65537, 1000003,
                 1 << 20, (1 << 20) + 13]

        for size in sizes:
            self.assertEqual(bincopy._sparse_crc32_zeros(size),
                             zlib.crc32(b'\x00' * size),
                             f'size {size}')

    def test_repeated(self):
        patterns = [b'\xde\xad\xbe\xef', b'\x01\x02\x03\x04',
                    b'\xff\xff\xff\xff', b'\x00\x00\x00\x00']

        for pattern in patterns:
            for count in [0, 1, 2, 3, 5, 16, 17, 100, 1024, 262144]:
                self.assertEqual(
                    bincopy._sparse_crc32_repeated(pattern, count),
                    zlib.crc32(pattern * count),
                    f'{pattern!r} x {count}')

    def test_append_helpers(self):
        crc = zlib.crc32(b'some prefix data')
        crc = bincopy._sparse_crc32_append_zeros(crc, 100000)
        crc = bincopy._sparse_crc32_append_fill(crc, b'\xaa\xbb\xcc\xdd',
                                                4 * 4321)

        expected = zlib.crc32(b'some prefix data')
        expected = zlib.crc32(b'\x00' * 100000, expected)
        expected = zlib.crc32(b'\xaa\xbb\xcc\xdd' * 4321, expected)

        self.assertEqual(crc, expected)


class SparseImageSetTest(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.counter = 0

    def path(self, name=None):
        if name is None:
            name = f'volume{self.counter}.sparse'
            self.counter += 1
        return os.path.join(self.dir, name)

    def build(self, block_size=BS, total_blocks=16, **kwargs):
        return sparsegen.SparseVolumeBuilder(block_size, total_blocks,
                                             **kwargs)

    def open(self, paths):
        return bincopy.SparseImageSet(paths)

    # -- basic reading -----------------------------------------------------

    def test_fill_only_single_chunk(self):
        # A legal sparse image consisting of one FILL chunk only.
        path = self.path()
        self.build().fill(b'\x5a\xa5\x5a\xa5', 16).build(path)

        with self.open([path]) as view:
            self.assertEqual(view.logical_size, 16 * BS)
            self.assertEqual(view.block_size, BS)

            segments = view.read(0, 16 * BS)
            self.assertEqual(len(segments), 1)
            self.assertEqual(segments[0].offset, 0)
            self.assertEqual(segments[0].length, 16 * BS)
            self.assertEqual(segments[0].data, b'\x5a\xa5\x5a\xa5' * 16384)

            # Unaligned read inside the pattern.
            segments = view.read(3, 8)
            self.assertEqual(len(segments), 1)
            self.assertEqual(segments[0].data,
                             b'\xa5\x5a\xa5\x5a\xa5\x5a\xa5\x5a')

    def test_mixed_chunks_and_unaligned_reads(self):
        path = self.path()
        raw_data = data(b'raw-a', 4 * BS)
        zeros = b'\x00' * (4 * BS)
        (self.build()
         .raw(raw_data)                 # blocks 0..3
         .fill(b'\x01\x02\x03\x04', 4)  # blocks 4..7
         .dont_care(4)                  # blocks 8..11
         .raw(zeros)                    # blocks 12..15
         .build(path))

        with self.open([path]) as view:
            self.assertEqual(view.read(0, 4 * BS)[0].data, raw_data)
            self.assertEqual(view.read(4 * BS, 4 * BS)[0].data,
                             b'\x01\x02\x03\x04' * (4 * BS // 4))

            hole = view.read(8 * BS, 4 * BS)
            self.assertEqual(len(hole), 1)
            self.assertIsNone(hole[0].data)

            # Explicit zero bytes are actual data, not a hole.
            explicit = view.read(12 * BS, 4 * BS)
            self.assertEqual(len(explicit), 1)
            self.assertEqual(explicit[0].data, zeros)

            # Unaligned range spanning data, fill and hole.
            segments = view.read(2 * BS - 3, 10 * BS + 6)
            self.assertEqual(len(segments), 3)
            self.assertEqual(segments[0].offset, 2 * BS - 3)
            self.assertEqual(segments[0].length, 6 * BS + 3)
            self.assertEqual(segments[0].data,
                             raw_data[2 * BS - 3:]
                             + b'\x01\x02\x03\x04' * (4 * BS // 4))
            self.assertIsNone(segments[1].data)
            self.assertEqual(segments[1].offset, 8 * BS)
            self.assertEqual(segments[1].length, 4 * BS)
            self.assertEqual(segments[2].data, zeros[:3])
            self.assertEqual(segments[2].offset, 12 * BS)

    def test_segments_merged_across_chunks(self):
        path = self.path()
        (self.build()
         .raw(data(b'a', 4 * BS))
         .raw(data(b'b', 4 * BS))
         .dont_care(4)
         .raw(data(b'c', 4 * BS))
         .build(path))

        with self.open([path]) as view:
            segments = view.read(0, 16 * BS)
            kinds = [segment.data is None for segment in segments]
            self.assertEqual(kinds, [False, True, False])
            self.assertEqual(segments[0].length, 8 * BS)
            self.assertEqual(segments[2].offset, 12 * BS)

    def test_repeated_reads_identical(self):
        path = self.path()
        self.build().raw(data(b'a', 16 * BS)).build(path)

        with self.open([path]) as view:
            first = view.read(13, 5000)
            for _ in range(3):
                self.assertEqual(view.read(13, 5000), first)

    # -- multi-volume merging ------------------------------------------------

    def test_hole_filled_by_other_volume(self):
        path_a = self.path()
        self.build().dont_care(16).build(path_a)

        path_b = self.path()
        provided = data(b'b', 4 * BS)
        (self.build()
         .dont_care(4)
         .raw(provided)
         .dont_care(8)
         .build(path_b))

        with self.open([path_a, path_b]) as view:
            segments = view.read(0, 16 * BS)
            self.assertEqual(len(segments), 3)
            self.assertIsNone(segments[0].data)
            self.assertEqual(segments[0].length, 4 * BS)
            self.assertEqual(segments[1].data, provided)
            self.assertIsNone(segments[2].data)

    def test_dont_care_counts_as_zero_in_checksum(self):
        # Volume A skips a region that volume B provides.  A's header
        # checksum is computed with zeros there and must still validate.
        path_a = self.path()
        tail_a = data(b'tail-a', 8 * BS)
        (self.build()
         .dont_care(8)
         .raw(tail_a)
         .build(path_a))

        path_b = self.path()
        head_b = data(b'head-b', 8 * BS)
        (self.build()
         .raw(head_b)
         .dont_care(8)
         .build(path_b))

        with self.open([path_a, path_b]) as view:
            self.assertEqual(view.read(0, 8 * BS)[0].data, head_b)
            self.assertEqual(view.read(8 * BS, 8 * BS)[0].data, tail_a)

    def test_overlap_identical(self):
        shared = data(b'shared', 4 * BS)

        path_a = self.path()
        head_a = data(b'head-a', 4 * BS)
        (self.build()
         .raw(head_a + shared)
         .dont_care(8)
         .build(path_a))

        path_b = self.path()
        tail_b = data(b'tail-b', 4 * BS)
        (self.build()
         .dont_care(4)
         .raw(shared + tail_b)
         .dont_care(4)
         .build(path_b))

        with self.open([path_a, path_b]) as view:
            segments = view.read(0, 12 * BS)
            self.assertEqual(len(segments), 1)
            self.assertEqual(segments[0].data, head_a + shared + tail_b)

    def test_overlap_conflict_raw_raw(self):
        path_a = self.path()
        data_a = bytearray(data(b'a', 8 * BS))
        self.build().raw(bytes(data_a)).dont_care(8).build(path_a)

        path_b = self.path()
        data_b = bytearray(data(b'a', 8 * BS)[4 * BS:])
        data_b += data(b'tail-b', 4 * BS)
        # Introduce a conflict at logical offset 4 * BS + 2.
        data_b[2] ^= 0xff
        self.build().dont_care(4).raw(bytes(data_b)).dont_care(4).build(path_b)

        for paths in ([path_a, path_b], [path_b, path_a]):
            with self.assertRaises(bincopy.SparseConflictError) as cm:
                self.open(paths)
            self.assertEqual(cm.exception.offset, 4 * BS + 2)
            self.assertEqual(set(cm.exception.paths), {path_a, path_b})

    def test_overlap_conflict_fill_fill(self):
        path_a = self.path()
        self.build().fill(b'\xde\xad\xbe\xef', 8).dont_care(8).build(path_a)

        path_b = self.path()
        (self.build()
         .dont_care(4)
         .fill(b'\xde\xad\xbe\xee', 8)
         .dont_care(4)
         .build(path_b))

        with self.assertRaises(bincopy.SparseConflictError) as cm:
            self.open([path_a, path_b])
        # First byte where the two patterns differ.
        self.assertEqual(cm.exception.offset, 4 * BS + 3)

    def test_overlap_raw_fill(self):
        pattern = b'\xde\xad\xbe\xef'
        tiled = pattern * (8 * BS // 4)

        path_a = self.path()
        self.build().raw(tiled).dont_care(8).build(path_a)

        path_b = self.path()
        (self.build()
         .dont_care(4)
         .fill(pattern, 8)
         .dont_care(4)
         .build(path_b))

        # Identical bytes: fine.
        with self.open([path_a, path_b]) as view:
            self.assertEqual(view.read(0, 12 * BS)[0].data,
                             tiled + pattern * (4 * BS // 4))

        # Different pattern: conflict on the first differing byte.
        path_c = self.path()
        (self.build()
         .dont_care(4)
         .fill(b'\xde\xad\xbe\xee', 8)
         .dont_care(4)
         .build(path_c))

        with self.assertRaises(bincopy.SparseConflictError) as cm:
            self.open([path_a, path_c])
        self.assertEqual(cm.exception.offset, 4 * BS + 3)

    def test_order_independence(self):
        pattern = b'\x11\x22\x33\x44'
        head_a = data(b'head-a', 6 * BS)

        path_a = self.path()
        (self.build()
         .raw(head_a)                  # blocks 0..5
         .fill(pattern, 4)             # blocks 6..9
         .dont_care(6)                 # blocks 10..15
         .build(path_a))

        # Volume B provides blocks 2..11 as RAW; the bytes overlapping
        # A are identical, the rest is new.
        data_b = (head_a[2 * BS:]
                  + pattern * (4 * BS // 4)
                  + data(b'tail-b', 2 * BS))
        path_b = self.path()
        (self.build()
         .dont_care(2)
         .raw(data_b)
         .dont_care(4)
         .build(path_b))

        rng = random.Random(7)
        windows = [(0, 16 * BS)]
        for _ in range(100):
            offset = rng.randrange(0, 16 * BS)
            length = rng.randrange(0, 16 * BS - offset + 1)
            windows.append((offset, length))

        with self.open([path_a, path_b]) as view_ab, \
                self.open([path_b, path_a]) as view_ba:
            for offset, length in windows:
                self.assertEqual(view_ab.read(offset, length),
                                 view_ba.read(offset, length),
                                 f'offset {offset} length {length}')

    # -- structural validation ------------------------------------------------

    def test_bad_magic(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        sparsegen.mutate(path, 0, b'\x00')

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.path, path)
        self.assertEqual(cm.exception.offset, 0)

    def test_truncated_header(self):
        path = self.path()
        with open(path, 'wb') as fout:
            fout.write(b'\x3a\xff\x26\xed\x01\x00')

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, 0)

    def test_truncated_chunk_header(self):
        path = self.path()
        (self.build(image_checksum=False, final_crc_chunk=False)
         .dont_care(16)
         .build(path))
        sparsegen.mutate(path, 0, b'')  # no-op, keeps helper symmetry
        os.truncate(path, 28 + 5)

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, 28)

    def test_truncated_chunk_data(self):
        path = self.path()
        (self.build(image_checksum=False, final_crc_chunk=False)
         .raw(data(b'a', 16 * BS))
         .build(path))
        os.truncate(path, 28 + 12 + 100)

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, 28)

    def test_raw_total_size_mismatch(self):
        path = self.path()
        self.build().raw(data(b'a', 16 * BS)).build(path)
        # total_sz of the RAW chunk (first chunk, at offset 28 + 8).
        sparsegen.mutate(path, 28 + 8, struct.pack('<I', 12 + 16 * BS - 4))

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, 28)

    def test_fill_total_size_mismatch(self):
        path = self.path()
        self.build().fill(b'\x01\x02\x03\x04', 16).build(path)
        sparsegen.mutate(path, 28 + 8, struct.pack('<I', 12))

        with self.assertRaises(bincopy.SparseFormatError):
            self.open([path])

    def test_dont_care_total_size_mismatch(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        sparsegen.mutate(path, 28 + 8, struct.pack('<I', 16))

        with self.assertRaises(bincopy.SparseFormatError):
            self.open([path])

    def test_crc32_chunk_with_blocks(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        size = sparsegen.file_size(path)
        # chunk_sz of the trailing CRC32 chunk (last 16 bytes).
        sparsegen.mutate(path, size - 16 + 4, struct.pack('<I', 1))

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, size - 16)

    def test_unknown_chunk_type(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        sparsegen.mutate(path, 28, struct.pack('<H', 0xcac5))

        with self.assertRaises(bincopy.SparseFormatError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, 28)

    def test_block_count_mismatch(self):
        for declared in (15, 17):
            path = self.path()
            (self.build(declared_total_blocks=declared)
             .dont_care(16)
             .build(path))

            with self.assertRaises(bincopy.SparseFormatError) as cm:
                self.open([path])
            self.assertEqual(cm.exception.offset, 0)

    def test_unsupported_major_version(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        sparsegen.mutate(path, 4, struct.pack('<H', 2))

        with self.assertRaises(bincopy.SparseFormatError):
            self.open([path])

    def test_minor_version_lenient(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        sparsegen.mutate(path, 6, struct.pack('<H', 1))

        with self.open([path]) as view:
            self.assertEqual(view.logical_size, 16 * BS)

    def test_block_size_not_multiple_of_four(self):
        path = self.path()
        self.build().dont_care(16).build(path)
        sparsegen.mutate(path, 12, struct.pack('<I', 4097))

        with self.assertRaises(bincopy.SparseFormatError):
            self.open([path])

    def test_header_sizes(self):
        # Larger headers with padding are skipped.
        path = self.path()
        (self.build(file_header_size=32, chunk_header_size=16)
         .raw(data(b'a', 16 * BS))
         .build(path))

        with self.open([path]) as view:
            self.assertEqual(view.read(0, 16 * BS)[0].data,
                             data(b'a', 16 * BS))

        # Smaller than the fixed part: rejected.
        path = self.path()
        (self.build(file_header_size=24)
         .dont_care(16)
         .build(path))

        with self.assertRaises(bincopy.SparseFormatError):
            self.open([path])

        path = self.path()
        (self.build(chunk_header_size=8)
         .dont_care(16)
         .build(path))

        with self.assertRaises(bincopy.SparseFormatError):
            self.open([path])

    # -- checksums -----------------------------------------------------------

    def test_bad_image_checksum(self):
        path = self.path()
        (self.build(final_crc_chunk=False)
         .raw(data(b'a', 16 * BS))
         .build(path))
        # Corrupt the data; the non-zero header checksum must catch it.
        sparsegen.mutate(path, sparsegen.file_size(path) - 1, b'\xff')

        with self.assertRaises(bincopy.SparseChecksumError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.path, path)
        self.assertEqual(cm.exception.offset, 0)

    def test_bad_crc32_chunk(self):
        path = self.path()
        self.build().raw(data(b'a', 16 * BS)).build(path)
        size = sparsegen.file_size(path)
        # Corrupt the stored CRC32 value itself.
        with open(path, 'r+b') as fin:
            fin.seek(size - 4)
            stored = struct.unpack('<I', fin.read(4))[0]
        sparsegen.mutate(path, size - 4, struct.pack('<I', stored ^ 1))

        with self.assertRaises(bincopy.SparseChecksumError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, size - 16)

    def test_mid_file_crc32_chunk(self):
        head = data(b'head', 4 * BS)
        tail = data(b'tail', 4 * BS)

        path = self.path()
        (self.build()
         .raw(head)
         .crc32_chunk()
         .fill(b'\x01\x02\x03\x04', 4)
         .dont_care(4)
         .raw(tail)
         .build(path))

        with self.open([path]) as view:
            self.assertEqual(view.read(0, 4 * BS)[0].data, head)
            self.assertEqual(view.read(12 * BS, 4 * BS)[0].data, tail)

        # Corruption before the mid-file CRC32 chunk is reported there.
        path = self.path()
        (self.build()
         .raw(head)
         .crc32_chunk()
         .fill(b'\x01\x02\x03\x04', 4)
         .dont_care(4)
         .raw(tail)
         .build(path))
        sparsegen.mutate(path, 28 + 12, b'\xff')

        with self.assertRaises(bincopy.SparseChecksumError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, 28 + 12 + 4 * BS)

        # Corruption after it is reported at the trailing CRC32 chunk.
        path = self.path()
        (self.build()
         .raw(head)
         .crc32_chunk()
         .fill(b'\x01\x02\x03\x04', 4)
         .dont_care(4)
         .raw(tail)
         .build(path))
        size = sparsegen.file_size(path)
        sparsegen.mutate(path, size - 16 - 1, b'\xff')

        with self.assertRaises(bincopy.SparseChecksumError) as cm:
            self.open([path])
        self.assertEqual(cm.exception.offset, size - 16)

    def test_no_checksums_opens(self):
        path = self.path()
        (self.build(image_checksum=False, final_crc_chunk=False)
         .raw(data(b'a', 16 * BS))
         .build(path))

        with self.open([path]) as view:
            self.assertEqual(view.read(0, 16 * BS)[0].data,
                             data(b'a', 16 * BS))

    # -- set-level validation --------------------------------------------------

    def test_volume_mismatch(self):
        path_a = self.path()
        self.build().dont_care(16).build(path_a)

        path_b = self.path()
        self.build(block_size=2 * BS, total_blocks=8).dont_care(8).build(path_b)

        with self.assertRaises(bincopy.SparseVolumeMismatchError):
            self.open([path_a, path_b])

        path_c = self.path()
        self.build(total_blocks=8).dont_care(8).build(path_c)

        with self.assertRaises(bincopy.SparseVolumeMismatchError):
            self.open([path_a, path_c])

    def test_failed_open_then_valid_open(self):
        path_a = self.path()
        (self.build()
         .raw(data(b'a', 8 * BS))
         .dont_care(8)
         .build(path_a))

        bad = self.path()
        (self.build()
         .dont_care(8)
         .raw(data(b'b', 8 * BS))
         .build(bad))
        sparsegen.mutate(bad, sparsegen.file_size(bad) - 16 - 1, b'\xff')

        with self.assertRaises(bincopy.SparseChecksumError):
            self.open([path_a, bad])

        # The same process can still open and read a valid set.
        good = self.path()
        (self.build()
         .dont_care(8)
         .raw(data(b'b', 8 * BS))
         .build(good))

        with self.open([path_a, good]) as view:
            self.assertEqual(view.read(0, 8 * BS)[0].data,
                             data(b'a', 8 * BS))
            self.assertEqual(view.read(8 * BS, 8 * BS)[0].data,
                             data(b'b', 8 * BS))

    # -- read contract ---------------------------------------------------------

    def test_read_clipping_and_empty(self):
        path = self.path()
        self.build().raw(data(b'a', 16 * BS)).build(path)

        with self.open([path]) as view:
            segments = view.read(16 * BS - 100, 500)
            self.assertEqual(len(segments), 1)
            self.assertEqual(segments[0].offset, 16 * BS - 100)
            self.assertEqual(segments[0].length, 100)

            self.assertEqual(view.read(16 * BS, 10), [])
            self.assertEqual(view.read(16 * BS + 1000, 10), [])
            self.assertEqual(view.read(0, 0), [])

    def test_read_negative_raises(self):
        path = self.path()
        self.build().dont_care(16).build(path)

        with self.open([path]) as view:
            with self.assertRaises(ValueError):
                view.read(-1, 5)
            with self.assertRaises(ValueError):
                view.read(0, -1)
            with self.assertRaises(TypeError):
                view.read(0.5, 1)
            with self.assertRaises(TypeError):
                view.read(0, 1.5)

    def test_close_and_context_manager(self):
        path = self.path()
        self.build().dont_care(16).build(path)

        view = self.open([path])
        self.assertFalse(view.closed)
        view.close()
        self.assertTrue(view.closed)

        with self.assertRaises(ValueError):
            view.read(0, 1)

        with self.open([path]) as view2:
            self.assertEqual(view2.logical_size, 16 * BS)
        self.assertTrue(view2.closed)

    def test_empty_image(self):
        path = self.path()
        self.build(total_blocks=0).build(path)

        with self.open([path]) as view:
            self.assertEqual(view.logical_size, 0)
            self.assertEqual(view.read(0, 10), [])

    def test_invalid_paths_argument(self):
        with self.assertRaises(ValueError):
            self.open([])

        with self.assertRaises(TypeError):
            self.open(self.path())

    def test_segment_attributes(self):
        path = self.path()
        self.build().raw(data(b'a', 4 * BS)).dont_care(12).build(path)

        with self.open([path]) as view:
            first, second = view.read(0, 16 * BS)
            self.assertEqual(first.offset, 0)
            self.assertEqual(first.length, 4 * BS)
            self.assertEqual(first.data, data(b'a', 4 * BS))
            self.assertEqual(second.offset, 4 * BS)
            self.assertEqual(second.length, 12 * BS)
            self.assertIsNone(second.data)


if __name__ == '__main__':
    unittest.main()
