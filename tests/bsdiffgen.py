"""Helpers to build and apply BSDIFF40 patches for the test suite.

This is test tooling, not part of the library.  The writer produces the
same layout bsdiff 4.x produces: an 8 byte magic, three 8 byte
sign-magnitude integers (control length, diff length, target length)
and three separate bzip2 streams.  The applier follows the BSDIFF40
semantics, including zero bytes for old image positions outside the
image.
"""

import bz2
import os
import struct

HEADER = struct.Struct('<8sqqq')


def encode_int(value):
    if value < 0:
        encoded = (-value) | (1 << 63)
    else:
        encoded = value
    return encoded.to_bytes(8, 'little')


def decode_int(raw):
    value = int.from_bytes(raw, 'little')
    magnitude = value & ((1 << 63) - 1)
    return -magnitude if value >> 63 else magnitude


def record(diff_length, extra_length, old_seek):
    return (encode_int(diff_length)
            + encode_int(extra_length)
            + encode_int(old_seek))


def write_patch(path, target_size, records, diff_data, extra_data):
    """Write one patch from record bytes and raw payload bytes."""

    control = bz2.compress(b''.join(records), 1)
    diff = bz2.compress(diff_data, 1)
    extra = bz2.compress(extra_data, 1)

    with open(path, 'wb') as fout:
        fout.write(HEADER.pack(b'BSDIFF40',
                               len(control),
                               len(diff),
                               target_size))
        fout.write(control)
        fout.write(diff)
        fout.write(extra)

    return path


def sections(path):
    """Return ``(target_size, records, diff_data, extra_data)``.

    Decodes a patch with the standard semantics and validates it, so
    tests can inspect a composed patch.
    """

    with open(path, 'rb') as fin:
        data = fin.read()

    magic, control_length, diff_length, target_size = HEADER.unpack(
        data[:32])
    assert magic == b'BSDIFF40'

    control_start = 32
    diff_start = control_start + control_length
    extra_start = diff_start + diff_length

    control = bz2.decompress(data[control_start:diff_start])
    records = [tuple(decode_int(control[index + offset:index + offset + 8])
                     for offset in (0, 8, 16))
               for index in range(0, len(control), 24)]

    assert sum(item[0] + item[1] for item in records) == target_size
    assert sum(item[0] for item in records) == len(
        bz2.decompress(data[diff_start:extra_start]))
    assert sum(item[1] for item in records) == len(
        bz2.decompress(data[extra_start:]))

    return (target_size,
            records,
            bz2.decompress(data[diff_start:extra_start]),
            bz2.decompress(data[extra_start:]))


def _add_bytes(left, right):
    """Byte-wise addition modulo 256, vectorised through one integer."""

    size = len(left)

    if size == 0:
        return b''

    ones = ((1 << (8 * size)) - 1) // 255
    mask7 = 0x7F * ones
    mask8 = 0x80 * ones

    a = int.from_bytes(left, 'little')
    b = int.from_bytes(right, 'little')
    summed = (a & mask7) + (b & mask7)
    carry = ((summed >> 7) & ones) << 7

    return ((summed & mask7) | ((carry ^ (a ^ b)) & mask8)).to_bytes(
        size, 'little')


def apply_patch(old, path, block=1 << 20):
    """Apply a BSDIFF40 patch to `old` bytes, as bspatch would."""

    target_size, records, diff_data, extra_data = sections(path)
    new = bytearray(target_size)
    old_position = 0
    new_position = 0
    diff_position = 0
    extra_position = 0

    for diff_length, extra_length, old_seek in records:
        written = 0

        while written < diff_length:
            count = min(block, diff_length - written)
            data = diff_data[diff_position + written:
                             diff_position + written + count]
            start = old_position + written
            end = start + count

            new_data = bytearray(data)

            if start < len(old) and end > 0:
                low = max(0, start)
                high = min(len(old), end)
                new_data[low - start:high - start] = _add_bytes(
                    data[low - start:high - start], old[low:high])

            new[new_position + written:
                new_position + written + count] = new_data
            written += count

        new_position += diff_length
        diff_position += diff_length

        new[new_position:new_position + extra_length] = \
            extra_data[extra_position:extra_position + extra_length]
        new_position += extra_length
        extra_position += extra_length
        old_position += diff_length + old_seek

    return bytes(new)


def random_payload(seed, size, block=1 << 20):
    """Yield incompressible bytes in pieces of at most `block` bytes."""

    import random
    rng = random.Random(seed)
    position = 0

    while position < size:
        count = min(block, size - position)
        yield rng.randbytes(count)
        position += count


def does_not_compress(size):
    """Bytes that bzip2 cannot compress well, as one piece."""

    import random
    return random.Random(size).randbytes(size)


def build_streamed_patch(path, work_directory, name, target_size, records,
                         diff_pieces, extra_pieces):
    """Write a large patch without holding its payloads in memory."""

    pieces = {'control': [[b''.join(records)]],
              'diff': diff_pieces,
              'extra': extra_pieces}
    section_paths = {}

    for section, items in pieces.items():
        section_path = os.path.join(work_directory, name + '-' + section)
        compressor = bz2.BZ2Compressor(1)

        with open(section_path, 'wb', buffering=0) as fout:
            for item in items:
                for piece in item:
                    compressed = compressor.compress(piece)
                    if compressed:
                        fout.write(compressed)

            compressed = compressor.flush()
            if compressed:
                fout.write(compressed)

        section_paths[section] = section_path

    sizes = {section: os.path.getsize(section_paths[section])
             for section in section_paths}

    with open(path, 'wb', buffering=0) as fout:
        fout.write(HEADER.pack(b'BSDIFF40',
                               sizes['control'],
                               sizes['diff'],
                               target_size))

        for section in ('control', 'diff', 'extra'):
            with open(section_paths[section], 'rb', buffering=0) as fin:
                while True:
                    piece = fin.read(1 << 20)
                    if not piece:
                        break
                    fout.write(piece)

    return path
