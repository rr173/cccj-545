"""Mangling of various file formats that conveys binary information
(Motorola S-Record, Intel HEX, TI-TXT and binary files).

"""

import re
import copy
import binascii
import string
import sys
import os
import json
import struct
import shutil
import tempfile
import argparse
import bz2
import zlib
import operator
from array import array
from bisect import bisect_left
from bisect import bisect_right
from collections import namedtuple
from io import StringIO
from io import BytesIO

from humanfriendly import format_size
from argparse_addons import Integer
from elftools.elf.elffile import ELFFile
from elftools.elf.constants import SH_FLAGS


__author__ = 'Erik Moqvist'
__version__ = '20.1.1'


DEFAULT_WORD_SIZE_BITS = 8

# Intel hex types.
IHEX_DATA = 0
IHEX_END_OF_FILE = 1
IHEX_EXTENDED_SEGMENT_ADDRESS = 2
IHEX_START_SEGMENT_ADDRESS = 3
IHEX_EXTENDED_LINEAR_ADDRESS = 4
IHEX_START_LINEAR_ADDRESS = 5

# TI-TXT defines
TI_TXT_BYTES_PER_LINE = 16


class Error(Exception):
    """Bincopy base exception.

    """

    pass


class UnsupportedFileFormatError(Error):

    def __str__(self):
        return 'Unsupported file format.'


class AddDataError(Error):
    pass


# UF2 (USB Flashing Format) constants.  A UF2 file is a sequence of
# fixed-size 512 byte blocks.  See https://github.com/microsoft/uf2.
UF2_BLOCK_SIZE = 512
UF2_HEADER_SIZE = 32
UF2_DATA_SIZE = 476
UF2_MAGIC_START0 = 0x0A324655  # b'UF2\n' in little-endian byte order.
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_MAGIC_START_BYTES = struct.pack('<II',
                                   UF2_MAGIC_START0,
                                   UF2_MAGIC_START1)

UF2_FLAG_NOT_MAIN_FLASH = 0x00000001
UF2_FLAG_FILE_CONTAINER = 0x00001000
UF2_FLAG_FAMILY_ID_PRESENT = 0x00002000
UF2_FLAG_MD5_CHECKSUM = 0x00004000
UF2_FLAG_EXTENSION_TAGS = 0x00008000
UF2_SCOPE_EXCLUDED_FLAGS = (UF2_FLAG_NOT_MAIN_FLASH
                            | UF2_FLAG_FILE_CONTAINER
                            | UF2_FLAG_MD5_CHECKSUM
                            | UF2_FLAG_EXTENSION_TAGS)

FLASH_SECTOR_SIZE = 4096
UINT32_MAX = 0xFFFFFFFF
UINT32_ADDRESS_SPACE_SIZE = 0x100000000


class UF2Error(Error):
    """Base class for offline UF2 validation and planning errors."""


class UF2FormatError(UF2Error):
    """A UF2 file has a structural error at a particular block."""


class UF2ValidationError(UF2Error):
    """The decoded blocks do not satisfy the board-family contract."""


class UF2PlanError(UF2Error):
    """A flash plan cannot be generated from the two UF2 sources."""


UF2Block = namedtuple(
    'UF2Block',
    [
        'index',
        'offset',
        'flags',
        'address',
        'payload_size',
        'block_number',
        'total_blocks',
        'family_id',
        'payload',
    ])


class UF2FlashPlan(namedtuple(
        'UF2FlashPlanBase',
        [
            'output_directory',
            'erase_sectors',
            'json_path',
            'hex_path',
            'update_file',
            'readback_file',
            'family_id',
            'writable_ranges',
            'update_block_count',
            'readback_block_count',
        ])):
    """Result of :func:`create_uf2_flash_plan`.

    Attribute access is the primary API.  String indexing and common
    path/address aliases are also supported for callers that prefer
    mapping-style access.
    """

    __slots__ = ()

    @property
    def erase_addresses(self):
        return self.erase_sectors

    @property
    def json_file(self):
        return self.json_path

    @property
    def hex_file(self):
        return self.hex_path

    @property
    def output_dir(self):
        return self.output_directory

    def to_dict(self):
        return {
            'output_directory': self.output_directory,
            'erase_sectors': list(self.erase_sectors),
            'json_path': self.json_path,
            'hex_path': self.hex_path,
            'update_file': self.update_file,
            'readback_file': self.readback_file,
            'family_id': self.family_id,
            'writable_ranges': [list(item) for item in self.writable_ranges],
            'update_block_count': self.update_block_count,
            'readback_block_count': self.readback_block_count,
        }

    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                return getattr(self, key)
            except AttributeError:
                raise KeyError(key)
        return super().__getitem__(key)


UF2Exception = UF2Error
UF2DecodeError = UF2FormatError


def _uf2_location(filename, block_index, offset=None):
    if offset is None:
        offset = block_index * UF2_BLOCK_SIZE
    return (f"{filename}: UF2 block #{block_index} "
            f"(byte offset 0x{offset:x})")


def iter_uf2_blocks(source, filename=None):
    """Yield structurally validated :class:`UF2Block` objects.

    `source` is either a path-like object or a binary file-like object.
    The parser is streaming: only one 512 byte block and its payload are
    resident at a time.

    Structural errors raise :class:`UF2FormatError` with the file name,
    zero-based block ordinal and byte offset.
    """

    close_after = False

    if hasattr(source, 'read'):
        fin = source
        if filename is None:
            filename = getattr(fin, 'name', '<uf2-stream>')
    else:
        filename = os.fspath(source) if filename is None else filename
        fin = open(filename, 'rb')
        close_after = True

    try:
        block_index = 0

        while True:
            block = fin.read(UF2_BLOCK_SIZE)

            if not block:
                break

            offset = block_index * UF2_BLOCK_SIZE

            if len(block) != UF2_BLOCK_SIZE:
                raise UF2FormatError(
                    f"{_uf2_location(filename, block_index, offset)} is "
                    f"truncated: expected {UF2_BLOCK_SIZE} bytes, got "
                    f"{len(block)}")

            magic_start0, magic_start1 = struct.unpack_from('<II', block, 0)
            magic_end = struct.unpack_from('<I', block,
                                           UF2_BLOCK_SIZE - 4)[0]

            if (magic_start0 != UF2_MAGIC_START0
                    or magic_start1 != UF2_MAGIC_START1
                    or magic_end != UF2_MAGIC_END):
                raise UF2FormatError(
                    f"{_uf2_location(filename, block_index, offset)} has a "
                    f"bad UF2 magic number (start=0x{magic_start0:08x}/"
                    f"0x{magic_start1:08x}, end=0x{magic_end:08x}; expected "
                    f"0x{UF2_MAGIC_START0:08x}/0x"
                    f"{UF2_MAGIC_START1:08x}/0x{UF2_MAGIC_END:08x})")

            (flags,
             address,
             payload_size,
             block_number,
             total_blocks,
             family_id) = struct.unpack_from('<6I', block, 8)

            if payload_size > UF2_DATA_SIZE:
                raise UF2FormatError(
                    f"{_uf2_location(filename, block_index, offset)} declares "
                    f"payload length {payload_size} bytes, which is outside "
                    f"the valid range 0..{UF2_DATA_SIZE}")

            payload = bytes(block[UF2_HEADER_SIZE:
                                   UF2_HEADER_SIZE + payload_size])

            yield UF2Block(index=block_index,
                           offset=offset,
                           flags=flags,
                           address=address,
                           payload_size=payload_size,
                           block_number=block_number,
                           total_blocks=total_blocks,
                           family_id=family_id,
                           payload=payload)

            block_index += 1
    finally:
        if close_after:
            fin.close()


def read_uf2_blocks(filename, family_id=None, ordinary_only=True):
    """Read all UF2 blocks into a list.

    This convenience API is intended for small files and tests.  Large
    planning workloads use the streaming/internal preparation path and do
    not retain all payloads.  When `family_id` is not ``None``, only
    blocks carrying the matching family-present identifier are returned.
    """

    blocks = []

    for block in iter_uf2_blocks(filename):
        if family_id is not None:
            if not (block.flags & UF2_FLAG_FAMILY_ID_PRESENT):
                continue
            if block.family_id != family_id:
                continue
        if ordinary_only and (block.flags & UF2_SCOPE_EXCLUDED_FLAGS):
            continue
        blocks.append(block)

    return blocks


def is_uf2_data(data):
    """Return ``True`` if given bytes begin with the UF2 start magic."""

    return isinstance(data, (bytes, bytearray, memoryview)) and \
        bytes(data[:8]) == UF2_MAGIC_START_BYTES


def parse_writable_ranges(writable_range):
    """Normalize a writable range specification.

    Accepted forms are one ``(start, end_exclusive)`` pair, a sequence
    of such pairs, or a range string such as ``0x08000000:0x09000000``.
    The returned tuple contains sorted, normalized ``(start, end)``
    pairs.  Both endpoints must be aligned to a 4 KiB flash sector.
    """

    if writable_range is None:
        raise UF2PlanError('a writable address range is required')

    ranges = []

    if isinstance(writable_range, str):
        text = writable_range.strip()
        parts = re.split(r'\s*(?:\:|(?:\.\.)|-)\s*', text, maxsplit=1)
        if len(parts) != 2:
            raise UF2PlanError(
                f"invalid writable range {writable_range!r}; expected "
                "'START:END'")
        ranges.append((_parse_address(parts[0]), _parse_address(parts[1])))
    elif isinstance(writable_range, dict):
        if 'ranges' in writable_range:
            return parse_writable_ranges(writable_range['ranges'])
        start = writable_range.get('start', writable_range.get('minimum'))
        end = writable_range.get('end', writable_range.get('maximum'))
        ranges.append((_parse_address(start), _parse_address(end)))
    elif isinstance(writable_range, (tuple, list)):
        if (len(writable_range) == 2
                and isinstance(writable_range[0], (int, str))
                and isinstance(writable_range[1], (int, str))):
            ranges.append((_parse_address(writable_range[0]),
                           _parse_address(writable_range[1])))
        else:
            for item in writable_range:
                if isinstance(item, dict):
                    ranges.extend(parse_writable_ranges(item))
                elif isinstance(item, (tuple, list)) and len(item) == 2:
                    ranges.append((_parse_address(item[0]),
                                    _parse_address(item[1])))
                else:
                    raise UF2PlanError(
                        f"invalid writable range entry {item!r}")
    else:
        raise UF2PlanError(
            f"unsupported writable range type {type(writable_range).__name__}")

    normalized = []
    for start, end in ranges:
        if not (0 <= start < end <= UINT32_ADDRESS_SPACE_SIZE):
            raise UF2PlanError(
                f"writable range 0x{start:08x}..0x{end:08x} is outside "
                f"the 32-bit byte address space")
        if (start % FLASH_SECTOR_SIZE != 0
                or end % FLASH_SECTOR_SIZE != 0):
            raise UF2PlanError(
                f"writable range 0x{start:08x}..0x{end:08x} is not aligned "
                f"to {FLASH_SECTOR_SIZE} byte sectors")
        normalized.append((start, end))

    if not normalized:
        raise UF2PlanError('at least one writable address range is required')

    return tuple(sorted(normalized))


def _parse_address(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            raise UF2PlanError(f"invalid address {value!r}")
    raise UF2PlanError(f"invalid address {value!r}")


def _range_contains(ranges, start, end):
    return any(range_start <= start and end <= range_end
               for range_start, range_end in ranges)


def _format_addresses(addresses, limit=20):
    addresses = sorted(addresses)
    if len(addresses) <= limit:
        return ', '.join(f'0x{address:08x}' for address in addresses)
    shown = ', '.join(f'0x{address:08x}' for address in addresses[:limit])
    return (f'{shown}, ... ({len(addresses)} addresses total; '
            f'first {limit} shown)')


def _read_file_at(path, offset, size):
    # Use pread so repeated diagnostic reads do not depend on Python
    # buffered seek/read behaviour for randomly ordered UF2 blocks.
    fd = os.open(path, os.O_RDONLY)
    try:
        data = os.pread(fd, size, offset)
        if len(data) < size:
            data += b'\x00' * (size - len(data))
        return data
    finally:
        os.close(fd)


def _read_at_handle(fin, offset, size):
    data = os.pread(fin.fileno(), size, offset)
    if len(data) < size:
        data += b'\x00' * (size - len(data))
    return data


def _read_sector(fin, sector_start):
    fin.seek(sector_start)
    data = fin.read(FLASH_SECTOR_SIZE)
    if len(data) < FLASH_SECTOR_SIZE:
        # Sparse temporary images read as zero in holes.  The separate
        # coverage file decides whether a byte is actually present.
        data += b'\x00' * (FLASH_SECTOR_SIZE - len(data))
    return data


class IntelHexWriter:
    """Stream a standard Intel HEX file without building a large image."""

    def __init__(self, filename, data_bytes_per_record=32):
        self.filename = filename
        self.data_bytes_per_record = data_bytes_per_record
        self._fh = open(filename, 'w', encoding='ascii', newline='\n')
        self._upper_address = 0

    def close(self):
        if self._fh is not None:
            self._fh.write(pack_ihex(IHEX_END_OF_FILE, 0, 0, b''))
            self._fh.write('\n')
            self._fh.close()
            self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.close()
        else:
            if self._fh is not None:
                self._fh.close()
                self._fh = None
        return False

    def write(self, address, data):
        if not data:
            return

        data = bytes(data)
        offset = 0

        while offset < len(data):
            current_address = address + offset
            upper = current_address >> 16

            if upper != self._upper_address:
                self._fh.write(pack_ihex(IHEX_EXTENDED_LINEAR_ADDRESS,
                                          0,
                                          2,
                                          upper.to_bytes(2, 'big')))
                self._fh.write('\n')
                self._upper_address = upper

            low_address = current_address & 0xFFFF
            chunk_size = min(self.data_bytes_per_record,
                             len(data) - offset,
                             0x10000 - low_address)
            chunk = data[offset:offset + chunk_size]
            self._fh.write(pack_ihex(IHEX_DATA,
                                      low_address,
                                      len(chunk),
                                      chunk))
            self._fh.write('\n')
            offset += chunk_size


UF2SourceImage = namedtuple(
    'UF2SourceImage',
    [
        'path',
        'family_id',
        'total_blocks',
        'block_count',
        'sector_starts',
        'data_path',
        'coverage_path',
    ])


def _normalize_family_id(family_id):
    if isinstance(family_id, str):
        family_id = int(family_id.strip(), 0)

    if isinstance(family_id, bool) or not isinstance(family_id, int):
        raise UF2PlanError(
            f"board family ID must be an integer, got {family_id!r}")

    if not 0 <= family_id <= UINT32_MAX:
        raise UF2PlanError(
            f"board family ID 0x{family_id:x} is outside the 32-bit range")

    return family_id


def _format_numbers(numbers, limit=20):
    numbers = sorted(numbers)
    if len(numbers) <= limit:
        return ', '.join(str(number) for number in numbers)
    shown = ', '.join(str(number) for number in numbers[:limit])
    return f'{shown}, ... ({len(numbers)} numbers total; first {limit} shown)'


def _is_ordinary_target_block(block, family_id):
    return (bool(block.flags & UF2_FLAG_FAMILY_ID_PRESENT)
            and block.family_id == family_id
            and not (block.flags & UF2_SCOPE_EXCLUDED_FLAGS))


def _prepare_uf2_source(path, family_id, writable_ranges, workdir, label):
    """Validate one UF2 source and build sorted 4 KiB sector images.

    The source is streamed once for structural and board-family checks.
    Compact block metadata is then sorted by address and used to write
    one contiguous 4 KiB data record plus one coverage record for every
    touched sector.  This keeps the working set small and avoids random
    reads from large sparse images.
    """

    path = os.fspath(path)
    family_id = _normalize_family_id(family_id)

    if not os.path.isfile(path):
        raise UF2PlanError(f"UF2 file does not exist or is not a file: {path}")

    file_size = os.path.getsize(path)
    data_path = os.path.join(workdir, f'{label}.sector-data.bin')
    coverage_path = os.path.join(workdir, f'{label}.sector-coverage.bin')

    rec_start = array('I')
    rec_length = array('H')
    rec_number = array('I')
    rec_offset = array('Q')

    declared_total = None
    seen = None
    first_offset = None
    first_address = None
    first_length = None
    first_info = None
    seen_numbers = None
    sector_set = set()
    target_block_count = 0

    for block in iter_uf2_blocks(path):
        if not _is_ordinary_target_block(block, family_id):
            # Other board families and out-of-scope container/non-flash
            # blocks are still structurally parsed by iter_uf2_blocks(),
            # but are not part of this board-family plan.
            continue

        target_block_count += 1
        total_blocks = block.total_blocks

        if declared_total is None:
            if total_blocks == 0:
                raise UF2ValidationError(
                    f"{_uf2_location(path, block.index, block.offset)}: "
                    "current board family declares total block count 0")

            declared_total = total_blocks
            physical_block_count = file_size // UF2_BLOCK_SIZE

            if total_blocks <= physical_block_count:
                seen = bytearray(total_blocks)
                first_offset = array('Q', [0]) * total_blocks
                first_address = array('I', [0]) * total_blocks
                first_length = array('H', [0]) * total_blocks
            else:
                seen_numbers = set()
                first_info = {}
        elif total_blocks != declared_total:
            raise UF2ValidationError(
                f"{path}: current family 0x{family_id:08x} blocks declare "
                f"different total block counts: block number "
                f"{block.block_number} at {_uf2_location(path, block.index, block.offset)} "
                f"declares {total_blocks}, while the first current-family "
                f"block declared {declared_total}")

        block_number = block.block_number

        if block_number >= declared_total:
            raise UF2ValidationError(
                f"{_uf2_location(path, block.index, block.offset)}: block "
                f"number {block_number} is outside 0.."
                f"{declared_total - 1} for family 0x{family_id:08x}")

        # Repeated block numbers must have identical address and payload.
        if seen is not None:
            if seen[block_number] == 0:
                seen[block_number] = 1
                first_offset[block_number] = block.offset
                first_address[block_number] = block.address
                first_length[block_number] = block.payload_size
            else:
                if (first_address[block_number] != block.address
                        or first_length[block_number]
                        != block.payload_size):
                    first_off = first_offset[block_number]
                    raise UF2ValidationError(
                        f"{path}: duplicate block number {block_number} has "
                        f"conflicting location/content metadata: first at "
                        f"{_uf2_location(path, first_off // UF2_BLOCK_SIZE, first_off)} "
                        f"address=0x{first_address[block_number]:08x}, "
                        f"payload_length={first_length[block_number]}; "
                        f"repeat at {_uf2_location(path, block.index, block.offset)} "
                        f"address=0x{block.address:08x}, "
                        f"payload_length={block.payload_size}")

                first_payload = _read_file_at(
                    path,
                    first_offset[block_number] + UF2_HEADER_SIZE,
                    first_length[block_number])

                if first_payload != block.payload:
                    first_off = first_offset[block_number]
                    raise UF2ValidationError(
                        f"{path}: duplicate block number {block_number} has "
                        f"different payloads at "
                        f"{_uf2_location(path, first_off // UF2_BLOCK_SIZE, first_off)} "
                        f"and {_uf2_location(path, block.index, block.offset)}; "
                        "a repeated block number must declare the same "
                        "address and the same effective payload")
        else:
            if block_number not in first_info:
                first_info[block_number] = (
                    block.offset, block.address, block.payload_size)
                seen_numbers.add(block_number)
            else:
                first_off, first_addr, first_len = first_info[block_number]
                if first_addr != block.address or first_len != block.payload_size:
                    raise UF2ValidationError(
                        f"{path}: duplicate block number {block_number} has "
                        "conflicting location/content metadata")
                first_payload = _read_file_at(
                    path, first_off + UF2_HEADER_SIZE, first_len)
                if first_payload != block.payload:
                    raise UF2ValidationError(
                        f"{path}: duplicate block number {block_number} has "
                        "different payloads")

        start = block.address
        length = block.payload_size
        end = start + length

        if not _range_contains(writable_ranges, start, end):
            raise UF2ValidationError(
                f"{path}: {_uf2_location(path, block.index, block.offset)} "
                f"block number {block_number} covers "
                f"0x{start:08x}..0x{end:08x}, which is not completely "
                f"inside writable range(s) "
                + ', '.join(f'0x{a:08x}..0x{b:08x}'
                            for a, b in writable_ranges))

        rec_start.append(start)
        rec_length.append(length)
        rec_number.append(block_number)
        rec_offset.append(block.offset)

        if length:
            first_sector = start // FLASH_SECTOR_SIZE
            last_sector = (end - 1) // FLASH_SECTOR_SIZE
            for sector_number in range(first_sector, last_sector + 1):
                sector_set.add(sector_number * FLASH_SECTOR_SIZE)

    if target_block_count == 0:
        raise UF2ValidationError(
            f"{path}: no ordinary UF2 data block with board family ID "
            f"0x{family_id:08x} and the family-ID-present flag was found")

    # Completeness: every number in [0, declared_total) must occur.
    if seen is not None:
        missing = [number for number, present in enumerate(seen)
                   if not present]
        if missing:
            raise UF2ValidationError(
                f"{path}: current family 0x{family_id:08x} is missing "
                f"{len(missing)} of {declared_total} block(s); missing "
                f"block numbers: {_format_numbers(missing)}")
    else:
        missing_count = declared_total - len(seen_numbers)
        first_missing = []
        number = 0
        while number < declared_total and len(first_missing) < 20:
            if number not in seen_numbers:
                first_missing.append(number)
            number += 1
        raise UF2ValidationError(
            f"{path}: current family 0x{family_id:08x} is missing at least "
            f"{missing_count} of {declared_total} block(s); first missing "
            f"block numbers: {_format_numbers(first_missing)}")

    sector_starts = sorted(sector_set)

    # Packed sort key is ``(start_address << 32) | record_index``.
    ordered_records = [
        (int(rec_start[index]) << 32) | index
        for index in range(len(rec_start))
    ]
    ordered_records.sort()

    source_fh = open(path, 'rb', buffering=0)

    try:
        with open(data_path, 'wb', buffering=1 << 20) as sector_data, \
                open(coverage_path, 'wb', buffering=1 << 20) as sector_coverage:

            for sector_start in sector_starts:
                sector_bytes = bytearray(FLASH_SECTOR_SIZE)
                sector_present = bytearray(FLASH_SECTOR_SIZE)

                # A payload is at most 476 bytes, so only records starting
                # in [sector_start-476, sector_start+4096) can intersect.
                lower_key = max(0,
                                sector_start - UF2_DATA_SIZE) << 32
                upper_key = (sector_start + FLASH_SECTOR_SIZE) << 32
                first_position = bisect_left(ordered_records, lower_key)
                last_position = bisect_left(ordered_records, upper_key)

                for position in range(first_position, last_position):
                    packed_record = ordered_records[position]
                    record_index = packed_record & UINT32_MAX
                    start = packed_record >> 32
                    length = rec_length[record_index]

                    if length == 0:
                        continue

                    end = start + length
                    if end <= sector_start or start >= sector_start + FLASH_SECTOR_SIZE:
                        continue

                    payload = _read_at_handle(
                        source_fh,
                        rec_offset[record_index] + UF2_HEADER_SIZE,
                        length)

                    overlap_start = max(start, sector_start)
                    overlap_end = min(end,
                                       sector_start + FLASH_SECTOR_SIZE)
                    payload_offset = overlap_start - start
                    destination_offset = overlap_start - sector_start
                    overlap_length = overlap_end - overlap_start

                    covered_slice = sector_present[
                        destination_offset:
                        destination_offset + overlap_length]

                    if b'\x01' in covered_slice:
                        for index_in_overlap in range(overlap_length):
                            destination = destination_offset + index_in_overlap
                            new_byte = payload[payload_offset + index_in_overlap]

                            if (sector_present[destination]
                                    and sector_bytes[destination] != new_byte):
                                address = sector_start + destination
                                other_number = None
                                other_location = None
                                other_value = None

                                for earlier_position in range(
                                        first_position, position):
                                    earlier_packed = ordered_records[
                                        earlier_position]
                                    earlier_index = (
                                        earlier_packed & UINT32_MAX)
                                    earlier_start = earlier_packed >> 32
                                    earlier_length = rec_length[
                                        earlier_index]
                                    earlier_end = earlier_start + earlier_length

                                    if not (earlier_start <= address
                                            < earlier_end):
                                        continue

                                    earlier_offset = rec_offset[
                                        earlier_index]
                                    earlier_value = _read_at_handle(
                                        source_fh,
                                        earlier_offset + UF2_HEADER_SIZE
                                        + (address - earlier_start),
                                        1)

                                    if (earlier_value
                                            and earlier_value[0] != new_byte):
                                        other_number = rec_number[
                                            earlier_index]
                                        other_location = _uf2_location(
                                            path,
                                            earlier_offset // UF2_BLOCK_SIZE,
                                            earlier_offset)
                                        other_value = earlier_value[0]
                                        break

                                current_location = _uf2_location(
                                    path,
                                    rec_offset[record_index] // UF2_BLOCK_SIZE,
                                    rec_offset[record_index])

                                if other_number is not None:
                                    other_text = (
                                        f"; conflicting earlier block number "
                                        f"{other_number} at {other_location} "
                                        f"provides 0x{other_value:02x}")
                                else:
                                    other_text = (
                                        f"; already merged byte is "
                                        f"0x{sector_bytes[destination]:02x}")

                                raise UF2ValidationError(
                                    f"{path}: different UF2 block numbers "
                                    f"overlap at address 0x{address:08x} "
                                    f"with inconsistent bytes: block number "
                                    f"{rec_number[record_index]} at "
                                    f"{current_location} provides "
                                    f"0x{new_byte:02x}{other_text}")

                    sector_bytes[destination_offset:
                                  destination_offset + overlap_length] = \
                        payload[payload_offset:payload_offset + overlap_length]
                    sector_present[destination_offset:
                                   destination_offset + overlap_length] = \
                        b'\x01' * overlap_length

                sector_data.write(sector_bytes)
                sector_coverage.write(sector_present)
    finally:
        source_fh.close()

    return UF2SourceImage(
        path=path,
        family_id=family_id,
        total_blocks=declared_total,
        block_count=target_block_count,
        sector_starts=sector_starts,
        data_path=data_path,
        coverage_path=coverage_path)


_SECTOR_BIT_COUNT = FLASH_SECTOR_SIZE * 8
_SECTOR_INTEGER_MASK = (1 << _SECTOR_BIT_COUNT) - 1
_FULL_COVERAGE = b'\x01' * FLASH_SECTOR_SIZE


def _coverage_lane_mask(coverage):
    """Convert per-byte 0/1 coverage to a little-endian byte-lane mask."""

    return int.from_bytes(coverage.replace(b'\x01', b'\xff'), 'little')


def _missing_byte_addresses(sector_start, coverage, required_coverage=None):
    if required_coverage is None:
        return [sector_start + offset
                for offset, present in enumerate(coverage) if not present]

    return [sector_start + offset
            for offset, present in enumerate(coverage)
            if present and not required_coverage[offset]]


def _emit_non_ff_runs(writer, sector_start, target):
    """Write contiguous runs of target bytes that are not erased FF."""

    for match in re.finditer(rb'[^\xff]+', bytes(target)):
        writer.write(sector_start + match.start(),
                     target[match.start():match.end()])


def _emit_changed_runs(writer, sector_start, update_bytes, update_present,
                       readback_bytes, readback_present,
                       update_mask, readback_mask):
    """Write contiguous changed byte runs for a non-erased sector."""

    both_mask = update_mask & readback_mask
    update_valid = int.from_bytes(update_bytes, 'little') & both_mask
    readback_valid = int.from_bytes(readback_bytes, 'little') & both_mask
    changed = (update_valid ^ readback_valid).to_bytes(
        FLASH_SECTOR_SIZE, 'little')

    # A nonzero XOR byte means the corresponding flash byte differs.
    for match in re.finditer(rb'[^\x00]+', changed):
        start = match.start()
        end = match.end()
        writer.write(sector_start + start, update_bytes[start:end])


def _build_plan_artifacts(update, readback, hex_path):
    """Perform the single sector comparison/HEX generation pass.

    Returns ``(erase_sectors, problems)``.  The HEX is streamed to
    `hex_path` (usually a temporary staging file); callers only move it
    into the delivery directory after all checks succeed.
    """

    erase_sectors = []
    problems = []
    readback_index = 0
    readback_sectors = readback.sector_starts

    with IntelHexWriter(hex_path) as writer, \
            open(update.data_path, 'rb', buffering=0) as update_data, \
            open(update.coverage_path, 'rb',
                 buffering=0) as update_coverage, \
            open(readback.data_path, 'rb',
                 buffering=0) as readback_data, \
            open(readback.coverage_path, 'rb',
                 buffering=0) as readback_coverage:

        for sector_index, sector_start in enumerate(update.sector_starts):
            update_bytes = update_data.read(FLASH_SECTOR_SIZE)
            update_present = update_coverage.read(FLASH_SECTOR_SIZE)

            if len(update_bytes) < FLASH_SECTOR_SIZE:
                update_bytes += b'\x00' * (
                    FLASH_SECTOR_SIZE - len(update_bytes))
            if len(update_present) < FLASH_SECTOR_SIZE:
                update_present += b'\x00' * (
                    FLASH_SECTOR_SIZE - len(update_present))

            while (readback_index < len(readback_sectors)
                   and readback_sectors[readback_index] < sector_start):
                readback_index += 1

            if (readback_index < len(readback_sectors)
                    and readback_sectors[readback_index] == sector_start):
                readback_data.seek(readback_index * FLASH_SECTOR_SIZE)
                readback_coverage.seek(
                    readback_index * FLASH_SECTOR_SIZE)
                readback_bytes = readback_data.read(FLASH_SECTOR_SIZE)
                readback_present = readback_coverage.read(
                    FLASH_SECTOR_SIZE)

                if len(readback_bytes) < FLASH_SECTOR_SIZE:
                    readback_bytes += b'\x00' * (
                        FLASH_SECTOR_SIZE - len(readback_bytes))
                if len(readback_present) < FLASH_SECTOR_SIZE:
                    readback_present += b'\x00' * (
                        FLASH_SECTOR_SIZE - len(readback_present))
            else:
                readback_bytes = b'\x00' * FLASH_SECTOR_SIZE
                readback_present = b'\x00' * FLASH_SECTOR_SIZE

            update_mask = _coverage_lane_mask(update_present)
            readback_mask = _coverage_lane_mask(readback_present)
            both_mask = update_mask & readback_mask

            missing_update = _missing_byte_addresses(
                sector_start, update_present, readback_present)

            if missing_update:
                problems.append(
                    f"local readback {readback.path} is missing "
                    f"{len(missing_update)} byte(s) required by the update; "
                    f"missing addresses: "
                    f"{_format_addresses(missing_update)}")

            update_integer = int.from_bytes(update_bytes, 'little')
            readback_integer = int.from_bytes(readback_bytes, 'little')

            # Bits set in the new byte but clear in the current readback
            # are 0 -> 1 transitions and require a 4 KiB erase.
            transition = ((update_integer & ~readback_integer
                           & _SECTOR_INTEGER_MASK) & both_mask)
            needs_erase = bool(transition)

            if needs_erase:
                erase_sectors.append(sector_start)

                missing_readback = _missing_byte_addresses(
                    sector_start, readback_present)

                if missing_readback:
                    problems.append(
                        f"sector starting at 0x{sector_start:08x} requires "
                        "an erase because an update byte needs a 0 -> 1 "
                        "transition, but the complete 4 KiB readback is not "
                        f"available from {readback.path}; missing addresses: "
                        f"{_format_addresses(missing_readback)}")

                # After erase all bytes are FF.  The target is update values
                # where the update covers the byte, otherwise the complete
                # readback value (calibration preservation).
                if update_present == _FULL_COVERAGE:
                    target = update_bytes
                else:
                    target = bytearray(readback_bytes)
                    for offset, present in enumerate(update_present):
                        if present:
                            target[offset] = update_bytes[offset]

                _emit_non_ff_runs(writer, sector_start, target)
            else:
                _emit_changed_runs(
                    writer,
                    sector_start,
                    update_bytes,
                    update_present,
                    readback_bytes,
                    readback_present,
                    update_mask,
                    readback_mask)

    return erase_sectors, problems



def create_uf2_flash_plan(update_file,
                           readback_file,
                           family_id,
                           writable_range,
                           output_directory,
                           json_filename='erase_sectors.json',
                           hex_filename='program.hex'):
    """Validate two UF2 sources and create an offline flash plan.

    Arguments:
      update_file: Supplier UF2 update.
      readback_file: UF2 image read back from the repair board.
      family_id: Target board family ID (the UF2 family-ID field).
      writable_range: One ``(start, end_exclusive)`` pair or a sequence of
        4 KiB-aligned ranges.
      output_directory: Delivery directory; it must not already exist.
      json_filename: Name of the JSON erase-sector list inside the
        delivery directory.
      hex_filename: Name of the standard Intel HEX program file.

    Returns a :class:`UF2FlashPlan` with the erase sector addresses and
    artifact paths.  On any validation or planning error no delivery
    directory is left behind and the caller process remains usable for
    another request.
    """

    output_directory = os.fspath(output_directory)
    ranges = parse_writable_ranges(writable_range)
    family_id = _normalize_family_id(family_id)

    if os.path.exists(output_directory):
        raise UF2PlanError(
            f"delivery directory already exists: {output_directory}")

    workdir = tempfile.mkdtemp(prefix='bincopy-uf2-plan-')

    try:
        update = _prepare_uf2_source(update_file,
                                      family_id,
                                      ranges,
                                      workdir,
                                      'update')
        readback = _prepare_uf2_source(readback_file,
                                       family_id,
                                       ranges,
                                       workdir,
                                       'readback')

        staging_hex = os.path.join(workdir, 'staging-program.hex')
        erase_sectors, problems = _build_plan_artifacts(
            update, readback, staging_hex)

        if problems:
            raise UF2PlanError('\n'.join(problems))

        try:
            os.mkdir(output_directory)

            json_path = os.path.join(output_directory, json_filename)
            hex_path = os.path.join(output_directory, hex_filename)

            with open(json_path, 'w', encoding='utf-8') as fout:
                json.dump(erase_sectors, fout, indent=2)
                fout.write('\n')

            # The HEX was streamed to temporary storage until all semantic
            # checks passed; move it into the new delivery directory.
            shutil.move(staging_hex, hex_path)
        except BaseException:
            # A failed request must not leave a partial delivery.
            shutil.rmtree(output_directory, ignore_errors=True)
            raise

        return UF2FlashPlan(
            output_directory=output_directory,
            erase_sectors=list(erase_sectors),
            json_path=json_path,
            hex_path=hex_path,
            update_file=os.fspath(update_file),
            readback_file=os.fspath(readback_file),
            family_id=family_id,
            writable_ranges=ranges,
            update_block_count=update.block_count,
            readback_block_count=readback.block_count)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# Descriptive aliases for callers that prefer another API wording.
create_uf2_update_plan = create_uf2_flash_plan
create_uf2_plan = create_uf2_flash_plan
build_uf2_flash_plan = create_uf2_flash_plan
build_uf2_plan = create_uf2_flash_plan
make_uf2_flash_plan = create_uf2_flash_plan
make_uf2_plan = create_uf2_flash_plan
generate_uf2_flash_plan = create_uf2_flash_plan
prepare_uf2_flash_plan = create_uf2_flash_plan
plan_uf2_update = create_uf2_flash_plan
uf2_plan = create_uf2_flash_plan


# ---------------------------------------------------------------------------
# ELF load-plan generation
# ---------------------------------------------------------------------------

ELF_MAGIC = b'\x7fELF'
ELF_CLASS32 = 1
ELF_CLASS64 = 2
ELF_DATA_LITTLE = 1
ELF_DATA_BIG = 2

ELF_PT_LOAD = 1
ELF_PF_X = 0x1
ELF_PF_W = 0x2
ELF_PF_R = 0x4

ELF32_HEADER_SIZE = 52
ELF64_HEADER_SIZE = 64
ELF32_PHDR_SIZE = 32
ELF64_PHDR_SIZE = 56

ELF_ADDRESS_SPACE_SIZE_32 = 1 << 32
ELF_ADDRESS_SPACE_SIZE_64 = 1 << 64
ELF_IO_CHUNK_SIZE = 1 << 20
ELF_HEX_DEFAULT_RECORD_BYTES = 128


class ELFError(Error):
    """Base class for ELF load-plan errors."""


class ELFPlanError(ELFError):
    """A stable ELF load plan cannot be created."""


class ELFFormatError(ELFPlanError):
    """An ELF file is truncated or has an invalid binary structure."""


class ELFValidationError(ELFPlanError):
    """An ELF does not satisfy the loader/address-range contract."""


ELFLoadPlanError = ELFPlanError
ELFParseError = ELFFormatError
ELFDecodeError = ELFFormatError


class ELFLoadPlan(namedtuple(
        'ELFLoadPlanBase',
        [
            'output_directory',
            'json_path',
            'hex_path',
            'elf_file',
            'allowed_ranges',
            'entry_address',
            'entry_segment_index',
            'segments',
            'write_ranges',
            'zero_ranges',
            'regions',
            'manifest',
        ])):
    """Result of :func:`create_elf_load_plan`.

    The object supports attribute access, mapping access and ``to_dict()``.
    """

    __slots__ = ()

    @property
    def json_file(self):
        return self.json_path

    @property
    def hex_file(self):
        return self.hex_path

    @property
    def json(self):
        return self.json_path

    @property
    def hex(self):
        return self.hex_path

    @property
    def output_dir(self):
        return self.output_directory

    @property
    def entry(self):
        return self.entry_address

    def to_dict(self):
        result = dict(self.manifest)
        result.update({
            'output_directory': self.output_directory,
            'json_path': self.json_path,
            'hex_path': self.hex_path,
            'elf_file': self.elf_file,
            'allowed_ranges': [list(item) for item in self.allowed_ranges],
            'entry_address': self.entry_address,
            'entry_segment_index': self.entry_segment_index,
            'segments': list(self.segments),
            'write_ranges': list(self.write_ranges),
            'zero_ranges': list(self.zero_ranges),
            'regions': list(self.regions),
        })
        return result

    def __getitem__(self, key):
        if isinstance(key, str):
            try:
                return getattr(self, key)
            except AttributeError:
                if key in self.manifest:
                    return self.manifest[key]
                raise KeyError(key)
        return super().__getitem__(key)


ElfLoadSegment = namedtuple(
    'ElfLoadSegment',
    [
        'ph_index',
        'load_index',
        'ph_offset',
        'flags',
        'offset',
        'vaddr',
        'paddr',
        'filesz',
        'memsz',
        'align',
    ])


def _elf_parse_address(value, description='address'):
    if isinstance(value, bool):
        raise ELFPlanError(f'invalid {description}: {value!r}')
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            raise ELFPlanError(f'invalid {description}: {value!r}') from None
    raise ELFPlanError(f'invalid {description}: {value!r}')


def parse_elf_allowed_ranges(allowed_range):
    """Normalize one ELF allowed range or a sequence of half-open ranges.

    Range pairs are ``[start, end_exclusive)``.  Unlike the UF2 flash
    planner, ELF virtual addresses are not required to be 4 KiB aligned and
    64-bit addresses are accepted.
    """

    if allowed_range is None:
        raise ELFPlanError('an allowed load address range is required')

    raw_ranges = []

    if isinstance(allowed_range, str):
        text = allowed_range.strip()
        parts = re.split(r'\s*(?::|\.\.|\-)\s*', text, maxsplit=1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ELFPlanError(
                f"invalid allowed range {allowed_range!r}; expected 'START:END'")
        raw_ranges.append((parts[0], parts[1]))
    elif isinstance(allowed_range, dict):
        if 'ranges' in allowed_range:
            return parse_elf_allowed_ranges(allowed_range['ranges'])
        if 'allowed_ranges' in allowed_range:
            return parse_elf_allowed_ranges(allowed_range['allowed_ranges'])
        start = allowed_range.get('start', allowed_range.get('minimum'))
        end = allowed_range.get('end', allowed_range.get('maximum'))
        raw_ranges.append((start, end))
    elif isinstance(allowed_range, range):
        raw_ranges.append((allowed_range.start, allowed_range.stop))
    elif isinstance(allowed_range, (tuple, list)):
        if (len(allowed_range) == 2
                and isinstance(allowed_range[0], (int, str))
                and isinstance(allowed_range[1], (int, str))):
            raw_ranges.append((allowed_range[0], allowed_range[1]))
        else:
            for item in allowed_range:
                if isinstance(item, dict):
                    parsed = parse_elf_allowed_ranges(item)
                    raw_ranges.extend(parsed)
                elif isinstance(item, (tuple, list)) and len(item) == 2:
                    raw_ranges.append((item[0], item[1]))
                else:
                    raise ELFPlanError(
                        f'invalid allowed range entry {item!r}')
    else:
        raise ELFPlanError(
            f'unsupported allowed range type '
            f'{type(allowed_range).__name__}')

    normalized = []
    for start_value, end_value in raw_ranges:
        start = _elf_parse_address(start_value, 'range start')
        end = _elf_parse_address(end_value, 'range end')
        if not (0 <= start < end <= ELF_ADDRESS_SPACE_SIZE_64):
            raise ELFPlanError(
                f'allowed range 0x{start:x}..0x{end:x} is outside the '
                '64-bit byte address space or is empty')
        normalized.append((start, end))

    if not normalized:
        raise ELFPlanError('at least one allowed load address range is required')

    return tuple(sorted(normalized))


def _elf_ranges_contain(ranges, start, end):
    return any(range_start <= start and end <= range_end
               for range_start, range_end in ranges)


def _elf_permission_string(flags):
    return (
        ('r' if flags & ELF_PF_R else '-')
        + ('w' if flags & ELF_PF_W else '-')
        + ('x' if flags & ELF_PF_X else '-')
    )


def _elf_pread_exact(fd, path, file_size, offset, size, description):
    try:
        data = os.pread(fd, size, offset)
    except OSError as exc:
        raise ELFFormatError(
            f'{path}: {description} read failed at file offset '
            f'0x{offset:x}: {exc}') from exc

    if len(data) != size:
        raise ELFFormatError(
            f'{path}: truncated {description} at file offset 0x{offset:x}: '
            f'needed {size} byte(s), found {len(data)}; file size is '
            f'0x{file_size:x}')
    return data


def _parse_elf_header_and_segments(fd, path, file_size):
    ident = _elf_pread_exact(
        fd, path, file_size, 0, 16, 'ELF identification header')

    if ident[:4] != ELF_MAGIC:
        raise ELFFormatError(
            f'{path}: invalid ELF magic {ident[:4].hex()} at file offset '
            '0x0; expected 7f454c46')

    elf_class = ident[4]
    data_encoding = ident[5]

    if elf_class not in (ELF_CLASS32, ELF_CLASS64):
        raise ELFFormatError(
            f'{path}: unsupported ELF class EI_CLASS={elf_class} at '
            'header offset 0x4; expected 1 (ELF32) or 2 (ELF64)')

    if data_encoding == ELF_DATA_LITTLE:
        endian = '<'
    elif data_encoding == ELF_DATA_BIG:
        endian = '>'
    else:
        raise ELFFormatError(
            f'{path}: unsupported ELF data encoding EI_DATA={data_encoding} '
            'at header offset 0x5; expected 1 (little-endian) or '
            '2 (big-endian)')

    if elf_class == ELF_CLASS32:
        header_size = ELF32_HEADER_SIZE
        phdr_size = ELF32_PHDR_SIZE
        header_format = endian + 'HHIIIIIHHHHHH'
        phdr_format = endian + 'IIIIIIII'
        ehsize_offset = 40
        phentsize_offset = 42
    else:
        header_size = ELF64_HEADER_SIZE
        phdr_size = ELF64_PHDR_SIZE
        header_format = endian + 'HHIQQQIHHHHHH'
        phdr_format = endian + 'IIQQQQQQ'
        ehsize_offset = 52
        phentsize_offset = 54

    header = _elf_pread_exact(
        fd, path, file_size, 0, header_size, 'ELF header')
    header_fields = header[16:]

    try:
        if elf_class == ELF_CLASS32:
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack(
                header_format, header_fields)
        else:
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack(
                header_format, header_fields)
    except struct.error as exc:
        raise ELFFormatError(
            f'{path}: malformed ELF header at file offset 0x0: {exc}') from exc

    if e_version != 1:
        raise ELFFormatError(
            f'{path}: unsupported ELF header version e_version={e_version} '
            'at header offset 0x14; expected 1')

    if e_ehsize < header_size:
        raise ELFFormatError(
            f'{path}: invalid e_ehsize={e_ehsize} at header offset '
            f'0x{ehsize_offset:x}; expected at least {header_size}')

    if e_phentsize < phdr_size:
        raise ELFFormatError(
            f'{path}: invalid e_phentsize={e_phentsize} at header offset '
            f'0x{phentsize_offset:x}; expected at least {phdr_size}')

    ph_table_end = e_phoff + e_phnum * e_phentsize
    if e_phoff > file_size or ph_table_end > file_size:
        raise ELFFormatError(
            f'{path}: truncated program header table: e_phoff=0x{e_phoff:x}, '
            f'e_phnum={e_phnum}, e_phentsize={e_phentsize}, table end='
            f'0x{ph_table_end:x}, file size=0x{file_size:x}')

    info = {
        'class': elf_class,
        'endian': 'little' if data_encoding == ELF_DATA_LITTLE else 'big',
        'type': e_type,
        'machine': e_machine,
        'entry': e_entry,
        'phoff': e_phoff,
        'phnum': e_phnum,
        'phentsize': e_phentsize,
    }
    segments = []

    for ph_index in range(e_phnum):
        ph_offset = e_phoff + ph_index * e_phentsize
        raw_phdr = _elf_pread_exact(
            fd, path, file_size, ph_offset, phdr_size,
            f'program header #{ph_index}')

        try:
            if elf_class == ELF_CLASS32:
                (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
                 p_flags, p_align) = struct.unpack(phdr_format, raw_phdr)
            else:
                (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz,
                 p_memsz, p_align) = struct.unpack(phdr_format, raw_phdr)
        except struct.error as exc:
            raise ELFFormatError(
                f'{path}: malformed program header #{ph_index} at file '
                f'offset 0x{ph_offset:x}: {exc}') from exc

        if p_type != ELF_PT_LOAD:
            continue

        load_index = len(segments)
        file_end = p_offset + p_filesz
        memory_end = p_vaddr + p_memsz

        if p_filesz > p_memsz:
            raise ELFValidationError(
                f'{path}: PT_LOAD segment #{load_index} (program header '
                f'#{ph_index} at file offset 0x{ph_offset:x}) has illegal '
                f'sizes: p_filesz=0x{p_filesz:x} ({p_filesz}) is greater '
                f'than p_memsz=0x{p_memsz:x} ({p_memsz}); first memory '
                f'address 0x{p_vaddr:x}')

        if (file_end > ELF_ADDRESS_SPACE_SIZE_64
                or memory_end > ELF_ADDRESS_SPACE_SIZE_64):
            raise ELFValidationError(
                f'{path}: PT_LOAD segment #{load_index} (program header '
                f'#{ph_index} at file offset 0x{ph_offset:x}) exceeds the '
                f'64-bit address space: file range 0x{p_offset:x}..'
                f'0x{file_end:x}, memory range 0x{p_vaddr:x}..'
                f'0x{memory_end:x}')

        if file_end > file_size:
            raise ELFFormatError(
                f'{path}: PT_LOAD segment #{load_index} (program header '
                f'#{ph_index} at file offset 0x{ph_offset:x}) file range '
                f'0x{p_offset:x}..0x{file_end:x} extends beyond EOF '
                f'(file size 0x{file_size:x}); p_offset=0x{p_offset:x}, '
                f'p_filesz=0x{p_filesz:x}')

        if p_align not in (0, 1):
            if p_align & (p_align - 1):
                raise ELFValidationError(
                    f'{path}: PT_LOAD segment #{load_index} (program header '
                    f'#{ph_index} at file offset 0x{ph_offset:x}) has invalid '
                    f'p_align=0x{p_align:x}; alignment must be a power of '
                    f'two')
            if (p_offset % p_align) != (p_vaddr % p_align):
                raise ELFValidationError(
                    f'{path}: PT_LOAD segment #{load_index} (program header '
                    f'#{ph_index} at file offset 0x{ph_offset:x}) violates '
                    f'p_align=0x{p_align:x}: p_offset=0x{p_offset:x} and '
                    f'p_vaddr=0x{p_vaddr:x} have different congruences')

        segments.append(ElfLoadSegment(
            ph_index=ph_index,
            load_index=load_index,
            ph_offset=ph_offset,
            flags=p_flags,
            offset=p_offset,
            vaddr=p_vaddr,
            paddr=p_paddr,
            filesz=p_filesz,
            memsz=p_memsz,
            align=p_align,
        ))

    if not segments:
        raise ELFValidationError(
            f'{path}: no PT_LOAD program headers found in program header '
            f'table at offset 0x{e_phoff:x}')

    return info, segments


def _elf_segment_effective_bytes(fd, segment, address, size):
    """Return the effective initialized/zero bytes for one segment window.

    Bytes below ``p_vaddr + p_filesz`` come from the ELF file.  The remainder
    of ``p_memsz`` is the startup zero-fill tail and is synthesized without
    materializing the whole BSS range.
    """

    result = bytearray(size)
    data_end = segment.vaddr + segment.filesz
    file_start = max(address, segment.vaddr)
    file_end = min(address + size, data_end)

    if file_end > file_start:
        source_offset = segment.offset + (file_start - segment.vaddr)
        chunk = os.pread(fd, file_end - file_start, source_offset)
        if len(chunk) != file_end - file_start:
            raise ELFFormatError(
                f'ELF segment #{segment.load_index} file read at offset '
                f'0x{source_offset:x} was truncated')
        destination_start = file_start - address
        result[destination_start:
               destination_start + len(chunk)] = chunk

    return bytes(result)


def _elf_conflict_error(path, first, second, address, reason,
                        byte_a=None, byte_b=None):
    location_a = (
        f"PT_LOAD segment #{first.load_index} (program header "
        f"#{first.ph_index} at file offset 0x{first.ph_offset:x})")
    location_b = (
        f"PT_LOAD segment #{second.load_index} (program header "
        f"#{second.ph_index} at file offset 0x{second.ph_offset:x})")
    message = (
        f'{path}: unsafe overlap between {location_a} and {location_b}; '
        f'first conflicting address 0x{address:x}: {reason}')
    if byte_a is not None and byte_b is not None:
        message += f' (segment #{first.load_index} provides 0x{byte_a:02x}, ' \
                   f'segment #{second.load_index} provides 0x{byte_b:02x})'
    return ELFValidationError(message)


def _validate_elf_overlaps(path, fd, segments):
    """Validate every overlapping PT_LOAD intersection.

    Overlapping addresses may be merged only when both the effective bytes
    and the raw load flags/permissions are identical.  Comparison is streamed
    in fixed-size windows so multi-GiB sparse address spans stay small.
    """

    for left_position, left in enumerate(segments):
        left_end = left.vaddr + left.memsz

        for right in segments[left_position + 1:]:
            right_end = right.vaddr + right.memsz
            overlap_start = max(left.vaddr, right.vaddr)
            overlap_end = min(left_end, right_end)

            if overlap_start >= overlap_end:
                continue

            if left.flags != right.flags:
                raise _elf_conflict_error(
                    path, left, right, overlap_start,
                    f'load attributes differ: flags 0x{left.flags:x} '
                    f'({_elf_permission_string(left.flags)}) versus '
                    f'flags 0x{right.flags:x} '
                    f'({_elf_permission_string(right.flags)})')

            position = overlap_start
            while position < overlap_end:
                chunk_size = min(ELF_IO_CHUNK_SIZE, overlap_end - position)
                left_bytes = _elf_segment_effective_bytes(
                    fd, left, position, chunk_size)
                right_bytes = _elf_segment_effective_bytes(
                    fd, right, position, chunk_size)

                if left_bytes == right_bytes:
                    position += chunk_size
                    continue

                mismatch = 0
                while (mismatch < chunk_size
                       and left_bytes[mismatch] == right_bytes[mismatch]):
                    mismatch += 1

                address = position + mismatch
                raise _elf_conflict_error(
                    path, left, right, address,
                    'overlapping effective bytes differ',
                    left_bytes[mismatch], right_bytes[mismatch])

                position += chunk_size


def _elf_segment_manifest(segment, path):
    data_start = segment.vaddr
    data_end = segment.vaddr + segment.filesz
    memory_end = segment.vaddr + segment.memsz
    zero_start = data_end
    zero_end = memory_end

    item = {
        'segment_index': segment.load_index,
        'index': segment.load_index,
        'program_header_index': segment.ph_index,
        'ph_index': segment.ph_index,
        'program_header_offset': segment.ph_offset,
        'ph_offset': segment.ph_offset,
        'type': 'PT_LOAD',
        'type_value': ELF_PT_LOAD,
        'flags': segment.flags,
        'load_flags': segment.flags,
        'permissions': _elf_permission_string(segment.flags),
        'readable': bool(segment.flags & ELF_PF_R),
        'writable': bool(segment.flags & ELF_PF_W),
        'executable': bool(segment.flags & ELF_PF_X),
        'file_offset': segment.offset,
        'offset': segment.offset,
        'p_offset': segment.offset,
        'virtual_address': segment.vaddr,
        'vaddr': segment.vaddr,
        'address': segment.vaddr,
        'p_vaddr': segment.vaddr,
        'physical_address': segment.paddr,
        'paddr': segment.paddr,
        'file_size': segment.filesz,
        'filesz': segment.filesz,
        'p_filesz': segment.filesz,
        'memory_size': segment.memsz,
        'memsz': segment.memsz,
        'p_memsz': segment.memsz,
        'alignment': segment.align,
        'p_align': segment.align,
        'file_range': [segment.offset, segment.offset + segment.filesz],
        'file_end': segment.offset + segment.filesz,
        'memory_range': [segment.vaddr, memory_end],
        'address_range': [segment.vaddr, memory_end],
        'range': [segment.vaddr, memory_end],
        'data_range': [data_start, data_end],
        'file_data_range': [data_start, data_end],
        'zero_range': ([zero_start, zero_end]
                       if zero_end > zero_start else None),
        'bss_range': ([zero_start, zero_end]
                      if zero_end > zero_start else None),
        'zero_start': zero_start if zero_end > zero_start else None,
        'zero_end': zero_end if zero_end > zero_start else None,
        'zero_size': segment.memsz - segment.filesz,
        'bss_size': segment.memsz - segment.filesz,
        'elf_file': path,
    }
    return item


def _build_merged_regions(segments, path):
    """Coalesce touching/overlapping segments with identical flags.

    Overlapping segments have already passed byte/attribute comparison.
    Adjacent segments with different permissions remain separate because a
    loader must apply distinct protection to each PT_LOAD.
    """

    ordered = sorted(segments, key=lambda item: (item.vaddr,
                                                item.vaddr + item.memsz,
                                                item.load_index))
    regions = []

    for segment in ordered:
        start = segment.vaddr
        end = segment.vaddr + segment.memsz

        if (regions
                and start <= regions[-1]['end']
                and regions[-1]['flags'] == segment.flags):
            region = regions[-1]
            region['end'] = max(region['end'], end)
            region['size'] = region['end'] - region['start']
            region['segment_indices'].append(segment.load_index)
            region['program_header_indices'].append(segment.ph_index)
            region['segments'].append(_elf_segment_manifest(segment, path))
            if segment.filesz:
                region['write_ranges'].append({
                    'segment_index': segment.load_index,
                    'start': segment.vaddr,
                    'end': segment.vaddr + segment.filesz,
                    'size': segment.filesz,
                    'file_offset': segment.offset,
                })
            if segment.memsz > segment.filesz:
                region['zero_ranges'].append({
                    'segment_index': segment.load_index,
                    'start': segment.vaddr + segment.filesz,
                    'end': segment.vaddr + segment.memsz,
                    'size': segment.memsz - segment.filesz,
                })
        else:
            region = {
                'start': start,
                'end': end,
                'size': end - start,
                'flags': segment.flags,
                'permissions': _elf_permission_string(segment.flags),
                'readable': bool(segment.flags & ELF_PF_R),
                'writable': bool(segment.flags & ELF_PF_W),
                'executable': bool(segment.flags & ELF_PF_X),
                'segment_indices': [segment.load_index],
                'program_header_indices': [segment.ph_index],
                'segments': [_elf_segment_manifest(segment, path)],
                'write_ranges': [],
                'zero_ranges': [],
            }
            if segment.filesz:
                region['write_ranges'].append({
                    'segment_index': segment.load_index,
                    'start': segment.vaddr,
                    'end': segment.vaddr + segment.filesz,
                    'size': segment.filesz,
                    'file_offset': segment.offset,
                })
            if segment.memsz > segment.filesz:
                region['zero_ranges'].append({
                    'segment_index': segment.load_index,
                    'start': segment.vaddr + segment.filesz,
                    'end': segment.vaddr + segment.memsz,
                    'size': segment.memsz - segment.filesz,
                })
            regions.append(region)

    for region in regions:
        region['address_range'] = [region['start'], region['end']]
        region['write_range_list'] = [
            [item['start'], item['end']] for item in region['write_ranges']
        ]
        region['zero_range_list'] = [
            [item['start'], item['end']] for item in region['zero_ranges']
        ]

    return regions


class _ELFIntelHexWriter:
    """Stream checksummed Intel HEX records without an address-space image.

    Addresses at or below 32 bits use the standard type-4 Extended Linear
    Address record with its conventional two-byte upper address.  If a
    file-backed extent is above 4 GiB, the same type-4 record carries the
    minimal big-endian upper base needed by a streaming parser; the JSON
    manifest records ``intel_hex_address_width: 64`` for that delivery.
    BSS/zero tails are never written as data records.
    """

    def __init__(self, filename, data_bytes_per_record=ELF_HEX_DEFAULT_RECORD_BYTES):
        if not 1 <= data_bytes_per_record <= 255:
            raise ELFPlanError('Intel HEX record data size must be 1..255')
        self.filename = filename
        self.record_bytes = data_bytes_per_record
        self._fh = open(filename, 'w', encoding='ascii', newline='\n',
                        buffering=1 << 20)
        self._standard_upper = 0
        self._wide_base = None
        self.had_wide_address = False

    def _emit_base(self, address):
        base = address & ~0xFFFF
        if address < ELF_ADDRESS_SPACE_SIZE_32:
            upper = address >> 16
            if self._wide_base is not None or self._standard_upper != upper:
                payload = upper.to_bytes(2, 'big')
                self._fh.write(pack_ihex(
                    IHEX_EXTENDED_LINEAR_ADDRESS, 0, 2, payload))
                self._fh.write('\n')
                self._standard_upper = upper
                self._wide_base = None
            return

        self.had_wide_address = True
        if self._wide_base != base:
            upper_value = base >> 16
            width = max(2, (upper_value.bit_length() + 7) // 8)
            payload = upper_value.to_bytes(width, 'big')
            self._fh.write(pack_ihex(
                IHEX_EXTENDED_LINEAR_ADDRESS, 0, len(payload), payload))
            self._fh.write('\n')
            self._wide_base = base
            self._standard_upper = None

    def write(self, address, data):
        if not data:
            return
        data = bytes(data)
        offset = 0
        while offset < len(data):
            current_address = address + offset
            self._emit_base(current_address)
            low_address = current_address & 0xFFFF
            chunk_size = min(
                self.record_bytes,
                len(data) - offset,
                0x10000 - low_address)
            chunk = data[offset:offset + chunk_size]
            self._fh.write(pack_ihex(
                IHEX_DATA, low_address, len(chunk), chunk))
            self._fh.write('\n')
            offset += chunk_size

    def close(self, entry_address=None):
        if self._fh is None:
            return
        if (entry_address is not None
                and 0 <= entry_address < ELF_ADDRESS_SPACE_SIZE_32):
            self._fh.write(pack_ihex(
                IHEX_START_LINEAR_ADDRESS,
                0,
                4,
                entry_address.to_bytes(4, 'big')))
            self._fh.write('\n')
        self._fh.write(pack_ihex(IHEX_END_OF_FILE, 0, 0, b''))
        self._fh.write('\n')
        self._fh.close()
        self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self._fh is not None:
            self._fh.close()
            self._fh = None
        return False


def _write_elf_hex(path, fd, segments, hex_path, record_bytes, entry):
    extents = []
    for segment in segments:
        if segment.filesz:
            extents.append((
                segment.vaddr,
                segment.load_index,
                segment.offset,
                segment.filesz,
            ))
    extents.sort(key=lambda item: (item[0], item[1]))

    total_file_bytes = 0
    with _ELFIntelHexWriter(hex_path, record_bytes) as writer:
        for address, load_index, source_offset, size in extents:
            remaining = size
            source_position = source_offset
            destination_address = address
            while remaining:
                chunk_size = min(ELF_IO_CHUNK_SIZE, remaining)
                chunk = os.pread(fd, chunk_size, source_position)
                if len(chunk) != chunk_size:
                    raise ELFFormatError(
                        f'{path}: truncated file bytes for PT_LOAD segment '
                        f'#{load_index} at file offset 0x{source_position:x}')
                writer.write(destination_address, chunk)
                total_file_bytes += len(chunk)
                source_position += len(chunk)
                destination_address += len(chunk)
                remaining -= len(chunk)
        writer.close(entry)

    return total_file_bytes, writer.had_wide_address


def create_elf_load_plan(elf_path=None,
                         allowed_range=None,
                         output_directory=None,
                         *,
                         json_filename='elf_load_plan.json',
                         hex_filename='program.hex',
                         data_bytes_per_record=ELF_HEX_DEFAULT_RECORD_BYTES,
                         elf_file=None,
                         load_range=None,
                         address_range=None,
                         allowed_ranges=None,
                         range_spec=None,
                         range=None,
                         output_dir=None,
                         output_path=None):
    """Validate an ELF and create a complete streaming load plan.

    Arguments:
      elf_path: Path to the supplier ELF.
      allowed_range: One ``(start, end_exclusive)`` pair, a sequence of
        pairs, or a ``START:END`` string.  Every PT_LOAD memory range and
        every implicit zero-fill tail must be contained in it.
      output_directory: Delivery directory; it must not already exist.
      json_filename: Manifest file name (default ``elf_load_plan.json``).
      hex_filename: Standard Intel HEX file name (default ``program.hex``).

    The manifest records each PT_LOAD's file and memory ranges, raw and
    symbolic permissions, entry address, file-backed write ranges and
    zero-fill ranges.  The HEX contains only actual ELF file bytes; BSS-like
    tails are represented by JSON clear ranges and are never expanded into
    HEX records.

    Returns an :class:`ELFLoadPlan`.  Structural and semantic failures raise
    :class:`ELFError` subclasses with file/header/segment/offset or first
    address diagnostics and leave no output directory behind.
    """

    elf_path = elf_path if elf_path is not None else elf_file
    allowed_range = (allowed_range if allowed_range is not None
                     else load_range if load_range is not None
                     else address_range if address_range is not None
                     else allowed_ranges if allowed_ranges is not None
                     else range_spec if range_spec is not None
                     else range)
    output_directory = (output_directory if output_directory is not None
                        else output_dir if output_dir is not None
                        else output_path)

    if elf_path is None:
        raise ELFPlanError('an ELF file path is required')
    if allowed_range is None:
        raise ELFPlanError('an allowed load address range is required')
    if output_directory is None:
        raise ELFPlanError('an output directory is required')

    path_text = os.fspath(elf_path)
    if isinstance(path_text, bytes):
        path_text = path_text.decode('utf-8', 'replace')
    output_directory = os.fspath(output_directory)
    if isinstance(output_directory, bytes):
        output_directory = output_directory.decode('utf-8', 'replace')

    allowed_ranges = parse_elf_allowed_ranges(allowed_range)

    if os.path.lexists(output_directory):
        raise ELFPlanError(
            f'output directory already exists: {output_directory}')

    if not isinstance(json_filename, str) or not json_filename:
        raise ELFPlanError('json_filename must be a non-empty file name')
    if not isinstance(hex_filename, str) or not hex_filename:
        raise ELFPlanError('hex_filename must be a non-empty file name')

    if (isinstance(data_bytes_per_record, bool)
            or not isinstance(data_bytes_per_record, int)
            or not 1 <= data_bytes_per_record <= 255):
        raise ELFPlanError(
            'data_bytes_per_record must be an integer in 1..255')

    if json_filename == hex_filename:
        raise ELFPlanError('json_filename and hex_filename must differ')

    workdir = tempfile.mkdtemp(prefix='bincopy-elf-plan-')
    staging_json = os.path.join(workdir, 'elf-load-plan.json')
    staging_hex = os.path.join(workdir, 'program.hex')

    try:
        if not os.path.isfile(path_text):
            raise ELFPlanError(
                f'ELF file does not exist or is not a file: {path_text}')

        file_size = os.path.getsize(path_text)

        try:
            fd = os.open(path_text, os.O_RDONLY)
        except OSError as exc:
            raise ELFPlanError(
                f'{path_text}: cannot open ELF file: {exc}') from exc

        try:
            info, segments = _parse_elf_header_and_segments(
                fd, path_text, file_size)

            for segment in segments:
                memory_end = segment.vaddr + segment.memsz
                if not _elf_ranges_contain(
                        allowed_ranges, segment.vaddr, memory_end):
                    raise ELFValidationError(
                        f'{path_text}: PT_LOAD segment #{segment.load_index} '
                        f'(program header #{segment.ph_index} at file offset '
                        f'0x{segment.ph_offset:x}) memory range '
                        f'0x{segment.vaddr:x}..0x{memory_end:x} is not '
                        f'completely inside allowed range(s) '
                        + ', '.join(f'0x{start:x}..0x{end:x}'
                                    for start, end in allowed_ranges)
                        + f'; first address 0x{segment.vaddr:x}')

            entry_address = info['entry']
            entry_segment = None
            non_executable_entry_segment = None

            for segment in segments:
                memory_end = segment.vaddr + segment.memsz
                if segment.vaddr <= entry_address < memory_end:
                    if segment.flags & ELF_PF_X:
                        entry_segment = segment
                        break
                    if non_executable_entry_segment is None:
                        non_executable_entry_segment = segment

            if entry_segment is None:
                if non_executable_entry_segment is not None:
                    segment = non_executable_entry_segment
                    raise ELFValidationError(
                        f'{path_text}: ELF entry address 0x{entry_address:x} '
                        f'is inside PT_LOAD segment #{segment.load_index} '
                        f'(program header #{segment.ph_index}) with '
                        f'permissions {_elf_permission_string(segment.flags)} '
                        f'and flags 0x{segment.flags:x}, but that segment is '
                        'not executable (PF_X)')
                raise ELFValidationError(
                    f'{path_text}: ELF entry address 0x{entry_address:x} is '
                    'not inside any executable PT_LOAD memory range')

            _validate_elf_overlaps(path_text, fd, segments)

            segment_manifests = [
                _elf_segment_manifest(segment, path_text)
                for segment in segments
            ]

            write_ranges = []
            for segment in sorted(segments,
                                 key=lambda item: (item.vaddr,
                                                   item.load_index)):
                if segment.filesz == 0:
                    continue
                write_ranges.append({
                    'segment_index': segment.load_index,
                    'program_header_index': segment.ph_index,
                    'start': segment.vaddr,
                    'end': segment.vaddr + segment.filesz,
                    'address': segment.vaddr,
                    'size': segment.filesz,
                    'file_offset': segment.offset,
                    'offset': segment.offset,
                    'source_offset': segment.offset,
                    'hex_file': hex_filename,
                })

            zero_range_list = []
            zero_range_details = []
            for segment in sorted(segments,
                                  key=lambda item: (item.vaddr,
                                                    item.load_index)):
                if segment.memsz <= segment.filesz:
                    continue
                start = segment.vaddr + segment.filesz
                end = segment.vaddr + segment.memsz
                zero_range_list.append([start, end])
                zero_range_details.append({
                    'segment_index': segment.load_index,
                    'program_header_index': segment.ph_index,
                    'start': start,
                    'end': end,
                    'address': start,
                    'size': end - start,
                    'length': end - start,
                    'value': 0,
                    'operation': 'clear',
                })

            regions = _build_merged_regions(segments, path_text)

            file_byte_count, wide_hex = _write_elf_hex(
                path_text,
                fd,
                segments,
                staging_hex,
                data_bytes_per_record,
                entry_address)
        finally:
            os.close(fd)

        json_path = os.path.join(output_directory, json_filename)
        hex_path = os.path.join(output_directory, hex_filename)

        all_start = min(segment.vaddr for segment in segments)
        all_end = max(segment.vaddr + segment.memsz for segment in segments)
        initialized_bytes = sum(segment.filesz for segment in segments)
        zero_bytes = sum(segment.memsz - segment.filesz
                         for segment in segments)

        operations = []
        for item in write_ranges:
            operations.append({
                'type': 'write',
                'operation': 'write',
                'address': item['start'],
                'start': item['start'],
                'end': item['end'],
                'size': item['size'],
                'length': item['size'],
                'source': hex_filename,
                'hex_file': hex_filename,
                'segment_index': item['segment_index'],
            })
        for item in zero_range_details:
            operations.append({
                'type': 'clear',
                'operation': 'clear_zero',
                'address': item['start'],
                'start': item['start'],
                'end': item['end'],
                'size': item['size'],
                'length': item['size'],
                'value': 0,
                'segment_index': item['segment_index'],
            })
        operations.sort(key=lambda item: (item['start'],
                                          0 if item['type'] == 'write' else 1))

        manifest = {
            'format': 'bincopy-elf-load-plan',
            'schema_version': 1,
            'kind': 'elf-load-plan',
            'generator': f'bincopy {__version__}',
            'elf_file': path_text,
            'elf_path': path_text,
            'source_file': path_text,
            'file': path_text,
            'elf': {
                'path': path_text,
                'class': info['class'],
                'elf_class': info['class'],
                'endian': info['endian'],
                'machine': info['machine'],
                'type': info['type'],
                'entry': entry_address,
                'program_header_offset': info['phoff'],
                'program_header_count': info['phnum'],
                'program_header_entry_size': info['phentsize'],
            },
            'entry': entry_address,
            'entry_address': entry_address,
            'e_entry': entry_address,
            'entry_segment_index': entry_segment.load_index,
            'entry_program_header_index': entry_segment.ph_index,
            'entry_permissions': _elf_permission_string(entry_segment.flags),
            'entry_flags': entry_segment.flags,
            'allowed_range': (
                list(allowed_ranges[0]) if len(allowed_ranges) == 1
                else None),
            'allowed_ranges': [list(item) for item in allowed_ranges],
            'address_range': (
                list(allowed_ranges[0]) if len(allowed_ranges) == 1
                else [min(item[0] for item in allowed_ranges),
                      max(item[1] for item in allowed_ranges)]),
            'load_ranges': [list(item) for item in allowed_ranges],
            'hex_file': hex_filename,
            'hex_path': hex_path,
            'json_file': json_filename,
            'json_path': json_path,
            'hex_format': ('intel-hex-wide-linear-address-64'
                           if wide_hex else 'intel-hex-32'),
            'intel_hex_address_width': 64 if wide_hex else 32,
            'hex_record_data_bytes': data_bytes_per_record,
            'application_order': [
                'write_intel_hex_file_bytes',
                'clear_zero_ranges',
                'apply_pt_load_permissions',
                'set_entry_address',
            ],
            'segments': segment_manifests,
            'segment_count': len(segments),
            'write_ranges': write_ranges,
            'data_ranges': write_ranges,
            'write_range_list': [
                [item['start'], item['end']] for item in write_ranges
            ],
            'data_range_list': [
                [item['start'], item['end']] for item in write_ranges
            ],
            'zero_ranges': zero_range_list,
            'clear_ranges': zero_range_list,
            'zero_range_list': zero_range_list,
            'zero_range_details': zero_range_details,
            'clear_range_details': zero_range_details,
            'regions': regions,
            'merged_regions': regions,
            'operations': operations,
            'loader': {
                'hex_file': hex_filename,
                'entry_address': entry_address,
                'entry_permissions': _elf_permission_string(
                    entry_segment.flags),
                'segments': [
                    {
                        'segment_index': item['segment_index'],
                        'program_header_index': item['program_header_index'],
                        'start': item['vaddr'],
                        'end': item['memory_range'][1],
                        'flags': item['flags'],
                        'permissions': item['permissions'],
                        'readable': item['readable'],
                        'writable': item['writable'],
                        'executable': item['executable'],
                    }
                    for item in segment_manifests
                ],
                'write_ranges': [list(item) for item in (
                    [wr['start'], wr['end']] for wr in write_ranges)],
                'clear_ranges': zero_range_list,
            },
            'statistics': {
                'segment_count': len(segments),
                'initialized_file_bytes': initialized_bytes,
                'zero_fill_bytes': zero_bytes,
                'address_span': all_end - all_start,
                'minimum_address': all_start,
                'maximum_address_exclusive': all_end,
                'hex_file_bytes': file_byte_count,
                'hex_file_size': os.path.getsize(staging_hex),
            },
        }

        with open(staging_json, 'w', encoding='utf-8') as fout:
            json.dump(manifest, fout, indent=2, ensure_ascii=False)
            fout.write('\n')

        os.mkdir(output_directory)
        try:
            json_parent = os.path.dirname(json_path)
            hex_parent = os.path.dirname(hex_path)
            if json_parent:
                os.makedirs(json_parent, exist_ok=True)
            if hex_parent:
                os.makedirs(hex_parent, exist_ok=True)

            shutil.move(staging_json, json_path)
            shutil.move(staging_hex, hex_path)
        except BaseException:
            shutil.rmtree(output_directory, ignore_errors=True)
            raise

        plan = ELFLoadPlan(
            output_directory=output_directory,
            json_path=json_path,
            hex_path=hex_path,
            elf_file=path_text,
            allowed_ranges=allowed_ranges,
            entry_address=entry_address,
            entry_segment_index=entry_segment.load_index,
            segments=segment_manifests,
            write_ranges=write_ranges,
            zero_ranges=zero_range_list,
            regions=regions,
            manifest=manifest)
        return plan
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# Descriptive aliases for callers that prefer another API wording.
create_elf_plan = create_elf_load_plan
build_elf_load_plan = create_elf_load_plan
build_elf_plan = create_elf_load_plan
make_elf_load_plan = create_elf_load_plan
make_elf_plan = create_elf_load_plan
generate_elf_load_plan = create_elf_load_plan
generate_elf_plan = create_elf_load_plan
prepare_elf_load_plan = create_elf_load_plan
plan_elf_load = create_elf_load_plan
elf_load_plan = create_elf_load_plan
create_elf_loader_plan = create_elf_load_plan
create_elf_loading_plan = create_elf_load_plan
elf_plan = create_elf_load_plan


def crc_srec(hexstr):
    """Calculate the CRC for given Motorola S-Record hexstring.

    """

    crc = sum(binascii.unhexlify(hexstr))
    crc &= 0xff
    crc ^= 0xff

    return crc


def crc_ihex(hexstr):
    """Calculate the CRC for given Intel HEX hexstring.

    """

    crc = sum(binascii.unhexlify(hexstr))
    crc &= 0xff
    crc = ((~crc + 1) & 0xff)

    return crc


def pack_srec(type_, address, size, data):
    """Create a Motorola S-Record record of given data.

    """

    if type_ in '0159':
        line = f'{size + 2 + 1:02X}{address:04X}'
    elif type_ in '268':
        line = f'{size + 3 + 1:02X}{address:06X}'
    elif type_ in '37':
        line = f'{size + 4 + 1:02X}{address:08X}'
    else:
        raise Error(f"expected record type 0..3 or 5..9, but got '{type_}'")

    if data:
        line += binascii.hexlify(data).decode('ascii').upper()

    return f'S{type_}{line}{crc_srec(line):02X}'


def unpack_srec(record):
    """Unpack given Motorola S-Record record into variables.

    """

    # Minimum STSSCC, where T is type, SS is size and CC is crc.
    if len(record) < 6:
        raise Error(f"record '{record}' too short")

    if record[0] != 'S':
        raise Error(f"record '{record}' not starting with an 'S'")

    value = bytearray.fromhex(record[2:])
    size = value[0]

    if size != len(value) - 1:
        raise Error(f"record '{record}' has wrong size")

    type_ = record[1]

    if type_ in '0159':
        width = 2
    elif type_ in '268':
        width = 3
    elif type_ in '37':
        width = 4
    else:
        raise Error(f"expected record type 0..3 or 5..9, but got '{type_}'")

    data_offset = (1 + width)
    address = int.from_bytes(value[1:data_offset], byteorder='big')
    data = value[data_offset:-1]
    actual_crc = value[-1]
    expected_crc = crc_srec(record[2:-2])

    if actual_crc != expected_crc:
        raise Error(
            f"expected crc '{expected_crc:02X}' in record {record}, but got "
            f"'{actual_crc:02X}'")

    return (type_, address, len(data), data)


def pack_ihex(type_, address, size, data):
    """Create a Intel HEX record of given data.

    """

    line = f'{size:02X}{address:04X}{type_:02X}'

    if data:
        line += binascii.hexlify(data).decode('ascii').upper()

    return f':{line}{crc_ihex(line):02X}'


def unpack_ihex(record):
    """Unpack given Intel HEX record into variables.

    """

    # Minimum :SSAAAATTCC, where SS is size, AAAA is address, TT is
    # type and CC is crc.
    if len(record) < 11:
        raise Error(f"record '{record}' too short")

    if record[0] != ':':
        raise Error(f"record '{record}' not starting with a ':'")

    value = bytearray.fromhex(record[1:])
    size = value[0]

    if size != len(value) - 5:
        raise Error(f"record '{record}' has wrong size")

    address = int.from_bytes(value[1:3], byteorder='big')
    type_ = value[3]
    data = value[4:-1]
    actual_crc = value[-1]
    expected_crc = crc_ihex(record[1:-2])

    if actual_crc != expected_crc:
        raise Error(
            f"expected crc '{expected_crc:02X}' in record {record}, but got "
            f"'{actual_crc:02X}'")

    return (type_, address, size, data)


def pretty_srec(record):
    """Make given Motorola S-Record pretty by adding colors to it.

    """

    type_ = record[1:2]

    if type_ == '0':
        width = 4
        type_color = '\033[0;92m'
        type_text = ' (header)'
    elif type_ in '1':
        width = 4
        type_color = '\033[0;32m'
        type_text = ' (data)'
    elif type_ in '2':
        width = 6
        type_color = '\033[0;32m'
        type_text = ' (data)'
    elif type_ in '3':
        width = 8
        type_color = '\033[0;32m'
        type_text = ' (data)'
    elif type_ in '5':
        width = 4
        type_color = '\033[0;93m'
        type_text = ' (count)'
    elif type_ in '6':
        width = 6
        type_color = '\033[0;93m'
        type_text = ' (count)'
    elif type_ in '7':
        width = 8
        type_color = '\033[0;96m'
        type_text = ' (start address)'
    elif type_ in '8':
        width = 6
        type_color = '\033[0;96m'
        type_text = ' (start address)'
    elif type_ in '9':
        width = 4
        type_color = '\033[0;96m'
        type_text = ' (start address)'
    else:
        raise Error(f"expected record type 0..3 or 5..9, but got '{type_}'")

    return (type_color + record[:2]
            + '\033[0;95m' + record[2:4]
            + '\033[0;33m' + record[4:4 + width]
            + '\033[0m' + record[4 + width:-2]
            + '\033[0;36m' + record[-2:]
            + '\033[0m' + type_text)


def pretty_ihex(record):
    """Make given Intel HEX record pretty by adding colors to it.

    """

    type_ = int(record[7:9], 16)

    if type_ == IHEX_DATA:
        type_color = '\033[0;32m'
        type_text = ' (data)'
    elif type_ == IHEX_END_OF_FILE:
        type_color = '\033[0;96m'
        type_text = ' (end of file)'
    elif type_ == IHEX_EXTENDED_SEGMENT_ADDRESS:
        type_color = '\033[0;34m'
        type_text = ' (extended segment address)'
    elif type_ == IHEX_EXTENDED_LINEAR_ADDRESS:
        type_color = '\033[0;96m'
        type_text = ' (extended linear address)'
    elif type_ == IHEX_START_SEGMENT_ADDRESS:
        type_color = '\033[0;92m'
        type_text = ' (start segment address)'
    elif type_ == IHEX_START_LINEAR_ADDRESS:
        type_color = '\033[0;92m'
        type_text = ' (start linear address)'
    else:
        raise Error(f"expected type 1..5 in record {record}, but got {type_}")

    return ('\033[0;31m' + record[:1]
            + '\033[0;95m' + record[1:3]
            + '\033[0;33m' + record[3:7]
            + type_color + record[7:9]
            + '\033[0m' + record[9:-2]
            + '\033[0;36m' + record[-2:]
            + '\033[0m' + type_text)


def pretty_ti_txt(line):
    """Make given TI TXT line pretty by adding colors to it.

    """

    if line.startswith('@'):
        line = '\033[0;33m' + line + '\033[0m (segment address)'
    elif line == 'q':
        line = '\033[0;35m' + line + '\033[0m (end of file)'
    else:
        line += ' (data)'

    return line


def comment_remover(text):
    def replacer(match):
        s = match.group(0)

        if s.startswith('/'):
            return " " # note: a space and not an empty string
        else:
            return s

    pattern = re.compile(
        r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"',
        re.DOTALL | re.MULTILINE)

    return re.sub(pattern, replacer, text)


def is_srec(records):
    try:
        unpack_srec(records.partition('\n')[0].rstrip())
    except Error:
        return False
    else:
        return True


def is_ihex(records):
    try:
        unpack_ihex(records.partition('\n')[0].rstrip())
    except Error:
        return False
    else:
        return True


def is_ti_txt(data):
    try:
        BinFile().add_ti_txt(data)
    except Exception:
        return False
    else:
        return True


def is_verilog_vmem(data):
    try:
        BinFile().add_verilog_vmem(data)
    except Exception:
        return False
    else:
        return True


class Segment:
    """A segment is a chunk data with given minimum and maximum address.

    """

    def __init__(self, minimum_address, maximum_address, data, word_size_bytes):
        self.minimum_address = minimum_address
        self.maximum_address = maximum_address
        self.data = bytearray(data)
        self.word_size_bytes = word_size_bytes

    @property
    def address(self):
        return self.minimum_address // self.word_size_bytes

    def chunks(self, size=32, alignment=1, padding=b''):
        """Yield data chunks of `size` words, aligned as given by `alignment`.

        Each chunk is itself a Segment.

        `size` and `alignment` are in words. `size` must be a multiple of
        `alignment`. If set, `padding` must be a word value.

        If `padding` is set, the first and final chunks are padded so that:
            1. The first chunk is aligned even if the segment itself is not.
            2. The final chunk's size is a multiple of `alignment`.

        """

        if (size % alignment) != 0:
            raise Error(f'size {size} is not a multiple of alignment {alignment}')

        if padding and len(padding) != self.word_size_bytes:
            raise Error(f'padding must be a word value (size {self.word_size_bytes}),'
                        f' got {padding}')

        size *= self.word_size_bytes
        alignment *= self.word_size_bytes
        address = self.minimum_address
        data = self.data

        # Apply padding to first and final chunk, if padding is non-empty.
        align_offset = address % alignment
        address -= align_offset * bool(padding)
        data = align_offset // self.word_size_bytes * padding + data
        data += (alignment - len(data)) % alignment // self.word_size_bytes * padding

        # First chunk may be non-aligned and shorter than `size` if padding is empty.
        chunk_offset = (address % alignment)

        if chunk_offset != 0:
            first_chunk_size = (alignment - chunk_offset)
            yield Segment(address,
                          address + size,
                          data[:first_chunk_size],
                          self.word_size_bytes)
            address += first_chunk_size
            data = data[first_chunk_size:]
        else:
            first_chunk_size = 0

        for offset in range(0, len(data), size):
            yield Segment(address + offset,
                          address + offset + size,
                          data[offset:offset + size],
                          self.word_size_bytes)

    def add_data(self, minimum_address, maximum_address, data, overwrite):
        """Add given data to this segment. The added data must be adjacent to
        the current segment data, otherwise an exception is thrown.

        """

        if minimum_address == self.maximum_address:
            self.maximum_address = maximum_address
            self.data += data
        elif maximum_address == self.minimum_address:
            self.minimum_address = minimum_address
            self.data = data + self.data
        elif (overwrite
              and minimum_address < self.maximum_address
              and maximum_address > self.minimum_address):
            self_data_offset = minimum_address - self.minimum_address

            # Prepend data.
            if self_data_offset < 0:
                self_data_offset *= -1
                self.data = data[:self_data_offset] + self.data
                del data[:self_data_offset]
                self.minimum_address = minimum_address

            # Overwrite overlapping part.
            self_data_left = len(self.data) - self_data_offset

            if len(data) <= self_data_left:
                self.data[self_data_offset:self_data_offset + len(data)] = data
                data = bytearray()
            else:
                self.data[self_data_offset:] = data[:self_data_left]
                data = data[self_data_left:]

            # Append data.
            if len(data) > 0:
                self.data += data
                self.maximum_address = maximum_address
        else:
            raise AddDataError(
                'data added to a segment must be adjacent to or overlapping '
                'with the original segment data')

    def remove_data(self, minimum_address, maximum_address):
        """Remove given data range from this segment. Returns the second
        segment if the removed data splits this segment in two.

        """

        if ((minimum_address >= self.maximum_address)
            or (maximum_address <= self.minimum_address)):
            return

        if minimum_address < self.minimum_address:
            minimum_address = self.minimum_address

        if maximum_address > self.maximum_address:
            maximum_address = self.maximum_address

        remove_size = maximum_address - minimum_address
        part1_size = minimum_address - self.minimum_address
        part1_data = self.data[0:part1_size]
        part2_data = self.data[part1_size + remove_size:]

        if len(part1_data) and len(part2_data):
            # Update this segment and return the second segment.
            self.maximum_address = self.minimum_address + part1_size
            self.data = part1_data

            return Segment(maximum_address,
                           maximum_address + len(part2_data),
                           part2_data,
                           self.word_size_bytes)
        else:
            # Update this segment.
            if len(part1_data) > 0:
                self.maximum_address = minimum_address
                self.data = part1_data
            elif len(part2_data) > 0:
                self.minimum_address = maximum_address
                self.data = part2_data
            else:
                self.maximum_address = self.minimum_address
                self.data = bytearray()

    def __eq__(self, other):
        if isinstance(other, tuple):
            return self.address, self.data == other
        elif isinstance(other, Segment):
            return ((self.minimum_address == other.minimum_address)
                    and (self.maximum_address == other.maximum_address)
                    and (self.data == other.data)
                    and (self.word_size_bytes == other.word_size_bytes))
        else:
            return False

    def __iter__(self):
        # Allows unpacking as ``address, data = segment``.
        yield self.address
        yield self.data

    def __repr__(self):
        return f'Segment(address={self.address}, data={self.data})'

    def __len__(self):
        return len(self.data) // self.word_size_bytes


_Segment = Segment


class Segments:
    """A list of segments.

    """

    def __init__(self, word_size_bytes):
        self.word_size_bytes = word_size_bytes
        self._current_segment = None
        self._current_segment_index = None
        self._list = []

    def __str__(self):
        return '\n'.join([str(s) for s in self._list])

    def __iter__(self):
        """Iterate over all segments.

        """

        for segment in self._list:
            yield segment

    def __getitem__(self, index):
        try:
            return self._list[index]
        except IndexError:
            raise Error('segment does not exist')

    @property
    def minimum_address(self):
        """The minimum address of the data, or ``None`` if no data is
        available.

        """

        if not self._list:
            return None

        return self._list[0].minimum_address

    @property
    def maximum_address(self):
        """The maximum address of the data, or ``None`` if no data is
        available.

        """

        if not self._list:
            return None

        return self._list[-1].maximum_address

    def add(self, segment, overwrite=False):
        """Add segments by ascending address.

        """

        if self._list:
            if segment.minimum_address == self._current_segment.maximum_address:
                # Fast insertion for adjacent segments.
                self._current_segment.add_data(segment.minimum_address,
                                               segment.maximum_address,
                                               segment.data,
                                               overwrite)
            else:
                # Linear insert.
                for i, s in enumerate(self._list):
                    if segment.minimum_address <= s.maximum_address:
                        break

                if segment.minimum_address > s.maximum_address:
                    # Non-overlapping, non-adjacent after.
                    self._list.append(segment)
                elif segment.maximum_address < s.minimum_address:
                    # Non-overlapping, non-adjacent before.
                    self._list.insert(i, segment)
                else:
                    # Adjacent or overlapping.
                    s.add_data(segment.minimum_address,
                               segment.maximum_address,
                               segment.data,
                               overwrite)
                    segment = s

                self._current_segment = segment
                self._current_segment_index = i

            # Remove overwritten and merge adjacent segments.
            while self._current_segment is not self._list[-1]:
                s = self._list[self._current_segment_index + 1]

                if self._current_segment.maximum_address >= s.maximum_address:
                    # The whole segment is overwritten.
                    del self._list[self._current_segment_index + 1]
                elif self._current_segment.maximum_address >= s.minimum_address:
                    # Adjacent or beginning of the segment overwritten.
                    self._current_segment.add_data(
                        self._current_segment.maximum_address,
                        s.maximum_address,
                        s.data[self._current_segment.maximum_address - s.minimum_address:],
                        overwrite=False)
                    del self._list[self._current_segment_index+1]
                    break
                else:
                    # Segments are not overlapping, nor adjacent.
                    break
        else:
            self._list.append(segment)
            self._current_segment = segment
            self._current_segment_index = 0

    def remove(self, minimum_address, maximum_address):
        new_list = []

        for segment in self._list:
            split = segment.remove_data(minimum_address, maximum_address)

            if segment.minimum_address < segment.maximum_address:
                new_list.append(segment)

            if split:
                new_list.append(split)

        self._list = new_list

    def chunks(self, size=32, alignment=1, padding=b''):
        """Iterate over all segments and yield chunks of the data.
        
        The chunks are `size` words long, aligned as given by `alignment`.

        Each chunk is itself a Segment.

        `size` and `alignment` are in words. `size` must be a multiple of
        `alignment`. If set, `padding` must be a word value.

        If `padding` is set, the first and final chunks of each segment are
        padded so that:
            1. The first chunk is aligned even if the segment itself is not.
            2. The final chunk's size is a multiple of `alignment`.

        """

        if (size % alignment) != 0:
            raise Error(f'size {size} is not a multiple of alignment {alignment}')

        if padding and len(padding) != self.word_size_bytes:
            raise Error(f'padding must be a word value (size {self.word_size_bytes}),'
                        f' got {padding}')

        previous = Segment(-1, -1, b'', 1)

        for segment in self:
            for chunk in segment.chunks(size, alignment, padding):
                # When chunks are padded to alignment, the final chunk of the previous
                # segment and the first chunk of the current segment may overlap by
                # one alignment block. To avoid overwriting data from the lower
                # segment, the chunks must be merged.
                if chunk.address < previous.address + len(previous):
                    low = previous.data[-alignment * self.word_size_bytes:]
                    high = chunk.data[:alignment * self.word_size_bytes]
                    merged = int.to_bytes(int.from_bytes(low, 'big') ^
                                          int.from_bytes(high, 'big') ^
                                          int.from_bytes(alignment * padding, 'big'),
                                          alignment * self.word_size_bytes, 'big')
                    chunk.data = merged + chunk.data[alignment * self.word_size_bytes:]

                yield chunk

            previous = chunk

    def __len__(self):
        """Get the number of segments.

        """

        return len(self._list)


_Segments = Segments
    

class BinFile:
    """A binary file.

    `filenames` may be a single file or a list of files. Each file is
    opened and its data added, given that the format is Motorola
    S-Records, Intel HEX or TI-TXT.

    Set `overwrite` to ``True`` to allow already added data to be
    overwritten.

    `word_size_bits` is the number of bits per word.

    `header_encoding` is the encoding used to encode and decode the
    file header (if any). Give as ``None`` to disable encoding,
    leaving the header as an untouched bytes object.

    """

    def __init__(self,
                 filenames=None,
                 overwrite=False,
                 word_size_bits=DEFAULT_WORD_SIZE_BITS,
                 header_encoding='utf-8'):
        if (word_size_bits % 8) != 0:
            raise Error(
                f'word size must be a multiple of 8 bits, but got {word_size_bits} '
                f'bits')

        self.word_size_bits = word_size_bits
        self.word_size_bytes = (word_size_bits // 8)
        self._header_encoding = header_encoding
        self._header = None
        self._execution_start_address = None
        self._segments = Segments(self.word_size_bytes)

        if filenames is not None:
            if isinstance(filenames, str):
                filenames = [filenames]

            for filename in filenames:
                self.add_file(filename, overwrite=overwrite)

    def __setitem__(self, key, data):
        """Write data to given absolute address or address range.

        """

        if isinstance(key, slice):
            if key.start is None:
                address = self.minimum_address
            else:
                address = key.start
        else:
            address = key
            data = hex((0x80 << (8 * self.word_size_bytes)) | data)
            data = binascii.unhexlify(data[4:])

        self.add_binary(data, address, overwrite=True)

    def __getitem__(self, key):
        """Read data from given absolute address or address range.

        """

        if isinstance(key, slice):
            if key.start is None:
                minimum_address = self.minimum_address
            else:
                minimum_address = key.start

            if key.stop is None:
                maximum_address = self.maximum_address
            else:
                maximum_address = key.stop

            return self.as_binary(minimum_address, maximum_address)
        else:
            if key < self.minimum_address or key >= self.maximum_address:
                raise IndexError(f'binary file index {key} out of range')

            return int(binascii.hexlify(self.as_binary(key, key + 1)), 16)


    def __len__(self):
        """Number of words in the file.

        """

        length = sum([len(segment.data) for segment in self.segments])
        length //= self.word_size_bytes

        return length

    def __iadd__(self, other):
        self.add_srec(other.as_srec())

        return self

    def __str__(self):
        return str(self._segments)

    @property
    def execution_start_address(self):
        """The execution start address, or ``None`` if missing.

        """

        return self._execution_start_address

    @execution_start_address.setter
    def execution_start_address(self, address):
        self._execution_start_address = address

    @property
    def minimum_address(self):
        """The minimum address of the data, or ``None`` if the file is empty.

        """

        minimum_address = self._segments.minimum_address

        if minimum_address is not None:
            minimum_address //= self.word_size_bytes

        return minimum_address

    @property
    def maximum_address(self):
        """The maximum address of the data plus one, or ``None`` if the file
        is empty.

        """

        maximum_address = self._segments.maximum_address

        if maximum_address is not None:
            maximum_address //= self.word_size_bytes

        return maximum_address

    @property
    def header(self):
        """The binary file header, or ``None`` if missing. See
        :class:`BinFile's<.BinFile>` `header_encoding` argument for
        encoding options.

        """

        if self._header_encoding is None:
            return self._header
        else:
            return self._header.decode(self._header_encoding)

    @header.setter
    def header(self, header):
        if self._header_encoding is None:
            if not isinstance(header, bytes):
                raise TypeError(f'expected a bytes object, but got {type(header)}')

            self._header = header
        else:
            self._header = header.encode(self._header_encoding)

    @property
    def segments(self):
        """The segments object. Can be used to iterate over all segments in
        the binary.

        Below is an example iterating over all segments, two in this
        case, and printing them.

        >>> for segment in binfile.segments:
        ...     print(segment)
        ...
        Segment(address=0, data=bytearray(b'\\x00\\x01\\x02'))
        Segment(address=10, data=bytearray(b'\\x03\\x04\\x05'))

        All segments can be split into smaller pieces using the
        `chunks(size=32, alignment=1)` method.

        >>> for chunk in binfile.segments.chunks(2):
        ...     print(chunk)
        ...
        Segment(address=0, data=bytearray(b'\\x00\\x01'))
        Segment(address=2, data=bytearray(b'\\x02'))
        Segment(address=10, data=bytearray(b'\\x03\\x04'))
        Segment(address=12, data=bytearray(b'\\x05'))

        Each segment can be split into smaller pieces using the
        `chunks(size=32, alignment=1)` method on a single segment.

        >>> for segment in binfile.segments:
        ...     print(segment)
        ...     for chunk in segment.chunks(2):
        ...         print(chunk)
        ...
        Segment(address=0, data=bytearray(b'\\x00\\x01\\x02'))
        Segment(address=0, data=bytearray(b'\\x00\\x01'))
        Segment(address=2, data=bytearray(b'\\x02'))
        Segment(address=10, data=bytearray(b'\\x03\\x04\\x05'))
        Segment(address=10, data=bytearray(b'\\x03\\x04'))
        Segment(address=12, data=bytearray(b'\\x05'))

        """

        return self._segments

    def add(self, data, overwrite=False):
        """Add given data by guessing its format. Supported formats are
        Motorola S-Records, Intel HEX, TI-TXT, Verilog VMEM and UF2.
        Set `overwrite` to ``True`` to allow already added data to be
        overwritten.

        """

        if is_uf2_data(data):
            self.add_uf2(data, overwrite)
        elif is_srec(data):
            self.add_srec(data, overwrite)
        elif is_ihex(data):
            self.add_ihex(data, overwrite)
        elif is_ti_txt(data):
            self.add_ti_txt(data, overwrite)
        elif is_verilog_vmem(data):
            self.add_verilog_vmem(data, overwrite)
        else:
            raise UnsupportedFileFormatError()

    def add_uf2(self, data, overwrite=False, family_id=None,
                ordinary_only=True):
        """Add UF2 blocks from bytes or a binary file-like object.

        UF2 addresses are byte addresses and are used directly.  When
        `family_id` is given, only blocks carrying the family-ID-present
        flag and that identifier are added.  By default file-container,
        non-main-flash, MD5-checksum and extension-tag blocks are skipped
        as they are outside the ordinary direct-flash data scope.
        """

        if isinstance(data, (bytes, bytearray, memoryview)):
            source = BytesIO(bytes(data))
        elif hasattr(data, 'read'):
            source = data
        else:
            raise Error(
                "expected UF2 bytes or a binary file-like object, "
                f"got {type(data).__name__}")

        for block in iter_uf2_blocks(source):
            if family_id is not None:
                if not (block.flags & UF2_FLAG_FAMILY_ID_PRESENT):
                    continue
                if block.family_id != family_id:
                    continue

            if ordinary_only and (block.flags & UF2_SCOPE_EXCLUDED_FLAGS):
                continue

            # UF2 addresses are byte addresses.  Keep the segment's word
            # size at one even if the BinFile was constructed for another
            # legacy word size.
            self._segments.add(
                Segment(block.address,
                        block.address + block.payload_size,
                        bytearray(block.payload),
                        1),
                overwrite)

    def add_srec(self, records, overwrite=False):
        """Add given Motorola S-Records string. Set `overwrite` to ``True`` to
        allow already added data to be overwritten.

        """

        for record in StringIO(records):
            record = record.strip()

            # Ignore blank lines.
            if not record:
                continue

            type_, address, size, data = unpack_srec(record)

            if type_ == '0':
                self._header = data
            elif type_ in '123':
                address *= self.word_size_bytes
                self._segments.add(Segment(address,
                                           address + size,
                                           data,
                                           self.word_size_bytes),
                                   overwrite)
            elif type_ in '789':
                self.execution_start_address = address

    def add_ihex(self, records, overwrite=False):
        """Add given Intel HEX records string. Set `overwrite` to ``True`` to
        allow already added data to be overwritten.

        """

        extended_segment_address = 0
        extended_linear_address = 0

        for record in StringIO(records):
            record = record.strip()

            # Ignore blank lines.
            if not record:
                continue

            type_, address, size, data = unpack_ihex(record)

            if type_ == IHEX_DATA:
                address = (address
                           + extended_segment_address
                           + extended_linear_address)
                address *= self.word_size_bytes
                self._segments.add(Segment(address,
                                           address + size,
                                           data,
                                           self.word_size_bytes),
                                   overwrite)
            elif type_ == IHEX_END_OF_FILE:
                pass
            elif type_ == IHEX_EXTENDED_SEGMENT_ADDRESS:
                extended_segment_address = int(binascii.hexlify(data), 16)
                extended_segment_address *= 16
            elif type_ == IHEX_EXTENDED_LINEAR_ADDRESS:
                extended_linear_address = int(binascii.hexlify(data), 16)
                extended_linear_address <<= 16
            elif type_ in [IHEX_START_SEGMENT_ADDRESS, IHEX_START_LINEAR_ADDRESS]:
                self.execution_start_address = int(binascii.hexlify(data), 16)
            else:
                raise Error(f"expected type 1..5 in record {record}, but got {type_}")

    def add_ti_txt(self, lines, overwrite=False):
        """Add given TI-TXT string `lines`. Set `overwrite` to ``True`` to
        allow already added data to be overwritten.

        """

        address = None
        eof_found = False

        for line in StringIO(lines):
            # Abort if data is found after end of file.
            if eof_found:
                raise Error("bad file terminator")

            line = line.strip()

            if len(line) < 1:
                raise Error("bad line length")

            if line[0] == 'q':
                eof_found = True
            elif line[0] == '@':
                try:
                    address = int(line[1:], 16)
                except ValueError:
                    raise Error("bad section address")
            else:
                # Try to decode the data.
                try:
                    data = bytearray(binascii.unhexlify(line.replace(' ', '')))
                except (TypeError, binascii.Error):
                    raise Error("bad data")

                size = len(data)

                # Check that there are correct number of bytes per
                # line. There should TI_TXT_BYTES_PER_LINE. Only
                # exception is last line of section which may be
                # shorter.
                if size > TI_TXT_BYTES_PER_LINE:
                    raise Error("bad line length")

                if address is None:
                    raise Error("missing section address")

                self._segments.add(Segment(address,
                                           address + size,
                                           data,
                                           self.word_size_bytes),
                                   overwrite)

                if size == TI_TXT_BYTES_PER_LINE:
                    address += size
                else:
                    address = None

        if not eof_found:
            raise Error("missing file terminator")

    def add_verilog_vmem(self, data, overwrite=False):
        address = None
        chunk = b''
        words = re.split(r'\s+', comment_remover(data).strip())
        word_size_bytes = None

        for word in words:
            if not word.startswith('@'):
                length = len(word)

                if (length % 2) != 0:
                    raise Error('Invalid word length.')

                length //= 2

                if word_size_bytes is None:
                    word_size_bytes = length
                elif length != word_size_bytes:
                    raise Error(
                        f'Mixed word lengths {length} and {word_size_bytes}.')

        for word in words:
            if word.startswith('@'):
                if address is not None:
                    self._segments.add(Segment(address,
                                               address + len(chunk),
                                               chunk,
                                               self.word_size_bytes))

                address = int(word[1:], 16) * word_size_bytes
                chunk = b''
            else:
                chunk += bytes.fromhex(word)

        if address is not None and chunk:
            self._segments.add(Segment(address,
                                       address + len(chunk),
                                       chunk,
                                       self.word_size_bytes))

    def add_binary(self, data, address=0, overwrite=False):
        """Add given data at given address. Set `overwrite` to ``True`` to
        allow already added data to be overwritten.

        """

        address *= self.word_size_bytes
        self._segments.add(Segment(address,
                                   address + len(data),
                                   bytearray(data),
                                   self.word_size_bytes),
                           overwrite)

    def add_elf(self, data, overwrite=True):
        """Add given ELF data.

        """

        elffile = ELFFile(BytesIO(data))

        self.execution_start_address = elffile.header['e_entry']

        for segment in elffile.iter_segments():
            if segment['p_type'] != 'PT_LOAD':
                 continue

            segment_address = segment['p_paddr']
            segment_offset = segment['p_offset']
            segment_size = segment['p_filesz']

            for section in elffile.iter_sections():
                offset = section['sh_offset']
                size = section['sh_size']
                address = segment_address + offset - segment_offset

                if size == 0:
                    continue

                if segment_offset <= offset < segment_offset + segment_size:
                    if section['sh_type'] == 'SHT_NOBITS':
                        continue

                    if (section['sh_flags'] & SH_FLAGS.SHF_ALLOC) == 0:
                        continue

                    self._segments.add(Segment(address,
                                               address + size,
                                               data[offset:offset + size],
                                               self.word_size_bytes),
                                       overwrite)

    def add_microchip_hex(self, records, overwrite=False):
        """Add given Microchip HEX data.

        Microchip's HEX format is identical to Intel's except an address in
        the HEX file is twice the actual machine address. For example:

        :02000E00E4C943

            :       Start code
            02      Record contains two data bytes
            000E    Address 0x000E; Machine address is 0x000E // 2 == 0x0007
            00      Record type is data
            E4      Low byte at address 0x0007 is 0xE4
            C9      High byte at address 0x0007 is 0xC9

        Microchip HEX records therefore need to be parsed as if the word size
        is one byte, but the parsed data must be handled as if the word size
        is two bytes. This is true for both 8-bit PICs such as PIC18 and
        16-bit PICs such as PIC24.

        """

        self.word_size_bytes = 1
        self.add_ihex(records, overwrite)
        self.word_size_bytes = 2
        self.segments.word_size_bytes = 2

        for segment in self.segments:
            segment.word_size_bytes = 2

    def add_file(self, filename, overwrite=False):
        """Open given file and add its data by guessing its format.

        Supported formats include Motorola S-Records, Intel HEX, TI-TXT,
        Verilog VMEM, ELF (via the dedicated helper/auto fallback) and
        UF2.  Set `overwrite` to ``True`` to allow already added data to
        be overwritten.

        """

        with open(filename, 'rb') as fin:
            magic_prefix = fin.read(8)

            if magic_prefix == UF2_MAGIC_START_BYTES:
                fin.seek(0)
                self.add_uf2(fin, overwrite=overwrite)
                return

            fin.seek(0)

            try:
                data = fin.read().decode('utf-8')
            except UnicodeDecodeError:
                raise UnsupportedFileFormatError()

        self.add(data, overwrite)

    def add_uf2_file(self, filename, overwrite=False, family_id=None,
                     ordinary_only=True):
        """Open a UF2 file and add its ordinary flash data blocks.

        Set `overwrite` to ``True`` to allow overlapping or repeated
        segments to overwrite existing data.  See :meth:`add_uf2` for
        family filtering.
        """

        with open(filename, 'rb') as fin:
            self.add_uf2(fin,
                         overwrite=overwrite,
                         family_id=family_id,
                         ordinary_only=ordinary_only)

    def add_srec_file(self, filename, overwrite=False):
        """Open given Motorola S-Records file and add its records. Set
        `overwrite` to ``True`` to allow already added data to be
        overwritten.

        """

        with open(filename, 'r') as fin:
            self.add_srec(fin.read(), overwrite)

    def add_ihex_file(self, filename, overwrite=False):
        """Open given Intel HEX file and add its records. Set `overwrite` to
        ``True`` to allow already added data to be overwritten.

        """

        with open(filename, 'r') as fin:
            self.add_ihex(fin.read(), overwrite)

    def add_ti_txt_file(self, filename, overwrite=False):
        """Open given TI-TXT file and add its contents. Set `overwrite` to
        ``True`` to allow already added data to be overwritten.

        """

        with open(filename, 'r') as fin:
            self.add_ti_txt(fin.read(), overwrite)

    def add_verilog_vmem_file(self, filename, overwrite=False):
        """Open given Verilog VMEM file and add its contents. Set `overwrite` to
        ``True`` to allow already added data to be overwritten.

        """

        with open(filename, 'r') as fin:
            self.add_verilog_vmem(fin.read(), overwrite)

    def add_binary_file(self, filename, address=0, overwrite=False):
        """Open given binary file and add its contents. Set `overwrite` to
        ``True`` to allow already added data to be overwritten.

        """

        with open(filename, 'rb') as fin:
            self.add_binary(fin.read(), address, overwrite)

    def add_elf_file(self, filename, overwrite=False):
        """Open given ELF file and add its contents. Set `overwrite` to
        ``True`` to allow already added data to be overwritten.

        """

        with open(filename, 'rb') as fin:
            self.add_elf(fin.read(), overwrite)

    def add_microchip_hex_file(self, filename, overwrite=False):
        """Open given Microchip HEX file and add its contents. Set `overwrite`
        to ``True`` to allow already added data to be overwritten.

        """

        with open(filename, 'r') as fin:
            self.add_microchip_hex(fin.read(), overwrite)

    def as_srec(self, number_of_data_bytes=32, address_length_bits=32):
        """Format the binary file as Motorola S-Records records and return
        them as a string.

        `number_of_data_bytes` is the number of data bytes in each
        record.

        `address_length_bits` is the number of address bits in each
        record.

        >>> print(binfile.as_srec())
        S32500000100214601360121470136007EFE09D219012146017E17C20001FF5F16002148011973
        S32500000120194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B73214601342199
        S5030002FA

        """

        header = []

        if self._header is not None:
            record = pack_srec('0', 0, len(self._header), self._header)
            header.append(record)

        type_ = str((address_length_bits // 8) - 1)

        if type_ not in '123':
            raise Error(f"expected data record type 1..3, but got {type_}")

        data = [pack_srec(type_, address, len(data), data)
                for address, data in self._segments.chunks(
                        number_of_data_bytes // self.word_size_bytes)]
        number_of_records = len(data)

        if number_of_records <= 0xffff:
            footer = [pack_srec('5', number_of_records, 0, None)]
        elif number_of_records <= 0xffffff:
            footer = [pack_srec('6', number_of_records, 0, None)]
        else:
            raise Error(f'too many records {number_of_records}')

        # Add the execution start address.
        if self.execution_start_address is not None:
            if type_ == '1':
                record = pack_srec('9', self.execution_start_address, 0, None)
            elif type_ == '2':
                record = pack_srec('8', self.execution_start_address, 0, None)
            else:
                record = pack_srec('7', self.execution_start_address, 0, None)

            footer.append(record)

        return '\n'.join(header + data + footer) + '\n'

    def as_ihex(self, number_of_data_bytes=32, address_length_bits=32):
        """Format the binary file as Intel HEX records and return them as a
        string.

        `number_of_data_bytes` is the number of data bytes in each
        record.

        `address_length_bits` is the number of address bits in each
        record.

        >>> print(binfile.as_ihex())
        :20010000214601360121470136007EFE09D219012146017E17C20001FF5F16002148011979
        :20012000194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B7321460134219F
        :00000001FF

        """

        def i32hex(address, extended_linear_address, data_address):
            if address > 0xffffffff:
                raise Error(
                    'cannot address more than 4 GB in I32HEX files (32 '
                    'bits addresses)')

            address_upper_16_bits = (address >> 16)
            address &= 0xffff

            # All segments are sorted by address. Update the
            # extended linear address when required.
            if address_upper_16_bits > extended_linear_address:
                extended_linear_address = address_upper_16_bits
                packed = pack_ihex(
                    IHEX_EXTENDED_LINEAR_ADDRESS,
                    0,
                    2,
                    binascii.unhexlify(f'{extended_linear_address:04X}'))
                data_address.append(packed)

            return address, extended_linear_address

        def i16hex(address, extended_segment_address, data_address):
            if address > 16 * 0xffff + 0xffff:
                raise Error(
                    'cannot address more than 1 MB in I16HEX files (20 '
                    'bits addresses)')

            address_lower = (address - 16 * extended_segment_address)

            # All segments are sorted by address. Update the
            # extended segment address when required.
            if address_lower > 0xffff:
                extended_segment_address = (4096 * (address >> 16))

                if extended_segment_address > 0xffff:
                    extended_segment_address = 0xffff

                address_lower = (address - 16 * extended_segment_address)
                packed = pack_ihex(
                    IHEX_EXTENDED_SEGMENT_ADDRESS,
                    0,
                    2,
                    binascii.unhexlify(f'{extended_segment_address:04X}'))
                data_address.append(packed)

            return address_lower, extended_segment_address

        def i8hex(address):
            if address > 0xffff:
                raise Error(
                    'cannot address more than 64 kB in I8HEX files (16 '
                    'bits addresses)')

        data_address = []
        extended_segment_address = 0
        extended_linear_address = 0
        number_of_data_words = number_of_data_bytes // self.word_size_bytes

        for address, data in self._segments.chunks(number_of_data_words):
            if address_length_bits == 32:
                address, extended_linear_address = i32hex(address,
                                                          extended_linear_address,
                                                          data_address)
            elif address_length_bits == 24:
                address, extended_segment_address = i16hex(address,
                                                           extended_segment_address,
                                                           data_address)
            elif address_length_bits == 16:
                i8hex(address)
            else:
                raise Error(f'expected address length 16, 24 or 32, but got '
                            f'{address_length_bits}')

            data_address.append(pack_ihex(IHEX_DATA,
                                          address,
                                          len(data),
                                          data))

        footer = []

        if self.execution_start_address is not None:
            if address_length_bits == 24:
                address = binascii.unhexlify(f'{self.execution_start_address:08X}')
                footer.append(pack_ihex(IHEX_START_SEGMENT_ADDRESS,
                                        0,
                                        4,
                                        address))
            elif address_length_bits == 32:
                address = binascii.unhexlify(f'{self.execution_start_address:08X}')
                footer.append(pack_ihex(IHEX_START_LINEAR_ADDRESS,
                                        0,
                                        4,
                                        address))

        footer.append(pack_ihex(IHEX_END_OF_FILE, 0, 0, None))

        return '\n'.join(data_address + footer) + '\n'

    def as_microchip_hex(self, number_of_data_bytes=32, address_length_bits=32):
        """Format the binary file as Microchip HEX records and return them as a
        string.

        `number_of_data_bytes` is the number of data bytes in each
        record.

        `address_length_bits` is the number of address bits in each
        record.

        >>> print(binfile.as_microchip_hex())
        :20010000214601360121470136007EFE09D219012146017E17C20001FF5F16002148011979
        :20012000194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B7321460134219F
        :00000001FF

        """

        self.word_size_bytes = 1
        self.segments.word_size_bytes = 1

        for segment in self.segments:
            segment.word_size_bytes = 1

        records = self.as_ihex(number_of_data_bytes, address_length_bits)

        self.word_size_bytes = 2
        self.segments.word_size_bytes = 2

        for segment in self.segments:
            segment.word_size_bytes = 2

        return records

    def as_ti_txt(self):
        """Format the binary file as a TI-TXT file and return it as a string.

        >>> print(binfile.as_ti_txt())
        @0100
        21 46 01 36 01 21 47 01 36 00 7E FE 09 D2 19 01
        21 46 01 7E 17 C2 00 01 FF 5F 16 00 21 48 01 19
        19 4E 79 23 46 23 96 57 78 23 9E DA 3F 01 B2 CA
        3F 01 56 70 2B 5E 71 2B 72 2B 73 21 46 01 34 21
        q

        """

        lines = []
        number_of_data_words = TI_TXT_BYTES_PER_LINE // self.word_size_bytes

        for segment in self._segments:
            lines.append(f'@{segment.address:04X}')

            for _, data in segment.chunks(number_of_data_words):
                lines.append(' '.join(f'{byte:02X}' for byte in data))

        lines.append('q')

        return '\n'.join(lines) + '\n'

    def as_verilog_vmem(self):
        """Format the binary file as a Verilog VMEM file and return it as a string.

        >>> print(binfile.as_verilog_vmem())

        """

        lines = []

        if self._header is not None:
            lines.append(f'/* {self.header} */')

        for segment in self._segments:
            for address, data in segment.chunks(32 // self.word_size_bytes):
                words = []

                for i in range(0, len(data), self.word_size_bytes):
                    word = ''

                    for byte in data[i:i + self.word_size_bytes]:
                        word += f'{byte:02X}'

                    words.append(word)

                data_hex = ' '.join(words)
                lines.append(f'@{address:08X} {data_hex}')

        return '\n'.join(lines) + '\n'

    def as_binary(self,
                  minimum_address=None,
                  maximum_address=None,
                  padding=None):
        """Return a byte string of all data within given address range.

        `minimum_address` is the absolute minimum address of the
        resulting binary data (including). By default this is the
        minimum address in the binary.

        `maximum_address` is the absolute maximum address of the
        resulting binary data (excluding). By default this is the
        maximum address in the binary plus one.

        `padding` is the word value of the padding between
        non-adjacent segments. Give as a bytes object of length 1 when
        the word size is 8 bits, length 2 when the word size is 16
        bits, and so on. By default the padding is ``b'\\xff' *
        word_size_bytes``.

        >>> binfile.as_binary()
        bytearray(b'!F\\x016\\x01!G\\x016\\x00~\\xfe\\t\\xd2\\x19\\x01!F\\x01~\\x17\\xc2\\x00\\x01
        \\xff_\\x16\\x00!H\\x01\\x19\\x19Ny#F#\\x96Wx#\\x9e\\xda?\\x01\\xb2\\xca?\\x01Vp+^q+r+s!
        F\\x014!')

        """

        if len(self._segments) == 0:
            return b''

        if minimum_address is None:
            current_maximum_address = self.minimum_address
        else:
            current_maximum_address = minimum_address

        if maximum_address is None:
            maximum_address = self.maximum_address

        if current_maximum_address >= maximum_address:
            return b''

        if padding is None:
            padding = b'\xff' * self.word_size_bytes

        binary = bytearray()

        for address, data in self._segments:
            length = len(data) // self.word_size_bytes

            # Discard data below the minimum address.
            if address < current_maximum_address:
                if address + length <= current_maximum_address:
                    continue

                offset = (current_maximum_address - address) * self.word_size_bytes
                data = data[offset:]
                length = len(data) // self.word_size_bytes
                address = current_maximum_address

            # Discard data above the maximum address.
            if address + length > maximum_address:
                if address < maximum_address:
                    size = (maximum_address - address) * self.word_size_bytes
                    data = data[:size]
                    length = len(data) // self.word_size_bytes
                elif maximum_address >= current_maximum_address:
                    binary += padding * (maximum_address - current_maximum_address)
                    break

            binary += padding * (address - current_maximum_address)
            binary += data
            current_maximum_address = address + length

        return binary

    def as_array(self, minimum_address=None, padding=None, separator=', '):
        """Format the binary file as a string values separated by given
        separator `separator`. This function can be used to generate
        array initialization code for C and other languages.

        `minimum_address` is the absolute minimum address of the
        resulting binary data. By default this is the minimum address
        in the binary.

        `padding` is the word value of the padding between
        non-adjacent segments. Give as a bytes object of length 1 when
        the word size is 8 bits, length 2 when the word size is 16
        bits, and so on. By default the padding is ``b'\\xff' *
        word_size_bytes``.

        >>> binfile.as_array()
        '0x21, 0x46, 0x01, 0x36, 0x01, 0x21, 0x47, 0x01, 0x36, 0x00, 0x7e,
         0xfe, 0x09, 0xd2, 0x19, 0x01, 0x21, 0x46, 0x01, 0x7e, 0x17, 0xc2,
         0x00, 0x01, 0xff, 0x5f, 0x16, 0x00, 0x21, 0x48, 0x01, 0x19, 0x19,
         0x4e, 0x79, 0x23, 0x46, 0x23, 0x96, 0x57, 0x78, 0x23, 0x9e, 0xda,
         0x3f, 0x01, 0xb2, 0xca, 0x3f, 0x01, 0x56, 0x70, 0x2b, 0x5e, 0x71,
         0x2b, 0x72, 0x2b, 0x73, 0x21, 0x46, 0x01, 0x34, 0x21'

        """

        binary_data = self.as_binary(minimum_address,
                                     padding=padding)
        words = []

        for offset in range(0, len(binary_data), self.word_size_bytes):
            word = 0

            for byte in binary_data[offset:offset + self.word_size_bytes]:
                word <<= 8
                word += byte

            words.append(f'0x{word:02x}')

        return separator.join(words)

    def as_hexdump(self):
        """Format the binary file as a hexdump and return it as a string.

        >>> print(binfile.as_hexdump())
        00000100  21 46 01 36 01 21 47 01  36 00 7e fe 09 d2 19 01  |!F.6.!G.6.~.....|
        00000110  21 46 01 7e 17 c2 00 01  ff 5f 16 00 21 48 01 19  |!F.~....._..!H..|
        00000120  19 4e 79 23 46 23 96 57  78 23 9e da 3f 01 b2 ca  |.Ny#F#.Wx#..?...|
        00000130  3f 01 56 70 2b 5e 71 2b  72 2b 73 21 46 01 34 21  |?.Vp+^q+r+s!F.4!|

        """

        # Empty file?
        if len(self) == 0:
            return '\n'

        non_dot_characters = set(string.printable)
        non_dot_characters -= set(string.whitespace)
        non_dot_characters |= set(' ')

        def align_to_line(address):
            return address - (address % (16 // self.word_size_bytes))

        def padding(length):
            return [None] * length

        def format_line(address, data):
            """`data` is a list of integers and None for unused elements.

            """

            data += padding(16 - len(data))
            hexdata = []

            for byte in data:
                if byte is not None:
                    elem = f'{byte:02x}'
                else:
                    elem = '  '

                hexdata.append(elem)

            first_half = ' '.join(hexdata[0:8])
            second_half = ' '.join(hexdata[8:16])
            text = ''

            for byte in data:
                if byte is None:
                    text += ' '
                elif chr(byte) in non_dot_characters:
                    text += chr(byte)
                else:
                    text += '.'

            return (f'{address:08x}  {first_half:23s}  {second_half:23s}  |'
                    f'{text:16s}|')

        # Format one line at a time.
        lines = []
        line_address = align_to_line(self.minimum_address)
        line_data = []

        for chunk in self._segments.chunks(16 // self.word_size_bytes,
                                           16 // self.word_size_bytes):
            aligned_chunk_address = align_to_line(chunk.address)

            if aligned_chunk_address > line_address:
                lines.append(format_line(line_address, line_data))

                if aligned_chunk_address > line_address + 16:
                    lines.append('...')

                line_address = aligned_chunk_address
                line_data = []

            line_data += padding((chunk.address - line_address) * self.word_size_bytes
                                 - len(line_data))
            line_data += [byte for byte in chunk.data]

        lines.append(format_line(line_address, line_data))

        return '\n'.join(lines) + '\n'

    def fill(self, value=None, max_words=None):
        """Fill empty space between segments.

        `value` is the value which is used to fill the empty space. By
        default the value is ``b'\\xff' * word_size_bytes``.

        `max_words` is the maximum number of words to fill between the
        segments. Empty space which larger than this is not
        touched. If ``None``, all empty space is filled.

        """

        if value is None:
            value = b'\xff' * self.word_size_bytes

        previous_segment_maximum_address = None
        fill_segments = []

        for address, data in self._segments:
            address *= self.word_size_bytes
            maximum_address = address + len(data)

            if previous_segment_maximum_address is not None:
                fill_size = address - previous_segment_maximum_address
                fill_size_words = fill_size // self.word_size_bytes

                if max_words is None or fill_size_words <= max_words:
                    fill_segments.append(Segment(
                        previous_segment_maximum_address,
                        previous_segment_maximum_address + fill_size,
                        value * fill_size_words,
                        self.word_size_bytes))

            previous_segment_maximum_address = maximum_address

        for segment in fill_segments:
            self._segments.add(segment)

    def exclude(self, minimum_address, maximum_address):
        """Exclude given range and keep the rest.

        `minimum_address` is the first word address to exclude
        (including).

        `maximum_address` is the last word address to exclude
        (excluding).

        """

        if maximum_address < minimum_address:
            raise Error('bad address range')

        minimum_address *= self.word_size_bytes
        maximum_address *= self.word_size_bytes
        self._segments.remove(minimum_address, maximum_address)

    def crop(self, minimum_address, maximum_address):
        """Keep given range and discard the rest.

        `minimum_address` is the first word address to keep
        (including).

        `maximum_address` is the last word address to keep
        (excluding).

        """

        minimum_address *= self.word_size_bytes
        maximum_address *= self.word_size_bytes
        maximum_address_address = self._segments.maximum_address
        self._segments.remove(0, minimum_address)
        self._segments.remove(maximum_address, maximum_address_address)

    def info(self):
        """Return a string of human readable information about the binary
        file.

        .. code-block:: python

           >>> print(binfile.info())
           Data ranges:

               0x00000100 - 0x00000140 (64 bytes)

        """

        info = ''

        if self._header is not None:
            if self._header_encoding is None:
                header = ''

                for b in self.header:
                    if chr(b) in string.printable:
                        header += chr(b)
                    else:
                        header += f'\\x{b:02x}'
            else:
                header = self.header

            info += f'Header:                  "{header}"\n'

        if self.execution_start_address is not None:
            info += (f'Execution start address: '
                     f'0x{self.execution_start_address:08x}\n')

        info += 'Data ranges:\n\n'

        for address, data in self._segments:
            minimum_address = address
            size = len(data)
            maximum_address = (minimum_address + size // self.word_size_bytes)
            info += 4 * ' '
            info += (f'0x{minimum_address:08x} - 0x{maximum_address:08x} '
                     f'({format_size(size, binary=True)})\n')

        return info

    def layout(self):
        """Return the memory layout as a string.

        .. code-block:: python

           >>> print(binfile.layout())
           0x100                                                      0x140
           ================================================================

        """

        size = self.maximum_address - self.minimum_address
        width = min(80, size)
        chunk_address = self.minimum_address
        chunk_size = size // width
        minimum_address = hex(self.minimum_address)
        maximum_address = hex(self.maximum_address)
        padding = ' ' * max(width - len(minimum_address) - len(maximum_address), 0)
        output = f'{minimum_address}{padding}{maximum_address}\n'

        for i in range(width):
            chunk = copy.deepcopy(self)

            if i < (width - 1):
                maximum_address = chunk_address + chunk_size
            else:
                maximum_address = chunk.maximum_address

            chunk.crop(chunk_address, maximum_address)

            if len(chunk) == 0:
                output += ' '
            elif len(chunk) != (maximum_address - chunk_address):
                output += '-'
            else:
                output += '='

            chunk_address += chunk_size

        return output + '\n'


##############################################################################
# Read-only view of multi-volume Android sparse v1.0 images.
#
# A view is opened over a set of sparse files that all describe the same
# partition (each starting at logical offset zero).  The image is not
# loaded into memory; bytes are fetched from the volumes on demand, so
# arbitrarily large partitions can be inspected with a small, bounded
# memory footprint.
##############################################################################

SPARSE_HEADER_MAGIC = 0xed26ff3a
SPARSE_CHUNK_TYPE_RAW = 0xcac1
SPARSE_CHUNK_TYPE_FILL = 0xcac2
SPARSE_CHUNK_TYPE_DONT_CARE = 0xcac3
SPARSE_CHUNK_TYPE_CRC32 = 0xcac4

_SPARSE_HEADER_SIZE = 28
_SPARSE_CHUNK_HEADER_SIZE = 12
_SPARSE_HEADER_STRUCT = struct.Struct('<IHHHHIIII')
_SPARSE_CHUNK_HEADER_STRUCT = struct.Struct('<HHII')
_SPARSE_IO_BLOCK_SIZE = 1024 * 1024

_SPARSE_KIND_RAW = 0
_SPARSE_KIND_FILL = 1


class SparseError(Error):
    """Base class for multi-volume Android sparse image errors."""

    pass


class SparseFormatError(SparseError):
    """A sparse volume is malformed.

    `path` is the offending file and `offset` the file offset of the
    header or chunk that failed validation.
    """

    def __init__(self, path, offset, message):
        self.path = path
        self.offset = offset
        super().__init__(f'{path}: file offset {offset}: {message}')


class SparseChecksumError(SparseFormatError):
    """A checksum in a sparse volume does not match its contents.

    `expected` is the checksum stored in the file and `actual` the
    checksum computed from the data, with DONT_CARE areas counted as
    zero bytes, as mandated by the Android sparse format.
    """

    def __init__(self, path, offset, expected, actual, what):
        self.expected = expected
        self.actual = actual
        super().__init__(
            path,
            offset,
            f'{what} checksum mismatch: stored 0x{expected:08x}, '
            f'computed 0x{actual:08x}')


class SparseConflictError(SparseError):
    """Two volumes provide different bytes for the same logical range.

    `paths` holds the two conflicting volumes and `offset` the first
    conflicting logical byte offset.
    """

    def __init__(self, path_a, path_b, offset):
        self.paths = (path_a, path_b)
        self.offset = offset
        super().__init__(
            f'{path_a} and {path_b} provide different bytes; '
            f'first conflict at logical offset {offset}')


class SparseVolumeMismatchError(SparseError):
    """Volumes of one partition disagree on block size or logical size."""

    def __init__(self, first_path, other_path,
                 block_size, total_blocks,
                 other_block_size, other_total_blocks):
        self.paths = (first_path, other_path)
        super().__init__(
            f'{other_path} declares block size {other_block_size} and '
            f'{other_total_blocks} blocks, but {first_path} declares '
            f'block size {block_size} and {total_blocks} blocks')


class SparseSegment(namedtuple('SparseSegment', ['offset', 'length', 'data'])):
    """One piece of a :meth:`SparseImageSet.read` result.

    `offset` and `length` locate the piece within the partition.  `data`
    holds the covered bytes, or is ``None`` for a hole, a range that no
    volume provides.
    """

    __slots__ = ()


def _gf2_matrix_times(matrix, vector):
    result = 0
    index = 0

    while vector:
        if vector & 1:
            result ^= matrix[index]
        vector >>= 1
        index += 1

    return result


def _gf2_matrix_square(matrix):
    return [_gf2_matrix_times(matrix, column) for column in matrix]


def _sparse_crc32_combine(crc1, crc2, length2):
    """CRC-32 of the concatenation of two byte strings, given their
    individual CRC-32 values and the length of the second one.

    Pure Python port of zlib's crc32_combine().
    """

    if length2 <= 0:
        return crc1 & 0xffffffff

    # Operator for one zero bit in odd.
    odd = [0] * 32
    odd[0] = 0xedb88320
    row = 1

    for n in range(1, 32):
        odd[n] = row
        row <<= 1

    # Operators for two and four zero bits.
    even = _gf2_matrix_square(odd)
    odd = _gf2_matrix_square(even)

    crc1 &= 0xffffffff
    crc2 &= 0xffffffff

    # Apply length2 zero bytes to crc1, then combine with crc2.
    while True:
        even = _gf2_matrix_square(odd)
        if length2 & 1:
            crc1 = _gf2_matrix_times(even, crc1)
        length2 >>= 1

        if not length2:
            break

        odd = _gf2_matrix_square(even)
        if length2 & 1:
            crc1 = _gf2_matrix_times(odd, crc1)
        length2 >>= 1

        if not length2:
            break

    return crc1 ^ crc2


def _sparse_crc32_zeros(length):
    """CRC-32 of `length` zero bytes, in O(log(length)) time."""

    result = 0
    base_crc = zlib.crc32(b'\x00')
    base_length = 1

    while length:
        if length & 1:
            result = _sparse_crc32_combine(result, base_crc, base_length)
        length >>= 1
        if length:
            base_crc = _sparse_crc32_combine(base_crc, base_crc, base_length)
            base_length *= 2

    return result


def _sparse_crc32_repeated(pattern, count):
    """CRC-32 of `pattern` repeated `count` times."""

    result = 0
    base_crc = zlib.crc32(pattern)
    base_length = len(pattern)

    while count:
        if count & 1:
            result = _sparse_crc32_combine(result, base_crc, base_length)
        count >>= 1
        if count:
            base_crc = _sparse_crc32_combine(base_crc, base_crc, base_length)
            base_length *= 2

    return result


def _sparse_crc32_append_zeros(crc, length):
    """Advance `crc` as if `length` zero bytes had been hashed."""

    if length == 0:
        return crc & 0xffffffff

    return _sparse_crc32_combine(crc, _sparse_crc32_zeros(length), length)


def _sparse_crc32_append_fill(crc, pattern, length):
    """Advance `crc` as if the 4-byte fill `pattern`, tiled over `length`
    bytes, had been hashed.  `length` must be a multiple of four.
    """

    if length == 0:
        return crc & 0xffffffff

    return _sparse_crc32_combine(
        crc, _sparse_crc32_repeated(pattern, length // 4), length)


def _sparse_pread_exact(fd, size, offset):
    """Read exactly `size` bytes at `offset`, or fewer at end of file."""

    chunks = []

    while size > 0:
        chunk = os.pread(fd, size, offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
        size -= len(chunk)

    return b''.join(chunks)


def _sparse_crc32_file_range(fd, offset, size, crc):
    while size > 0:
        chunk = os.pread(fd, min(_SPARSE_IO_BLOCK_SIZE, size), offset)
        if not chunk:
            break
        crc = zlib.crc32(chunk, crc)
        offset += len(chunk)
        size -= len(chunk)

    return crc


def _sparse_fill_bytes(pattern, offset, size):
    """`size` bytes of the 4-byte fill `pattern` tiled from absolute
    offset zero, starting at logical `offset`."""

    phase = offset % 4
    rotated = pattern[phase:] + pattern[:phase]

    return (rotated * (size // 4 + 1))[:size]


def _sparse_first_difference(data_a, data_b):
    """Index of the first differing byte of two equal-length byte
    strings known to differ."""

    xor = int.from_bytes(data_a, 'little') ^ int.from_bytes(data_b, 'little')

    return (xor & -xor).bit_length() // 8


def _sparse_compare_raw_to_raw(fd_a, offset_a, fd_b, offset_b,
                               logical_offset, size):
    """Compare two file ranges.  Return the logical offset of the first
    differing byte, or None."""

    position = 0

    while position < size:
        count = min(_SPARSE_IO_BLOCK_SIZE, size - position)
        data_a = _sparse_pread_exact(fd_a, count, offset_a + position)
        data_b = _sparse_pread_exact(fd_b, count, offset_b + position)

        if data_a != data_b:
            return (logical_offset + position
                    + _sparse_first_difference(data_a, data_b))

        position += count

    return None


def _sparse_compare_raw_to_fill(fd, file_offset, pattern,
                                logical_offset, size):
    """Compare a file range against a tiled fill pattern.  Return the
    logical offset of the first differing byte, or None."""

    position = 0

    while position < size:
        count = min(_SPARSE_IO_BLOCK_SIZE, size - position)
        data = _sparse_pread_exact(fd, count, file_offset + position)
        expected = _sparse_fill_bytes(pattern,
                                      logical_offset + position,
                                      len(data))

        if data != expected:
            return (logical_offset + position
                    + _sparse_first_difference(data, expected))

        position += count

    return None


class _SparseVolume:

    __slots__ = ('block_size', 'total_blocks', 'intervals')

    def __init__(self, block_size, total_blocks, intervals):
        self.block_size = block_size
        self.total_blocks = total_blocks
        # Sorted, non-overlapping (start, end, kind, location) tuples
        # covering the bytes this volume provides.  location is a file
        # offset for RAW chunks and a 4-byte pattern for FILL chunks.
        self.intervals = intervals


def _parse_sparse_volume(fd, path):
    """Read and fully validate one Android sparse v1.0 volume.

    Every chunk is checked structurally, all CRC32 chunks are verified
    and, if the header image checksum is non-zero, the checksum of the
    whole expanded image (DONT_CARE counted as zero bytes) is verified.
    """

    file_size = os.fstat(fd).st_size

    header = _sparse_pread_exact(fd, _SPARSE_HEADER_SIZE, 0)
    if len(header) < _SPARSE_HEADER_SIZE:
        raise SparseFormatError(path, 0, 'truncated sparse header')

    (magic, major_version, _minor_version,
     file_header_size, chunk_header_size,
     block_size, total_blocks, total_chunks,
     image_checksum) = _SPARSE_HEADER_STRUCT.unpack(header)

    if magic != SPARSE_HEADER_MAGIC:
        raise SparseFormatError(
            path, 0,
            f'bad magic 0x{magic:08x}, expected 0x{SPARSE_HEADER_MAGIC:08x}')

    if major_version != 1:
        raise SparseFormatError(
            path, 0, f'unsupported sparse major version {major_version}')

    if file_header_size < _SPARSE_HEADER_SIZE:
        raise SparseFormatError(
            path, 0,
            f'file header size {file_header_size} is smaller than '
            f'{_SPARSE_HEADER_SIZE}')

    if chunk_header_size < _SPARSE_CHUNK_HEADER_SIZE:
        raise SparseFormatError(
            path, 0,
            f'chunk header size {chunk_header_size} is smaller than '
            f'{_SPARSE_CHUNK_HEADER_SIZE}')

    if block_size == 0 or block_size % 4 != 0:
        raise SparseFormatError(
            path, 0,
            f'block size {block_size} is not a positive multiple of 4')

    if file_header_size > file_size:
        raise SparseFormatError(path, 0, 'truncated sparse header')

    crc = 0
    blocks_seen = 0
    intervals = []
    position = file_header_size
    logical_offset = 0

    for chunk_index in range(total_chunks):
        chunk_offset = position

        raw_header = _sparse_pread_exact(fd, _SPARSE_CHUNK_HEADER_SIZE,
                                         chunk_offset)
        if len(raw_header) < _SPARSE_CHUNK_HEADER_SIZE:
            raise SparseFormatError(
                path, chunk_offset,
                f'truncated header of chunk {chunk_index}')

        (chunk_type, _reserved, chunk_blocks,
         total_size) = _SPARSE_CHUNK_HEADER_STRUCT.unpack(raw_header)

        if total_size < chunk_header_size:
            raise SparseFormatError(
                path, chunk_offset,
                f'chunk {chunk_index}: total size {total_size} is smaller '
                f'than the chunk header size {chunk_header_size}')

        if chunk_offset + total_size > file_size:
            raise SparseFormatError(
                path, chunk_offset,
                f'chunk {chunk_index} extends past end of file '
                f'(truncated)')

        data_offset = chunk_offset + chunk_header_size
        data_size = chunk_blocks * block_size

        if chunk_type == SPARSE_CHUNK_TYPE_RAW:
            if total_size != chunk_header_size + data_size:
                raise SparseFormatError(
                    path, chunk_offset,
                    f'RAW chunk {chunk_index}: total size {total_size} is '
                    f'not the chunk header size plus {data_size} data '
                    f'bytes')
            crc = _sparse_crc32_file_range(fd, data_offset, data_size, crc)
            if data_size:
                intervals.append((logical_offset,
                                  logical_offset + data_size,
                                  _SPARSE_KIND_RAW,
                                  data_offset))
        elif chunk_type == SPARSE_CHUNK_TYPE_FILL:
            if total_size != chunk_header_size + 4:
                raise SparseFormatError(
                    path, chunk_offset,
                    f'FILL chunk {chunk_index}: total size {total_size} '
                    f'is not the chunk header size plus 4')
            pattern = _sparse_pread_exact(fd, 4, data_offset)
            crc = _sparse_crc32_append_fill(crc, pattern, data_size)
            if data_size:
                intervals.append((logical_offset,
                                  logical_offset + data_size,
                                  _SPARSE_KIND_FILL,
                                  pattern))
        elif chunk_type == SPARSE_CHUNK_TYPE_DONT_CARE:
            if total_size != chunk_header_size:
                raise SparseFormatError(
                    path, chunk_offset,
                    f'DONT_CARE chunk {chunk_index}: total size '
                    f'{total_size} is not the chunk header size')
            crc = _sparse_crc32_append_zeros(crc, data_size)
        elif chunk_type == SPARSE_CHUNK_TYPE_CRC32:
            if chunk_blocks != 0:
                raise SparseFormatError(
                    path, chunk_offset,
                    f'CRC32 chunk {chunk_index}: block count '
                    f'{chunk_blocks} is not zero')
            if total_size != chunk_header_size + 4:
                raise SparseFormatError(
                    path, chunk_offset,
                    f'CRC32 chunk {chunk_index}: total size {total_size} '
                    f'is not the chunk header size plus 4')
            (expected_crc,) = struct.unpack(
                '<I', _sparse_pread_exact(fd, 4, data_offset))
            if crc != expected_crc:
                raise SparseChecksumError(
                    path, chunk_offset, expected_crc, crc,
                    f'CRC32 chunk {chunk_index}')
        else:
            raise SparseFormatError(
                path, chunk_offset,
                f'unknown chunk type 0x{chunk_type:04x}')

        blocks_seen += chunk_blocks
        logical_offset += data_size
        position = chunk_offset + total_size

    if blocks_seen != total_blocks:
        raise SparseFormatError(
            path, 0,
            f'chunks cover {blocks_seen} blocks, but the header declares '
            f'{total_blocks}')

    if image_checksum != 0 and crc != image_checksum:
        raise SparseChecksumError(
            path, 0, image_checksum, crc, 'image header')

    return _SparseVolume(block_size, total_blocks, intervals)


class SparseImageSet:
    """Read-only view of a partition provided as a set of Android sparse
    v1.0 image volumes.

    All volumes describe the same partition starting at logical offset
    zero and must declare the same block size and logical size.  RAW and
    FILL chunks provide actual bytes, DONT_CARE chunks only advance the
    logical position.  Bytes skipped by one volume may be provided by
    another; positions skipped by all volumes remain holes.  Explicit
    zero bytes are actual data.  Bytes provided by more than one volume
    must be identical, so the order of `paths` does not affect reads.

    Opening a set validates every volume in full, including regions that
    are never read afterwards: structure, chunk sizes and counts, CRC32
    chunks and non-zero header image checksums (each volume's DONT_CARE
    areas counted as zero bytes), and the consistency of overlapping
    contents.  On any failure an exception is raised and no partial view
    is produced; the process may open other sets afterwards.

    The view itself holds no image data; bytes are read from the volumes
    on demand, keeping memory usage bounded regardless of partition
    size.  The files must not change while the view is open.

    :param paths: The volumes making up the partition.
    """

    def __init__(self, paths):
        if isinstance(paths, (str, bytes, os.PathLike)):
            raise TypeError(
                'paths must be an iterable of volume paths, '
                'not a single path')

        paths = [os.fspath(path) for path in paths]

        if not paths:
            raise ValueError('at least one sparse volume is required')

        self._paths = []
        self._fds = []
        self._intervals = []
        self._starts = []
        self._closed = False

        try:
            volumes = []

            for path in paths:
                fd = os.open(path, os.O_RDONLY)
                self._paths.append(path)
                self._fds.append(fd)
                volumes.append(_parse_sparse_volume(fd, path))

            block_size = volumes[0].block_size
            total_blocks = volumes[0].total_blocks

            for path, volume in zip(self._paths[1:], volumes[1:]):
                if (volume.block_size != block_size
                        or volume.total_blocks != total_blocks):
                    raise SparseVolumeMismatchError(
                        self._paths[0], path,
                        block_size, total_blocks,
                        volume.block_size, volume.total_blocks)

            self._block_size = block_size
            self._logical_size = block_size * total_blocks

            for volume_index, volume in enumerate(volumes):
                for start, end, kind, location in volume.intervals:
                    self._add_interval(start, end, kind, volume_index,
                                       location)
        except Exception:
            self._close_fds()
            raise

    def _close_fds(self):
        for fd in self._fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self._fds = []

    @property
    def logical_size(self):
        """Logical size of the partition in bytes."""

        return self._logical_size

    @property
    def block_size(self):
        """Logical block size in bytes."""

        return self._block_size

    @property
    def volumes(self):
        """Paths of the volumes backing this view, in the order given."""

        return tuple(self._paths)

    def _add_interval(self, start, end, kind, volume_index, location):
        intervals = self._intervals
        index = bisect_right(self._starts, start) - 1
        if index < 0:
            index = 0

        additions = []
        position = start

        while index < len(intervals) and intervals[index][0] < end:
            current = intervals[index]
            if current[1] <= position:
                index += 1
                continue
            if current[0] > position:
                additions.append((position, current[0]))
            overlap_start = max(position, current[0])
            overlap_end = min(current[1], end)
            self._check_overlap(kind, volume_index, location, start,
                                current[2], current[3], current[4],
                                current[0],
                                overlap_start, overlap_end)
            position = overlap_end
            index += 1

        if position < end:
            additions.append((position, end))

        for add_start, add_end in additions:
            if kind == _SPARSE_KIND_RAW:
                add_location = location + (add_start - start)
            else:
                add_location = location
            entry = (add_start, add_end, kind, volume_index, add_location)
            insert_at = bisect_left(self._starts, add_start)
            intervals.insert(insert_at, entry)
            self._starts.insert(insert_at, add_start)

    def _check_overlap(self, new_kind, new_volume, new_location, new_start,
                       current_kind, current_volume, current_location,
                       current_start, overlap_start, overlap_end):
        conflict_at = None

        if current_kind == _SPARSE_KIND_FILL and new_kind == _SPARSE_KIND_FILL:
            if current_location != new_location:
                for k in range(4):
                    if (current_location[(overlap_start + k) % 4]
                            != new_location[(overlap_start + k) % 4]):
                        conflict_at = overlap_start + k
                        break
        elif current_kind == _SPARSE_KIND_RAW and new_kind == _SPARSE_KIND_RAW:
            conflict_at = _sparse_compare_raw_to_raw(
                self._fds[current_volume],
                current_location + (overlap_start - current_start),
                self._fds[new_volume],
                new_location + (overlap_start - new_start),
                overlap_start,
                overlap_end - overlap_start)
        elif current_kind == _SPARSE_KIND_RAW:
            conflict_at = _sparse_compare_raw_to_fill(
                self._fds[current_volume],
                current_location + (overlap_start - current_start),
                new_location,
                overlap_start,
                overlap_end - overlap_start)
        else:
            conflict_at = _sparse_compare_raw_to_fill(
                self._fds[new_volume],
                new_location + (overlap_start - new_start),
                current_location,
                overlap_start,
                overlap_end - overlap_start)

        if conflict_at is not None:
            raise SparseConflictError(self._paths[current_volume],
                                      self._paths[new_volume],
                                      conflict_at)

    def read(self, offset, length):
        """Read `length` bytes starting at logical byte `offset`.

        The range need not be aligned to logical blocks.  Ranges outside
        the partition are clipped away.  Returns a list of
        :class:`SparseSegment` tiling the clipped range; segments with
        ``data`` set to ``None`` are holes.
        """

        if self._closed:
            raise ValueError('read on a closed SparseImageSet')

        offset = operator.index(offset)
        length = operator.index(length)

        if offset < 0 or length < 0:
            raise ValueError('offset and length must be non-negative')

        if length == 0 or offset >= self._logical_size:
            return []

        end = min(offset + length, self._logical_size)
        segments = []
        position = offset
        index = bisect_right(self._starts, position) - 1
        if index < 0:
            index = 0

        while position < end:
            if index < len(self._intervals):
                start, stop, kind, volume, location = self._intervals[index]

                if stop <= position:
                    index += 1
                    continue

                if start <= position:
                    stop = min(stop, end)
                    if kind == _SPARSE_KIND_FILL:
                        data = _sparse_fill_bytes(location, position,
                                                  stop - position)
                    else:
                        data = _sparse_pread_exact(
                            self._fds[volume],
                            stop - position,
                            location + (position - start))
                    segments.append(SparseSegment(position,
                                                  stop - position,
                                                  data))
                    position = stop
                    continue

                next_start = start
            else:
                next_start = end

            stop = min(next_start, end)
            segments.append(SparseSegment(position, stop - position, None))
            position = stop

        # Merge adjacent data segments; only hole boundaries remain.
        merged = []

        for segment in segments:
            if merged and segment.data is not None \
                    and merged[-1].data is not None:
                previous = merged[-1]
                merged[-1] = SparseSegment(
                    previous.offset,
                    previous.length + segment.length,
                    previous.data + segment.data)
            else:
                merged.append(segment)

        return merged

    def close(self):
        """Close the volumes backing this view."""

        self._close_fds()
        self._closed = True

    @property
    def closed(self):
        return self._closed

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


def open_sparse_set(paths):
    """Open a set of Android sparse v1.0 volumes as one read-only logical
    image.  See :class:`SparseImageSet` for details."""

    return SparseImageSet(paths)


##############################################################################
# BSDIFF40 patch composition.
#
# A BSDIFF40 file (Colin Percival's bsdiff 4.x format) transforms one old
# image into one new image.  Two chained patches A -> B and B -> C cannot
# be applied to an image A without materializing B, so this composer
# validates both patches in full and writes a single standard A -> C
# patch.  The second patch's control records are rewritten in terms of A:
# every read of the intermediate image is mapped onto the first patch's
# segments, which either read A through the first patch's diff data or
# copy its extra bytes.
#
# The input files are read on demand and the decompressed diff and extra
# payloads are staged in temporary files, so only small windows of the
# byte streams are resident at a time.  The memory footprint therefore
# stays bounded for large images whose payloads do not compress well.
##############################################################################

BSDIFF_MAGIC = b'BSDIFF40'
_BSDIFF_HEADER_SIZE = 32
_BSDIFF_HEADER_STRUCT = struct.Struct('<8sqqq')
_BSDIFF_CONTROL_RECORD_SIZE = 24
_BSDIFF_BLOCK_SIZE = 64 * 1024
_BSDIFF_BZIP2_LEVEL = 1
_BSDIFF_MAX_INT64 = (1 << 63) - 1

_BSDIFF_SECTION_CONTROL = 'control'
_BSDIFF_SECTION_DIFF = 'diff'
_BSDIFF_SECTION_EXTRA = 'extra'

_BSDIFF_KIND_DIFF = 0
_BSDIFF_KIND_EXTRA = 1

# Byte-wise addition masks for one _BSDIFF_BLOCK_SIZE byte buffer.
_BSDIFF_ADD_ONES = ((1 << (8 * _BSDIFF_BLOCK_SIZE)) - 1) // 255
_BSDIFF_ADD_MASK7 = 0x7F * _BSDIFF_ADD_ONES
_BSDIFF_ADD_MASK8 = 0x80 * _BSDIFF_ADD_ONES
_BSDIFF_ADD_MASK1 = _BSDIFF_ADD_ONES


class BSDiffError(Error):
    """Base class for BSDIFF40 validation and composition errors."""

    pass


class BSDiffFormatError(BSDiffError):
    """A BSDIFF40 patch is malformed.

    `path` is the offending patch, `section` the part that failed
    (``header``, ``control``, ``diff`` or ``extra``) and `offset` a byte
    offset within that part, or ``None`` when the part as a whole is at
    fault.
    """

    def __init__(self, path, section, message, offset=None):
        self.path = path
        self.section = section
        self.offset = offset

        if offset is None:
            location = f'{path}: {section} section'
        else:
            location = f'{path}: {section} section at byte offset {offset}'

        super().__init__(f'{location}: {message}')


class BSDiffControlError(BSDiffFormatError):
    """A control record is invalid or does not match its data streams.

    `record_index` is the zero-based index of the control record.
    """

    def __init__(self, path, record_index, message):
        self.record_index = record_index
        super().__init__(
            path,
            _BSDIFF_SECTION_CONTROL,
            f'control record #{record_index}: {message}')


class BSDiffComposeResult(str):
    """Path of a composed patch, with details about the composition.

    The value is the output path itself, so it can be used directly
    wherever a file name is expected.  The attributes hold the validated
    lengths and the number of control records of the new patch.
    """

    def __new__(cls, output_path, **details):
        result = super().__new__(cls, output_path)
        result.output_path = output_path
        result.first_patch = details['first_patch']
        result.second_patch = details['second_patch']
        result.old_size = details['old_size']
        result.middle_size = details['middle_size']
        result.new_size = details['new_size']
        result.control_record_count = details['control_record_count']
        return result


def _bsdiff_offtin(buf):
    """Decode one BSDIFF little-endian sign-magnitude 64 bit integer."""

    value = int.from_bytes(buf, 'little')
    magnitude = value & _BSDIFF_MAX_INT64

    if value >> 63:
        return -magnitude

    return magnitude


def _bsdiff_offtout(value, path, what, minimum=None):
    """Encode one integer the way bsdiff writes it, as raw bytes."""

    low = -_BSDIFF_MAX_INT64 if minimum is None else minimum

    if not low <= value <= _BSDIFF_MAX_INT64:
        raise BSDiffError(
            f'{path}: {what} {value} does not fit in a BSDIFF 64 bit '
            'signed-magnitude integer')

    if value < 0:
        encoded = (-value) | (1 << 63)
    else:
        encoded = value

    return encoded.to_bytes(8, 'little')


def _bsdiff_read_header(fd, path):
    """Read and validate the BSDIFF40 header and section boundaries."""

    file_size = os.fstat(fd).st_size
    header = _sparse_pread_exact(fd, _BSDIFF_HEADER_SIZE, 0)

    if len(header) < 8:
        raise BSDiffFormatError(
            path, 'header',
            f'file is {len(header)} byte(s), too short for the BSDIFF40 '
            'magic')

    if header[:8] != BSDIFF_MAGIC:
        raise BSDiffFormatError(
            path, 'header',
            f'bad magic {bytes(header[:8])!r}, expected {BSDIFF_MAGIC!r}')

    if len(header) < _BSDIFF_HEADER_SIZE:
        raise BSDiffFormatError(
            path, 'header',
            f'header is {_BSDIFF_HEADER_SIZE - len(header)} byte(s) short '
            f'(the patch has {file_size} byte(s))')

    control_size = _bsdiff_offtin(header[8:16])
    diff_size = _bsdiff_offtin(header[16:24])
    new_size = _bsdiff_offtin(header[24:32])

    if control_size < 0:
        raise BSDiffFormatError(
            path, 'header',
            f'control stream length {control_size} is negative')

    if diff_size < 0:
        raise BSDiffFormatError(
            path, 'header',
            f'diff stream length {diff_size} is negative')

    if new_size < 0:
        raise BSDiffFormatError(
            path, 'header',
            f'target length {new_size} is negative')

    if control_size > file_size - _BSDIFF_HEADER_SIZE:
        raise BSDiffFormatError(
            path, 'header',
            f'control stream length {control_size} does not fit in the '
            f'{file_size} byte patch')

    if diff_size > file_size - _BSDIFF_HEADER_SIZE - control_size:
        raise BSDiffFormatError(
            path, 'header',
            f'diff stream length {diff_size} does not fit after the '
            f'control stream in the {file_size} byte patch')

    control_start = _BSDIFF_HEADER_SIZE
    diff_start = control_start + control_size
    extra_start = diff_start + diff_size

    return {'new_size': new_size,
            'control': (control_start, control_size),
            'diff': (diff_start, diff_size),
            'extra': (extra_start, file_size - extra_start)}


class _BSDiffStream:
    """Decode one of the three bzip2 sections of a patch on demand.

    The stream is fed from the patch file in small pieces and produces
    output in small pieces, so neither the compressed nor the
    decompressed section is ever resident as a whole.  Truncated,
    damaged and non-terminated streams raise
    :class:`BSDiffFormatError`, including a check for data past the end
    of the bzip2 stream inside the declared section.
    """

    __slots__ = ('fd', 'path', 'section', 'start', 'length',
                 '_decoder', '_source_position', '_eof', '_pending')

    def __init__(self, fd, path, section, start, length):
        self.fd = fd
        self.path = path
        self.section = section
        self.start = start
        self.length = length
        self._decoder = bz2.BZ2Decompressor()
        self._source_position = 0
        self._eof = False
        self._pending = b''

        if length == 0:
            raise BSDiffFormatError(
                path, section,
                'the section is empty and cannot contain a complete bzip2 '
                'stream')

    def _error(self, message):
        return BSDiffFormatError(self.path, self.section, message)

    def _pull(self, limit):
        """Return and consume up to `limit` bytes of decompressed data.

        An empty string means the bzip2 stream ended cleanly.
        """

        while not self._pending:
            if self._eof:
                return b''

            if self._decoder.needs_input:
                remaining = self.length - self._source_position

                if remaining <= 0:
                    raise self._error(
                        'truncated bzip2 stream: the declared section ended '
                        'before the stream did')

                count = min(_BSDIFF_BLOCK_SIZE, remaining)
                source = _sparse_pread_exact(
                    self.fd, count, self.start + self._source_position)

                if len(source) != count:
                    raise self._error(
                        'patch file ended inside the declared section')

                self._source_position += count
            else:
                source = b''

            try:
                output = self._decoder.decompress(source, _BSDIFF_BLOCK_SIZE)
            except Exception as exc:
                raise self._error(f'invalid bzip2 stream: {exc}') from exc

            if self._decoder.eof:
                self._eof = True
                unused = len(self._decoder.unused_data)
                first_unused = self._source_position - unused

                if first_unused < self.length:
                    raise self._error(
                        f'{self.length - first_unused} trailing byte(s) '
                        'after the end of the bzip2 stream')

            if output:
                self._pending = output

        piece = self._pending[:limit]
        self._pending = self._pending[limit:]

        return piece

    def read_exact(self, size):
        """Return up to `size` bytes; short only at a clean stream end."""

        if size <= 0:
            return b''

        pieces = []
        missing = size

        while missing:
            piece = self._pull(min(missing, _BSDIFF_BLOCK_SIZE))

            if not piece:
                break

            pieces.append(piece)
            missing -= len(piece)

        return b''.join(pieces)

    def drain(self):
        """Consume everything remaining and return its length.

        This also verifies that the bzip2 stream terminates properly.
        """

        total = 0

        while True:
            piece = self._pull(_BSDIFF_BLOCK_SIZE)
            if not piece:
                return total
            total += len(piece)

    def expect_end(self, what):
        """Require that the whole section has been consumed and valid."""

        unused = self.drain()

        if unused:
            raise BSDiffFormatError(
                self.path, self.section,
                f'{what} section decompresses to {unused} byte(s) that '
                'the control records do not use')


class _BSDiffRecord(namedtuple('_BSDiffRecord',
                               ['new_start',
                                'diff_length',
                                'extra_length',
                                'old_start',
                                'diff_offset',
                                'extra_offset',
                                'old_seek'])):
    __slots__ = ()


class _BSDiffPatch:
    """Validated contents of one input patch."""

    __slots__ = ('path', 'target_size', 'records', 'diff_path',
                 'extra_path', 'segment_starts', 'segments')

    def __init__(self, path, target_size, records, diff_path, extra_path,
                 segment_starts, segments):
        self.path = path
        self.target_size = target_size
        self.records = records
        self.diff_path = diff_path
        self.extra_path = extra_path
        self.segment_starts = segment_starts
        self.segments = segments

    def segment_at(self, position):
        index = bisect_right(self.segment_starts, position) - 1

        return self.segments[index]


class _BSDiffSink:
    """Compress one output section to a temporary file, piece by piece."""

    __slots__ = ('file', 'compressor', 'buffer', 'closed')

    def __init__(self, path):
        self.file = open(path, 'wb', buffering=0)
        self.compressor = bz2.BZ2Compressor(_BSDIFF_BZIP2_LEVEL)
        self.buffer = bytearray()
        self.closed = False

    def write(self, data):
        if not data:
            return

        self.buffer += data

        if len(self.buffer) >= _BSDIFF_BLOCK_SIZE:
            self._flush_buffer()

    def _flush_buffer(self):
        if not self.buffer:
            return

        compressed = self.compressor.compress(bytes(self.buffer))
        self.buffer = bytearray()

        if compressed:
            self.file.write(compressed)

    def close(self):
        if self.closed:
            return

        self.closed = True
        self._flush_buffer()
        compressed = self.compressor.flush()

        if compressed:
            self.file.write(compressed)

        self.file.close()


def _bsdiff_add_bytes(left, right):
    """Byte-wise addition modulo 256 of two equally long byte strings."""

    size = len(left)

    if size != len(right):
        raise AssertionError('byte addition operands differ in length')

    if size == 0:
        return b''

    if size == _BSDIFF_BLOCK_SIZE:
        mask7 = _BSDIFF_ADD_MASK7
        mask8 = _BSDIFF_ADD_MASK8
        mask1 = _BSDIFF_ADD_MASK1
    else:
        ones = ((1 << (8 * size)) - 1) // 255
        mask7 = 0x7F * ones
        mask8 = 0x80 * ones
        mask1 = ones

    a = int.from_bytes(left, 'little')
    b = int.from_bytes(right, 'little')

    # The low seven bits add without carry.  The carry into each high
    # bit must ignore both operands' high bits, so it is computed from
    # the low bits only; the high result bits are that carry XOR the
    # operands' high bits.
    summed = (a & mask7) + (b & mask7)
    carry = ((summed >> 7) & mask1) << 7
    high = (a ^ b) & mask8

    return ((summed & mask7) | ((carry ^ high) & mask8)).to_bytes(size,
                                                                  'little')


def _bsdiff_read_control(fd, path, header):
    """Decode and validate the control records of one patch."""

    stream = _BSDiffStream(fd, path, _BSDIFF_SECTION_CONTROL,
                           header['control'][0], header['control'][1])
    target = header['new_size']
    new_position = 0
    old_position = 0
    diff_offset = 0
    extra_offset = 0
    records = []
    index = 0

    while new_position < target:
        raw = stream.read_exact(_BSDIFF_CONTROL_RECORD_SIZE)

        if not raw:
            raise BSDiffControlError(
                path, index,
                f'control data ends before the declared target length '
                f'{target} is reached (only {new_position} byte(s) '
                'produced)')

        if len(raw) != _BSDIFF_CONTROL_RECORD_SIZE:
            raise BSDiffControlError(
                path, index,
                'the bzip2 stream ends inside a control record')

        diff_length = _bsdiff_offtin(raw[0:8])
        extra_length = _bsdiff_offtin(raw[8:16])
        old_seek = _bsdiff_offtin(raw[16:24])

        if diff_length < 0:
            raise BSDiffControlError(
                path, index, f'diff length {diff_length} is negative')

        if extra_length < 0:
            raise BSDiffControlError(
                path, index, f'extra length {extra_length} is negative')

        if new_position + diff_length > target:
            raise BSDiffControlError(
                path, index,
                f'diff length {diff_length} would write past the declared '
                f'target length {target}')

        if new_position + diff_length + extra_length > target:
            raise BSDiffControlError(
                path, index,
                f'diff and extra lengths {diff_length} + {extra_length} '
                f'would write past the declared target length {target}')

        records.append(_BSDiffRecord(
            new_start=new_position,
            diff_length=diff_length,
            extra_length=extra_length,
            old_start=old_position,
            diff_offset=diff_offset,
            extra_offset=extra_offset,
            old_seek=old_seek))

        new_position += diff_length + extra_length
        old_position += diff_length + old_seek
        diff_offset += diff_length
        extra_offset += extra_length
        index += 1

    stream.expect_end('control')

    return records


def _bsdiff_stage_section(fd, path, header, section, records, what,
                          destination):
    """Decode one payload section into a temporary file.

    The section must decompress to exactly the bytes the control
    records use, neither less nor more.
    """

    start, length = header[section]
    stream = _BSDiffStream(fd, path, section, start, length)

    required = sum(record.diff_length if what == 'diff'
                   else record.extra_length
                   for record in records)
    used = 0
    output = open(destination, 'wb', buffering=0)

    try:
        while used < required:
            piece = stream.read_exact(
                min(_BSDIFF_BLOCK_SIZE, required - used))

            if not piece:
                break

            output.write(piece)
            used += len(piece)

        if used < required:
            _bsdiff_report_shortage(path, records, what, used, required)

        extra = stream.drain()

        if extra:
            raise BSDiffFormatError(
                path, section,
                f'decompressed {what} data contains {extra} byte(s) that '
                'the control records do not use')
    finally:
        output.close()

    return used


def _bsdiff_report_shortage(path, records, what, used, required):
    """Raise a control-record error for a payload that is too short."""

    position = 0

    for index, record in enumerate(records):
        size = (record.diff_length
                if what == 'diff' else record.extra_length)

        if position + size > used:
            available = max(0, used - position)

            raise BSDiffControlError(
                path, index,
                f'{what} length {size} exceeds the {what} data stream '
                f'({available} of the {size} byte(s) available)')

        position += size

    raise BSDiffFormatError(
        path, what,
        f'decompressed {what} data is {used} byte(s), but the control '
        f'records use {required} byte(s)')


def _bsdiff_validate_patch(path, old_size, work_directory, tag):
    """Validate one patch completely and stage its diff/extra payloads.

    All three sections are decoded in full, every control record is
    checked, and the diff and extra data must match the control records'
    consumption exactly.  The decompressed diff and extra bytes are
    written to temporary files for random access during composition.

    Returns a :class:`_BSDiffPatch`.  Streams are released as soon as a
    section has been consumed, keeping decompression memory to one
    section at a time.
    """

    if old_size < 0:
        raise BSDiffError(f'{path}: old image size {old_size} is negative')

    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        raise BSDiffError(f'{path}: cannot open patch: {exc}') from exc

    try:
        header = _bsdiff_read_header(fd, path)

        records = _bsdiff_read_control(fd, path, header)

        diff_path = os.path.join(work_directory, tag + '-diff')
        extra_path = os.path.join(work_directory, tag + '-extra')

        _bsdiff_stage_section(fd, path, header, _BSDIFF_SECTION_DIFF,
                              records, 'diff', diff_path)
        _bsdiff_stage_section(fd, path, header, _BSDIFF_SECTION_EXTRA,
                              records, 'extra', extra_path)

        segment_starts = []
        segments = []

        for record in records:
            middle = record.new_start

            if record.diff_length:
                segment_starts.append(middle)
                segments.append((middle,
                                 middle + record.diff_length,
                                 _BSDIFF_KIND_DIFF,
                                 record.diff_offset,
                                 record.old_start))
                middle += record.diff_length

            if record.extra_length:
                segment_starts.append(middle)
                segments.append((middle,
                                 middle + record.extra_length,
                                 _BSDIFF_KIND_EXTRA,
                                 record.extra_offset,
                                 record.old_start))

        return _BSDiffPatch(
            path=path,
            target_size=header['new_size'],
            records=records,
            diff_path=diff_path,
            extra_path=extra_path,
            segment_starts=segment_starts,
            segments=segments)
    finally:
        os.close(fd)


class _BSDiffComposer:
    """Build one A -> C patch from two already validated patches."""

    def __init__(self, first, second, old_size, control_sink,
                 diff_sink, extra_sink):
        self.first = first
        self.second = second
        self.old_size = old_size
        self.control_sink = control_sink
        self.diff_sink = diff_sink
        self.extra_sink = extra_sink
        self.old_position = 0
        self.record_count = 0

        self._first_diff = open(first.diff_path, 'rb', buffering=0)
        self._first_extra = open(first.extra_path, 'rb', buffering=0)
        self._second_diff = open(second.diff_path, 'rb', buffering=0)
        self._second_extra = open(second.extra_path, 'rb', buffering=0)

    def close(self):
        for stream in (self._first_diff, self._first_extra,
                       self._second_diff, self._second_extra):
            stream.close()

    def _control(self, diff_length, extra_length, old_seek):
        # BSDIFF integers are sign-magnitude, not two's complement, so
        # they must be written raw rather than through struct packing.
        self.control_sink.write(
            _bsdiff_offtout(diff_length,
                            self.second.path,
                            'composed diff length')
            + _bsdiff_offtout(extra_length,
                              self.second.path,
                              'composed extra length')
            + _bsdiff_offtout(old_seek,
                              self.second.path,
                              'composed old seek'))
        self.record_count += 1
        self.old_position += diff_length + old_seek

    def _seek_to(self, target):
        """Move the old image cursor before a following diff read.

        A BSDIFF seek is applied after the record's own diff read, so a
        read at a new position needs a separate zero length record.
        """

        if target != self.old_position:
            self._control(0, 0, target - self.old_position)

    def _pieces(self, handle, offset, size, what, path):
        """Yield staged payload pieces of one range."""

        position = 0

        while position < size:
            count = min(_BSDIFF_BLOCK_SIZE, size - position)
            data = _sparse_pread_exact(handle.fileno(), count,
                                       offset + position)

            if len(data) != count:
                raise BSDiffError(
                    f'{path}: staged {what} data ended unexpectedly')

            yield data
            position += count

    def _emit_extra(self, handle, offset, size, what, path, add_offset=None,
                    first_handle=None, first_what=None):
        """Emit a run copied from the second patch's extra data.

        With `add_offset` set, the first patch's payload starting at
        `first_handle` is added to every byte.
        """

        self._control(0, size, 0)

        if add_offset is None:
            for data in self._pieces(handle, offset, size, what, path):
                self.extra_sink.write(data)
        else:
            first_pieces = self._pieces(first_handle, add_offset, size,
                                        first_what, self.first.path)

            for data, first_data in zip(
                    self._pieces(handle, offset, size, what, path),
                    first_pieces):
                self.extra_sink.write(_bsdiff_add_bytes(data, first_data))

    def _compose_diff_run(self, record):
        """Rewrite one second-patch diff run as A-reading records."""

        old_start = record.old_start
        diff_offset = record.diff_offset
        position = old_start
        remaining = record.diff_length

        while remaining:
            if position < 0 or position >= self.first.target_size:
                # Reads outside the intermediate image see zero bytes,
                # so the second patch's diff bytes become extra bytes.
                if position < 0:
                    distance = min(remaining, -position)
                else:
                    distance = remaining

                self._emit_extra(
                    self._second_diff,
                    diff_offset + position - old_start,
                    distance, 'diff', self.second.path)
                position += distance
                remaining -= distance
                continue

            start, end, kind, stream_offset, a_base = \
                self.first.segment_at(position)
            distance = min(remaining, end - position)
            second_offset = diff_offset + position - old_start
            first_offset = stream_offset + position - start

            if kind == _BSDIFF_KIND_DIFF:
                target_old = a_base + position - start
                # The seek belongs to a separate record because it is
                # applied after the diff read of its own record.
                self._seek_to(target_old)
                self._control(distance, 0, 0)
                first_pieces = self._pieces(self._first_diff, first_offset,
                                            distance, 'diff',
                                            self.first.path)

                for data, first_data in zip(
                        self._pieces(self._second_diff, second_offset,
                                     distance, 'diff', self.second.path),
                        first_pieces):
                    self.diff_sink.write(
                        _bsdiff_add_bytes(data, first_data))
            else:
                self._emit_extra(
                    self._second_diff, second_offset, distance, 'diff',
                    self.second.path,
                    add_offset=first_offset,
                    first_handle=self._first_extra,
                    first_what='extra')

            position += distance
            remaining -= distance

    def run(self):
        for record in self.second.records:
            if record.diff_length:
                self._compose_diff_run(record)

            if record.extra_length:
                self._emit_extra(self._second_extra, record.extra_offset,
                                 record.extra_length, 'extra',
                                 self.second.path)

        return self.record_count


def compose_bsdiff_patches(first_patch, second_patch, old_size, output_path):
    """Create one standard A -> C BSDIFF40 patch from A -> B and B -> C.

    Arguments:
      first_patch: Path of the patch upgrading A to the intermediate
        version B.  Its declared target length is B's length.
      second_patch: Path of the patch upgrading B to the final version C.
        The caller guarantees this version order.
      old_size: Byte length of the caller's A image.
      output_path: Path of the patch to create.  It must not exist yet.

    The composed patch is a regular BSDIFF40 file for any A of `old_size`
    bytes: applying it with a standard ``bspatch`` yields exactly the
    bytes obtained by applying `first_patch` and then `second_patch`.
    Both inputs are validated in full before anything is written, so a
    malformed input raises a :class:`BSDiffError` that names the patch
    and the failing section or control record, and no output file is
    left behind.  The process remains usable for another composition
    afterwards.

    Returns a :class:`BSDiffComposeResult`; its string value is the
    output path, and it also exposes the validated sizes and the number
    of control records of the composed patch.
    """

    first_patch = os.fspath(first_patch)
    second_patch = os.fspath(second_patch)
    output_path = os.fspath(output_path)

    if os.path.exists(output_path):
        raise BSDiffError(f'{output_path}: output file already exists')

    if not isinstance(old_size, int) or isinstance(old_size, bool):
        raise TypeError('old image size must be an integer')

    if old_size < 0:
        raise BSDiffError(f'old image size {old_size} is negative')

    output_directory = os.path.dirname(output_path)

    if output_directory and not os.path.isdir(output_directory):
        raise BSDiffError(
            f'{output_directory}: output directory does not exist')

    work_directory = tempfile.mkdtemp(prefix='bincopy-bsdiff-')
    staging_path = None

    try:
        first = _bsdiff_validate_patch(
            first_patch, old_size, work_directory, 'first')
        second = _bsdiff_validate_patch(
            second_patch, first.target_size, work_directory, 'second')

        control_path = os.path.join(work_directory, 'composed-control')
        diff_path = os.path.join(work_directory, 'composed-diff')
        extra_path = os.path.join(work_directory, 'composed-extra')
        control_sink = _BSDiffSink(control_path)
        diff_sink = _BSDiffSink(diff_path)
        extra_sink = _BSDiffSink(extra_path)

        try:
            composer = _BSDiffComposer(first, second, old_size,
                                       control_sink, diff_sink, extra_sink)

            try:
                record_count = composer.run()
            finally:
                composer.close()
        finally:
            control_sink.close()
            diff_sink.close()
            extra_sink.close()

        control_size = os.stat(control_path).st_size
        diff_size = os.stat(diff_path).st_size
        extra_size = os.stat(extra_path).st_size

        header = _BSDIFF_HEADER_STRUCT.pack(
            BSDIFF_MAGIC,
            control_size,
            diff_size,
            second.target_size)

        staging_fd, staging_path = tempfile.mkstemp(
            prefix='.bincopy-bsdiff-',
            dir=output_directory or None)
        os.close(staging_fd)

        with open(staging_path, 'wb', buffering=0) as fout:
            fout.write(header)

            for section_path in (control_path, diff_path, extra_path):
                with open(section_path, 'rb', buffering=0) as fin:
                    while True:
                        piece = fin.read(_BSDIFF_BLOCK_SIZE)

                        if not piece:
                            break

                        fout.write(piece)

        os.replace(staging_path, output_path)
        staging_path = None

        return BSDiffComposeResult(
            output_path,
            first_patch=first_patch,
            second_patch=second_patch,
            old_size=old_size,
            middle_size=first.target_size,
            new_size=second.target_size,
            control_record_count=record_count)
    except BaseException:
        if staging_path is not None:
            try:
                os.unlink(staging_path)
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(work_directory, ignore_errors=True)


# Descriptive aliases for callers that prefer another API wording.
compose_bsdiff = compose_bsdiff_patches
compose_bsdiff_update = compose_bsdiff_patches
combine_bsdiff_patches = compose_bsdiff_patches
merge_bsdiff_patches = compose_bsdiff_patches
chain_bsdiff_patches = compose_bsdiff_patches
build_bsdiff_patch = compose_bsdiff_patches
create_bsdiff_patch = compose_bsdiff_patches
make_bsdiff_patch = compose_bsdiff_patches
bsdiff_compose = compose_bsdiff_patches
bsdiff_compose_patches = compose_bsdiff_patches
bsdiff_combine_patches = compose_bsdiff_patches


def _do_info(args):
    for binfile in args.binfile:
        bf = BinFile(header_encoding=args.header_encoding,
                     word_size_bits=args.word_size_bits)
        bf.add_file(binfile)
        print('File:                   ', binfile)
        print(bf.info())
        size = (bf.maximum_address - bf.minimum_address)
        print(f'Data ratio:              {round(100 * len(bf) / size, 2)} %')
        print('Layout:')
        print()
        print('\n'.join(['    ' + line for line in bf.layout().splitlines()]))
        print()


def _convert_input_format_type(value):
    items = value.split(',')
    fmt = items[0]
    args = tuple()

    if fmt == 'binary':
        address = 0

        if len(items) >= 2:
            try:
                address = int(items[1], 0)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid binary address '{items[1]}'")

        args = (address, )
    elif fmt in ['ihex', 'srec', 'auto', 'ti_txt', 'verilog_vmem', 'elf',
                 'uf2']:
        pass
    else:
        raise argparse.ArgumentTypeError(f"invalid input format '{fmt}'")

    return fmt, args


def _convert_output_format_type(value):
    items = value.split(',')
    fmt = items[0]
    args = tuple()

    if fmt in ['srec', 'ihex', 'ti_txt']:
        number_of_data_bytes = 32
        address_length_bits = 32

        if len(items) >= 2:
            try:
                number_of_data_bytes = int(items[1], 0)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid {fmt} number of data bytes '{items[1]}'")

        if len(items) >= 3:
            try:
                address_length_bits = int(items[2], 0)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid {fmt} address length of '{items[2]}' bits")

        args = (number_of_data_bytes, address_length_bits)
    elif fmt == 'elf':
        raise argparse.ArgumentTypeError(f"invalid output format '{fmt}'")
    elif fmt == 'binary':
        minimum_address = None
        maximum_address = None

        if len(items) >= 2:
            try:
                minimum_address = int(items[1], 0)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid binary minimum address '{items[1]}'")

        if len(items) >= 3:
            try:
                maximum_address = int(items[2], 0)
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid binary maximum address '{items[2]}'")

        args = (minimum_address, maximum_address)
    elif fmt == 'hexdump':
        pass
    elif fmt == 'verilog_vmem':
        pass
    else:
        raise argparse.ArgumentTypeError(f"invalid output format '{fmt}'")

    return fmt, args


def _do_convert_add_file(bf, input_format, infile, overwrite):
    fmt, args = input_format

    try:
        if fmt == 'auto':
            try:
                bf.add_file(infile, *args, overwrite=overwrite)
            except UnsupportedFileFormatError:
                try:
                    bf.add_elf_file(infile, *args, overwrite=overwrite)
                except:
                    bf.add_binary_file(infile, *args, overwrite=overwrite)
        elif fmt == 'srec':
            bf.add_srec_file(infile, *args, overwrite=overwrite)
        elif fmt == 'ihex':
            bf.add_ihex_file(infile, *args, overwrite=overwrite)
        elif fmt == 'binary':
            bf.add_binary_file(infile, *args, overwrite=overwrite)
        elif fmt == 'ti_txt':
            bf.add_ti_txt_file(infile, *args, overwrite=overwrite)
        elif fmt == 'verilog_vmem':
            bf.add_verilog_vmem_file(infile, *args, overwrite=overwrite)
        elif fmt == 'elf':
            bf.add_elf_file(infile, *args, overwrite=overwrite)
        elif fmt == 'uf2':
            bf.add_uf2_file(infile, overwrite=overwrite)
    except AddDataError:
        sys.exit('overlapping segments detected, give --overwrite to overwrite '
                 'overlapping segments')


def _do_convert_as(bf, output_format):
    fmt, args = output_format

    if fmt == 'srec':
        converted = bf.as_srec(*args)
    elif fmt == 'ihex':
        converted = bf.as_ihex(*args)
    elif fmt == 'binary':
        converted = bf.as_binary(*args)
    elif fmt == 'hexdump':
        converted = bf.as_hexdump()
    elif fmt == 'ti_txt':
        converted = bf.as_ti_txt()
    elif fmt == 'verilog_vmem':
        converted = bf.as_verilog_vmem()

    return converted


def _do_convert(args):
    input_formats_missing = len(args.infiles) - len(args.input_format)

    if input_formats_missing < 0:
        sys.exit("found more input formats than input files")

    args.input_format += input_formats_missing * [('auto', tuple())]
    binfile = BinFile(word_size_bits=args.word_size_bits)

    for input_format, infile in zip(args.input_format, args.infiles):
        _do_convert_add_file(binfile, input_format, infile, args.overwrite)

    converted = _do_convert_as(binfile, args.output_format)

    if args.outfile == '-':
        if isinstance(converted, str):
            print(converted, end='')
        else:
            sys.stdout.buffer.write(converted)
    else:
        if isinstance(converted, str):
            with open(args.outfile, 'w') as fout:
                fout.write(converted)
        else:
            with open(args.outfile, 'wb') as fout:
                fout.write(converted)


def _do_pretty(args):
    if args.binfile is None:
        data = sys.stdin.read()
    else:
        with open(args.binfile, 'r') as fin:
            data = fin.read()

    if is_srec(data):
        print('\n'.join([pretty_srec(line) for line in data.splitlines()]))
    elif is_ihex(data):
        print('\n'.join([pretty_ihex(line) for line in data.splitlines()]))
    elif is_ti_txt(data):
        print('\n'.join([pretty_ti_txt(line) for line in data.splitlines()]))
    else:
        raise UnsupportedFileFormatError()


def _do_as_srec(args):
    for binfile in args.binfile:
        bf = BinFile()
        bf.add_file(binfile)
        print(bf.as_srec(), end='')


def _do_as_ihex(args):
    for binfile in args.binfile:
        bf = BinFile()
        bf.add_file(binfile)
        print(bf.as_ihex(), end='')


def _do_as_hexdump(args):
    for binfile in args.binfile:
        bf = BinFile()
        bf.add_file(binfile)
        print(bf.as_hexdump(), end='')


def _do_as_ti_txt(args):
    for binfile in args.binfile:
        bf = BinFile()
        bf.add_file(binfile)
        print(bf.as_ti_txt(), end='')


def _do_as_verilog_vmem(args):
    for binfile in args.binfile:
        bf = BinFile()
        bf.add_file(binfile)
        print(bf.as_verilog_vmem(), end='')


def _do_fill(args):
    with open(args.infile, 'r') as fin:
        data = fin.read()

    bf = BinFile()
    bf.add(data)
    bf.fill(args.value.to_bytes(1, 'big'), args.max_words)

    if is_srec(data):
        data = bf.as_srec()
    elif is_ihex(data):
        data = bf.as_ihex()
    elif is_ti_txt(data):
        data = bf.as_ti_txt()
    else:
        raise UnsupportedFileFormatError()

    if args.outfile == '-':
        sys.stdout.write(data)
    else:
        if args.outfile is None:
            outfile = args.infile
        else:
            outfile = args.outfile

        with open(outfile, 'w') as fout:
            fout.write(data)


def _do_bsdiff_compose(args):
    result = compose_bsdiff_patches(args.first_patch,
                                    args.second_patch,
                                    args.old_size,
                                    args.output)
    print(f'{result.output_path}: wrote {result.new_size} byte target for '
          f'{result.old_size} byte old image '
          f'({result.control_record_count} control records)')


def _parse_cli_integer(value):
    try:
        return int(value, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer '{value}'")


def _do_uf2_validate(args):
    blocks = read_uf2_blocks(
        args.file,
        family_id=args.family_id,
        ordinary_only=not args.include_out_of_scope)

    for block in blocks:
        print(
            f"block={block.index} offset=0x{block.offset:08x} "
            f"flags=0x{block.flags:08x} address=0x{block.address:08x} "
            f"payload_size={block.payload_size} block_number="
            f"{block.block_number} total_blocks={block.total_blocks} "
            f"family_id=0x{block.family_id:08x} "
            f"payload={binascii.hexlify(block.payload[:32]).decode('ascii')}"
            + ('...' if block.payload_size > 32 else ''))

    print(f"Validated {len(blocks)} selected UF2 block(s) in {args.file}")


def _do_uf2_plan(args):
    plan = create_uf2_flash_plan(
        update_file=args.update,
        readback_file=args.readback,
        family_id=args.family_id,
        writable_range=args.writable_range,
        output_directory=args.output_directory,
        json_filename=args.json_name,
        hex_filename=args.hex_name)

    result = {
        'output_directory': plan.output_directory,
        'erase_sectors': plan.erase_sectors,
        'json_file': plan.json_path,
        'hex_file': plan.hex_path,
        'update_block_count': plan.update_block_count,
        'readback_block_count': plan.readback_block_count,
    }
    print(json.dumps(result, indent=2))


def _do_elf_plan(args):
    plan = create_elf_load_plan(
        elf_path=args.elf,
        allowed_range=args.allowed_range,
        output_directory=args.output_directory,
        json_filename=args.json_name,
        hex_filename=args.hex_name,
        data_bytes_per_record=args.record_bytes)

    result = {
        'output_directory': plan.output_directory,
        'json_file': plan.json_path,
        'hex_file': plan.hex_path,
        'entry_address': plan.entry_address,
        'entry_segment_index': plan.entry_segment_index,
        'segment_count': len(plan.segments),
        'write_range_count': len(plan.write_ranges),
        'zero_ranges': plan.zero_ranges,
        'regions': [
            {
                'start': region['start'],
                'end': region['end'],
                'permissions': region['permissions'],
                'segment_indices': region['segment_indices'],
            }
            for region in plan.regions
        ],
    }
    print(json.dumps(result, indent=2, sort_keys=True))


def _main():
    parser = argparse.ArgumentParser(
        description='Various binary file format utilities.')

    parser.add_argument('-d', '--debug', action='store_true')
    parser.add_argument('--version',
                        action='version',
                        version=__version__,
                        help='Print version information and exit.')

    # Workaround to make the subparser required in Python 3.
    subparsers = parser.add_subparsers(title='subcommands',
                                       dest='subcommand')
    subparsers.required = True

    # The 'info' subparser.
    subparser = subparsers.add_parser(
        'info',
        description='Print general information about given file(s).')
    subparser.add_argument('-e', '--header-encoding',
                           help=('File header encoding. Common encodings '
                                 'include utf-8 and ascii.'))
    subparser.add_argument(
        '-s', '--word-size-bits',
        default=8,
        type=int,
        help='Word size in number of bits (default: %(default)s).')
    subparser.add_argument('binfile',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.set_defaults(func=_do_info)

    # The 'convert' subparser.
    subparser = subparsers.add_parser(
        'convert',
        description='Convert given file(s) to a single file.')
    subparser.add_argument(
        '-i', '--input-format',
        action='append',
        default=[],
        type=_convert_input_format_type,
        help=('Input format auto, srec, ihex, ti_txt, verilog_vmem, elf, '
              'uf2, or binary[,<address>] (default: auto). This argument '
              'may be repeated, selecting the input format for each input '
              'file.'))
    subparser.add_argument(
        '-o', '--output-format',
        default='hexdump',
        type=_convert_output_format_type,
        help=('Output format srec, ihex, ti_txt, verilog_vmem, binary or hexdump '
              '(default: %(default)s).'))
    subparser.add_argument(
        '-s', '--word-size-bits',
        default=8,
        type=int,
        help='Word size in number of bits (default: %(default)s).')
    subparser.add_argument('-w', '--overwrite',
                           action='store_true',
                           help='Overwrite overlapping data segments.')
    subparser.add_argument('infiles',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.add_argument('outfile',
                           help='Output file, or - to print to standard output.')
    subparser.set_defaults(func=_do_convert)

    # The 'pretty' subparser.
    subparser = subparsers.add_parser(
        'pretty',
        description='Make given binary format file pretty by colorizing it.')
    subparser.add_argument(
        'binfile',
        nargs='?',
        help='A binary format file, or omitted to read from stdin.')
    subparser.set_defaults(func=_do_pretty)

    # The 'as_srec' subparser.
    subparser = subparsers.add_parser(
        'as_srec',
        description='Print given file(s) as Motorola S-records.')
    subparser.add_argument('binfile',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.set_defaults(func=_do_as_srec)

    # The 'as_ihex' subparser.
    subparser = subparsers.add_parser(
        'as_ihex',
        description='Print given file(s) as Intel HEX.')
    subparser.add_argument('binfile',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.set_defaults(func=_do_as_ihex)

    # The 'as_hexdump' subparser.
    subparser = subparsers.add_parser(
        'as_hexdump',
        description='Print given file(s) as hexdumps.')
    subparser.add_argument('binfile',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.set_defaults(func=_do_as_hexdump)

    # The 'as_ti_txt' subparser.
    subparser = subparsers.add_parser(
        'as_ti_txt',
        description='Print given file(s) as TI-TXT.')
    subparser.add_argument('binfile',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.set_defaults(func=_do_as_ti_txt)

    # The 'as_verilog_vmem' subparser.
    subparser = subparsers.add_parser(
        'as_verilog_vmem',
        description='Print given file(s) as Verilog VMEM.')
    subparser.add_argument('binfile',
                           nargs='+',
                           help='One or more binary format files.')
    subparser.set_defaults(func=_do_as_verilog_vmem)

    # The 'fill' subparser.
    subparser = subparsers.add_parser(
        'fill',
        description='Fill empty space between segments.')
    subparser.add_argument(
        '-v', '--value',
        type=Integer(0, 255),
        default=255,
        help=('The value which is used to fill the empty space. Must be in '
              'the range 0..255 (default: %(default)s).'))
    subparser.add_argument(
        '-m', '--max-words',
        type=Integer(0, None),
        help=('The maximum number of words to fill between the segments. Empty '
              'space which larger than this is not touched.'))
    subparser.add_argument('infile',
                           help='Binary format file to fill.')
    subparser.add_argument(
        'outfile',
        nargs='?',
        help=('Output file, or - to print to standard output. Modifies the '
              'input file if omitted.'))
    subparser.set_defaults(func=_do_fill)

    # The 'bsdiff-compose' subparser.
    subparser = subparsers.add_parser(
        'bsdiff-compose',
        aliases=['bsdiff_compose'],
        description=('Validate two chained BSDIFF40 patches and write a '
                     'single patch upgrading the initial image directly '
                     'to the final one.'))
    subparser.add_argument(
        'first_patch',
        help='Patch upgrading the initial version to the intermediate one.')
    subparser.add_argument(
        'second_patch',
        help='Patch upgrading the intermediate version to the final one.')
    subparser.add_argument(
        'old_size',
        type=_parse_cli_integer,
        help='Byte length of the initial image (decimal or hex).')
    subparser.add_argument(
        'output',
        help='Patch file to create; it must not already exist.')
    subparser.set_defaults(func=_do_bsdiff_compose)

    # The 'uf2-validate' subparser.
    subparser = subparsers.add_parser(
        'uf2-validate',
        aliases=['uf2_validate'],
        description='Structurally validate and decode a UF2 file.')
    subparser.add_argument('file', help='UF2 file to validate.')
    subparser.add_argument(
        '--family-id',
        type=_parse_cli_integer,
        default=None,
        help='Only print blocks carrying this board family ID (hex or decimal).')
    subparser.add_argument(
        '--include-out-of-scope',
        action='store_true',
        help='Also list container, non-main-flash, checksum and tag blocks.')
    subparser.set_defaults(func=_do_uf2_validate)

    # The 'uf2-plan' subparser.
    subparser = subparsers.add_parser(
        'uf2-plan',
        aliases=['uf2_plan'],
        description='Validate supplier UF2 and board readback, then create '
                    'an erase-sector JSON list and Intel HEX plan.')
    subparser.add_argument('update', help='Supplier update UF2 file.')
    subparser.add_argument('readback', help='Local board readback UF2 file.')
    subparser.add_argument(
        'family_id',
        type=_parse_cli_integer,
        help='Target board family ID (hex or decimal).')
    subparser.add_argument(
        'writable_range',
        help=('4 KiB-aligned writable range as START:END, for example '
              '0x08000000:0x09000000.'))
    subparser.add_argument(
        'output_directory',
        help='Delivery directory; it must not already exist.')
    subparser.add_argument(
        '--json-name',
        default='erase_sectors.json',
        help='Erase-sector JSON file name (default: %(default)s).')
    subparser.add_argument(
        '--hex-name',
        default='program.hex',
        help='Intel HEX file name (default: %(default)s).')
    subparser.set_defaults(func=_do_uf2_plan)

    # The 'elf-plan' subparser.
    subparser = subparsers.add_parser(
        'elf-plan',
        aliases=['elf_plan'],
        description='Validate PT_LOAD boundaries and create an ELF load '
                    'manifest plus a streamed Intel HEX program file.')
    subparser.add_argument('elf', help='Supplier ELF firmware file.')
    subparser.add_argument(
        'allowed_range',
        help=('Allowed half-open load range as START:END, for example '
              '0x00010000:0x200000000.'))
    subparser.add_argument(
        'output_directory',
        help='Delivery directory; it must not already exist.')
    subparser.add_argument(
        '--json-name',
        default='elf_load_plan.json',
        help='JSON manifest file name (default: %(default)s).')
    subparser.add_argument(
        '--hex-name',
        default='program.hex',
        help='Intel HEX file name (default: %(default)s).')
    subparser.add_argument(
        '--record-bytes',
        type=_parse_cli_integer,
        default=128,
        help='Data bytes per Intel HEX record, 1..255 (default: %(default)s).')
    subparser.set_defaults(func=_do_elf_plan)

    args = parser.parse_args()

    if args.debug:
        args.func(args)
    else:
        try:
            args.func(args)
        except BaseException as e:
            sys.exit('error: ' + str(e))


if __name__ == '__main__':
    _main()
