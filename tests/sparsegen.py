"""Helpers to build Android sparse v1.0 images for the test suite.

This is test tooling, not part of the read-only library.  The builder
computes CRC32 checksums exactly the way the reader validates them:
RAW bytes are hashed directly, FILL chunks as their tiled 4-byte
pattern and DONT_CARE chunks as zero bytes.
"""

import hashlib
import os
import struct
import sys
import zlib

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.append(os.path.join(_ROOT, 'tests', 'stubs'))

import bincopy

SPARSE_MAGIC = 0xed26ff3a
CHUNK_RAW = 0xcac1
CHUNK_FILL = 0xcac2
CHUNK_DONT_CARE = 0xcac3
CHUNK_CRC32 = 0xcac4

_HEADER = struct.Struct('<IHHHHIIII')
_CHUNK_HEADER = struct.Struct('<HHII')


class SparseVolumeBuilder:
    """Builds one Android sparse v1.0 image file.

    Chunks are appended in logical order and must cover exactly
    ``total_blocks`` blocks in total.
    """

    def __init__(self,
                 block_size,
                 total_blocks,
                 image_checksum=True,
                 final_crc_chunk=True,
                 file_header_size=28,
                 chunk_header_size=12,
                 declared_total_blocks=None,
                 declared_total_chunks=None):
        self.block_size = block_size
        self.total_blocks = total_blocks
        self.image_checksum = image_checksum
        self.final_crc_chunk = final_crc_chunk
        self.file_header_size = file_header_size
        self.chunk_header_size = chunk_header_size
        self.declared_total_blocks = declared_total_blocks
        self.declared_total_chunks = declared_total_chunks
        self._chunks = []
        self._blocks = 0
        self._crc = 0

    @property
    def crc(self):
        return self._crc

    def raw(self, data):
        """Append a RAW chunk covering ``data`` (a whole number of blocks)."""
        if len(data) % self.block_size != 0:
            raise ValueError('raw data must be a whole number of blocks')
        blocks = len(data) // self.block_size
        self._crc = zlib.crc32(data, self._crc)
        self._chunks.append((CHUNK_RAW, blocks, data))
        self._blocks += blocks
        return self

    def fill(self, pattern, blocks):
        """Append a FILL chunk of ``blocks`` blocks of ``pattern``."""
        if len(pattern) != 4:
            raise ValueError('fill pattern must be 4 bytes')
        self._crc = bincopy._sparse_crc32_append_fill(
            self._crc, pattern, blocks * self.block_size)
        self._chunks.append((CHUNK_FILL, blocks, pattern))
        self._blocks += blocks
        return self

    def dont_care(self, blocks):
        """Append a DONT_CARE chunk of ``blocks`` blocks."""
        self._crc = bincopy._sparse_crc32_append_zeros(
            self._crc, blocks * self.block_size)
        self._chunks.append((CHUNK_DONT_CARE, blocks, None))
        self._blocks += blocks
        return self

    def crc32_chunk(self):
        """Append a CRC32 chunk for everything appended so far."""
        self._chunks.append((CHUNK_CRC32, 0, self._crc))
        return self

    def build(self, path):
        if self._blocks != self.total_blocks:
            raise ValueError(
                f'chunks cover {self._blocks} blocks, '
                f'expected {self.total_blocks}')

        chunks = list(self._chunks)
        if self.final_crc_chunk:
            chunks.append((CHUNK_CRC32, 0, self._crc))

        total_blocks = self.total_blocks
        if self.declared_total_blocks is not None:
            total_blocks = self.declared_total_blocks

        total_chunks = len(chunks)
        if self.declared_total_chunks is not None:
            total_chunks = self.declared_total_chunks

        image_checksum = self._crc if self.image_checksum else 0

        header = _HEADER.pack(SPARSE_MAGIC, 1, 0,
                              self.file_header_size, self.chunk_header_size,
                              self.block_size, total_blocks, total_chunks,
                              image_checksum)
        header += b'\x00' * (self.file_header_size - len(header))

        with open(path, 'wb') as fout:
            fout.write(header)

            for chunk_type, blocks, payload in chunks:
                if chunk_type == CHUNK_RAW:
                    data_size = len(payload)
                elif chunk_type == CHUNK_DONT_CARE:
                    data_size = 0
                else:
                    data_size = 4

                total_size = self.chunk_header_size + data_size
                chunk_header = _CHUNK_HEADER.pack(chunk_type, 0, blocks,
                                                  total_size)
                chunk_header += b'\x00' * (self.chunk_header_size
                                           - len(chunk_header))
                fout.write(chunk_header)

                if chunk_type == CHUNK_RAW:
                    fout.write(payload)
                elif chunk_type == CHUNK_FILL:
                    fout.write(payload)
                elif chunk_type == CHUNK_CRC32:
                    fout.write(struct.pack('<I', payload))

        return path


def content_bytes(seed, offset, size, block_size=4096):
    """Deterministic pseudo-random content for a region.

    Byte at region-relative ``offset`` only depends on ``seed`` and
    ``offset``, so generators and verifiers can reproduce any window
    independently.  Blocks of ``block_size`` bytes are derived from
    SHAKE-256.
    """

    chunks = []
    position = offset
    remaining = size

    while remaining > 0:
        index = position // block_size
        within = position % block_size
        count = min(remaining, block_size - within)
        block = hashlib.shake_256(
            seed + struct.pack('<Q', index)).digest(block_size)
        chunks.append(block[within:within + count])
        position += count
        remaining -= count

    return b''.join(chunks)


def mutate(path, offset, data):
    """Overwrite bytes at ``offset`` in ``path``."""
    with open(path, 'r+b') as fin:
        fin.seek(offset)
        fin.write(data)


def file_size(path):
    return os.path.getsize(path)
