"""Offline ABJR container and iLO 4 ZBB framing. No third-party modules."""
from __future__ import annotations

import argparse
import csv
import hashlib
import re
import struct
import zlib
from pathlib import Path
from typing import NamedTuple


class Section(NamedTuple):
    number: int
    offset: int
    name: str
    header: bytes
    body: bytes

    @property
    def log(self):
        return bool(re.fullmatch(r"\d+-\d{4}-\d\d-\d\d\.zbb", self.name, re.I))


def sections(blob):
    pos = number = 0
    while pos < len(blob):
        h = blob[pos:pos+116]
        if len(h) != 116 or not h.startswith(b"ABJR"):
            raise ValueError(f"Invalid ABJR header at {pos}")
        size = struct.unpack_from("<Q", h, 8)[0]
        end = pos+116+size
        if end > len(blob):
            raise ValueError(f"Truncated section at {pos}: need {end-len(blob)} more bytes")
        name = h[20:52].split(b"\0", 1)[0].decode("ascii", "replace")
        yield Section(number, pos, name, h, blob[pos+116:end])
        pos = end
        number += 1
    if not number:
        raise ValueError("Empty file")


def unpack(s, budget):
    """Concatenate only consecutive, verified gzip members of one section."""
    data = s.body
    if not data.startswith(b"\x1f\x8b\x08"):
        if s.log:
            raise ValueError(f"Expected gzip in section {s.number}")
        return data, []
    chunks, members = [], []
    pos = total = 0
    while pos < len(data):
        dec = zlib.decompressobj(31)
        start = pos
        limit = min(16 << 20, budget-total)
        if limit <= 0:
            raise ValueError("Unpacked data limit exceeded")
        buf = bytearray()
        while pos < len(data) and not dec.eof:
            part = data[pos:pos+16384]
            buf.extend(dec.decompress(part, limit-len(buf)+1))
            if len(buf) > limit:
                raise ValueError(f"Size limit exceeded at section {s.number}, member {start}")
            pos += len(part)-len(dec.unused_data)
        if not dec.eof:
            raise ValueError(f"Incomplete gzip at section {s.number}, member {start}")
        members.append((total, s.offset+116+start, pos-start, len(buf), hashlib.sha256(buf).hexdigest()))
        total += len(buf)
        chunks.append(buf)
    return b"".join(chunks), members


# Empirical sizes include flags, variable prefix, tick (u32) and length (u16).
SIZES = {0x25:10, 0x27:13, 0x29:9, 0x2b:11, 0x2f:13, 0x31:9,
         0x39:9, 0x3b:11, 0x65:11, 0x69:10, 0x6b:12, 0x71:10,
         0x79:10, 0x7b:12}


def frames(data):
    pos = 0
    while pos < len(data):
        h = SIZES.get(data[pos])
        if not h or pos+h > len(data):
            raise ValueError(f"Unknown or short header at {pos}: {data[pos:pos+18].hex()}")
        tick, size = struct.unpack_from("<IH", data, pos+h-6)
        end = pos+h+size
        if end > len(data):
            raise ValueError(f"Incomplete frame at {pos}: expected end {end}, got {len(data)}")
        yield pos, data[pos:pos+h-6], tick, data[pos+h:end]
        pos = end


def extract(src, out, max_mib=512):
    out.mkdir(parents=True, exist_ok=True)
    blob = src.read_bytes()
    budget = max_mib << 20
    with (out/"sections.csv").open("w", newline="", encoding="utf-8-sig") as f, \
         (out/"members.csv").open("w", newline="", encoding="utf-8-sig") as g:
        w, m = csv.writer(f), csv.writer(g)
        w.writerow("section name offset stored_bytes unpacked_bytes members file header_hex sha256_unpacked".split())
        m.writerow("section section_offset ahs_offset compressed_bytes decompressed_bytes sha256".split())
        for s in sections(blob):
            data, members = unpack(s, budget)
            budget -= len(data)
            if budget < 0:
                raise ValueError("Unpacked data limit exceeded")
            name = re.sub(r"[^a-zA-Z0-9._-]", "_", s.name)
            file = f"{s.number:04d}_{name}.bin"
            (out/file).write_bytes(data)
            w.writerow([s.number, name, s.offset, len(s.body), len(data), len(members), file,
                        s.header.hex(), hashlib.sha256(data).hexdigest()])
            m.writerows((s.number, *row) for row in members)
            f.flush()
            g.flush()
            yield s, data, members


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ahs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    for section, data, members in extract(args.ahs, args.output):
        print(section.number, section.name, len(data), len(members))
