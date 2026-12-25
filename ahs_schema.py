"""Use the two iLO boot support dictionaries to label ZBB records."""
from __future__ import annotations

import csv
import re
import struct
from collections import Counter, defaultdict
from functools import lru_cache


def text(b):
    return b.split(b"\0", 1)[0].decode("utf-8", "replace").strip()


def safe(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


class Tables:
    def __init__(self, path):
        self.path = path
        self.files = {}
        self.writers = {}
        self.count = Counter()

    def table(self, name, columns):
        if name not in self.writers:
            path = self.path / (name + ".csv")
            path.parent.mkdir(parents=True, exist_ok=True)
            self.files[name] = f = path.open("w", newline="", encoding="utf-8-sig")
            self.writers[name] = w = csv.writer(f)
            w.writerow([safe(s) for s in (columns.split() if isinstance(columns, str) else columns)])
        return self.writers[name]

    def add(self, name, columns, *row):
        self.table(name, columns).writerow(map(safe, row))
        self.count[name] += 1

    def flush(self):
        for f in self.files.values():
            f.flush()

    def close(self):
        for f in self.files.values():
            f.close()
        self.files.clear()
        self.writers.clear()


def descriptors(data):
    pos = 0
    while pos < len(data):
        typ = data[pos]
        if typ not in (0x88, 0x84, 0x8c, 0x86, 0x8e, 0x92, 0xa2):
            raise ValueError(f"Unknown dictionary tag {typ:02x} at {pos}")
        size, start = (44, 12) if typ & 2 else (96, 8)
        if pos + size > len(data):
            raise ValueError(f"Short dictionary entry at {pos}")
        header = data[pos:pos+start]
        label = text(data[pos+start:pos+size])
        yield pos, header, label
        pos += size


@lru_cache(8192)
def identify(h):
    body = h[3:] if h[0] & 2 else h[1:]
    instance = body[-1] if h[0] & 64 else ""
    field = body[2] if h[0] in (0x25, 0x65) else None
    key = body[:4] if body[0] == 0x31 and len(body) >= 4 else body[:2]
    return key.hex(), instance, field


def scalar(b, kind):
    if kind >> 4 == 1:
        return text(b)
    if len(b) in (1, 2, 4, 8):
        return int.from_bytes(b, "little", signed=kind >> 4 == 3)
    return b.hex()


class Schema:
    def __init__(self, tables):
        self.tables = tables
        self.names = defaultdict(set)
        self.classes = defaultdict(set)
        self.fields = {}
        self.labels = {}
        self.layouts = {}
        self.conflicts = set()
        self.web_names = defaultdict(list)
        self.web_indices = defaultdict(set)
        self.exports = Counter()

    def load(self, section, data):
        local = defaultdict(dict)
        for pos, h, label in descriptors(data):
            tag = h[0]
            key = h[1:5].hex() if tag in (0x92,0xa2) else h[1:3].hex()
            field = h[5] if tag == 0xa2 else h[3]
            kind, width = h[-4:-2]
            if tag == 0x88:
                self.classes[key[:2]].add(label)
            elif tag in (0x84,0x86,0x92):
                self.names[key].add(label)
            else:
                spec = (label, kind, width)
                if key in ("2201","2204"):
                    self.web_names[key,field].append((section,label))
                    if width==2:
                        self.web_indices[key,section].add(field)
                if field in local[key] and local[key][field] != spec:
                    self.conflicts.add(key)
                local[key][field] = spec
            self.tables.add("schema", "section offset tag_hex key field_index format_hex width label header_hex",
                            section, pos, f"{tag:02x}", key, field, f"{kind:02x}", width, label, h.hex())
        for key, fields in local.items():
            if key in self.fields and fields != self.fields[key]:
                self.conflicts.add(key)
            self.fields[key] = fields

    def finish(self):
        self.web_widths = {(key,s):len(v) for (key,s),v in self.web_indices.items()
                           if v==set(range(len(v)))}
        self.labels = {k:" | ".join(sorted(v)) for k,v in self.names.items()}
        for k,fields in self.fields.items():
            if k in self.conflicts:
                continue
            columns, layout = [], []
            offset = 0
            for idx,(name,kind,width) in sorted(fields.items()):
                if not width:
                    break
                columns.append(f"{idx:02x} {name}")
                layout.append((offset,offset+width,kind))
                offset += width
            else:
                self.layouts[k] = (columns, layout, offset)

    def label(self, key):
        return self.labels.get(key, "")

    def export(self, key, field, index, b, where):
        """Only emit full layouts of matching length, or explicit field deltas."""
        if key not in self.layouts:
            return
        cols, layout, size = self.layouts[key]
        prefix = ["utc_estimated","tick","section","offset","instance"]
        if field is not None:
            spec = self.fields[key].get(field)
            if spec and len(b) == spec[2]:
                self.tables.add("fields/deltas",prefix+["key","field","name","value","hex"],
                                *where,index,key,field,spec[0],scalar(b,spec[1]),b.hex())
                self.exports[key] += 1
            return
        padding = len(b)-size
        if padding and not (key.startswith("31") and 0 < padding <= 3 and not any(b[size:])):
            return
        # Dedicated tables handle the most frequent sensor and memory layouts.
        if key in ("0c06","0c07","0303"):
            return
        w = self.tables.table("fields/"+key, prefix+cols)
        row = [*where,index]
        for start,end,kind in layout:
            value = scalar(b[start:end],kind)
            row.append(safe(value) if isinstance(value,str) else value)
        w.writerow(row)
        self.exports[key] += 1


def package(tables, s, data):
    if s.name == "clist.pkg":
        i = 0
        while i+2 <= len(data):
            size = data[i+1]
            if size < 21 or i+size > len(data):
                break
            tables.add("archive_list","offset name header_hex",i,text(data[i+20:i+size]),data[i:i+20].hex())
            i += size
        return len(data)-i
    if s.name == "file.pkg":
        for line in data.splitlines():
            m = re.fullmatch(rb"\s*(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s*(.*)", line)
            if m:
                tables.add("file_list","index name blocks bytes extra",*(text(x) for x in m.groups()))
    if s.name == "counters.pkg" and len(data) >= 36:
        size,count = struct.unpack_from("<II",data,12)
        if size == 84 and 32+size*count <= len(data):
            for i in range(32,32+size*count,size):
                number,unknown,width,value = struct.unpack_from("<HHQQ",data,i)
                name = text(data[i+20:i+84])
                if width == 8 and name:
                    tables.add("counters","number name value header_hex",number,name,value,data[i:i+12].hex())
    return 0
