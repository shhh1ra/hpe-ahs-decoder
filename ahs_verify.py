"""Rebuild every dated log from CSV in memory and compare it with its section."""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import struct
from pathlib import Path


def rows(path):
    with path.open(encoding="utf-8-sig",newline="") as stream:
        yield from csv.DictReader(stream)


def extra_checks(root,chif=None):
    """Rebuild MRC, DMI fields, expressions and EFI paths from exported rows."""
    result = {}
    fragments = root/"platform"/"status_fragments.csv"
    if fragments.is_file():
        expected = {(r["section"],r["offset"]):(int(r["declared_bytes"]),bytes.fromhex(r["tail_hex"]))
                    for r in rows(root/"platform"/"frames.csv") if r["subtype"]=="33"}
        count = 0
        for key,group in itertools.groupby(rows(fragments),lambda r:(r["section"],r["offset"])):
            base,tail = expected.pop(key)
            buf = bytearray()
            for r in group:
                data = bytes.fromhex(r["raw_hex"])
                if (int(r["payload_offset"])!=base+len(buf) or len(data)!=int(r["available"])
                        or int(r["missing_before"])+len(data)+int(r["missing_after"])!=int(r["expected_bytes"])):
                    raise ValueError(f"Incorrect PlatDef fragment at {key}")
                buf.extend(data)
            if buf!=tail:
                raise ValueError(f"PlatDef terminator tail mismatch at {key}")
            count += 1
        result["verified_platdef_tails"] = count
    instances = root/"ilo"/"chif_instances.csv"
    if instances.is_file() and chif is not None:
        count = 0
        for r in rows(instances):
            k = r["key"],r["source_section"],r["source_offset"],r["instance"]
            values = json.loads(r["words_json"])
            if struct.pack("<14I" if k[0]=="0406" else "<9I",*values)!=chif.get(k):
                raise ValueError(f"CHIF instance mismatch at {k}")
            count += 1
        result["verified_chif_instances"] = count
    fields = root/"dmi"/"fields.csv"
    if fields.is_file():
        expected = {(r["section"],r["offset"]):bytes.fromhex(r["formatted_hex"])[4:]
                    for r in rows(root/"smbios_records.csv") if int(r["formatted_size"])>4}
        count = len(expected)
        for key,group in itertools.groupby(rows(fields),lambda r:(r["section"],r["offset"])):
            buf = bytearray()
            for r in group:
                if int(r["field_offset"])!=len(buf)+4:
                    raise ValueError(f"Incorrect SMBIOS field offset: {key}")
                buf.extend(bytes.fromhex(r["raw_hex"]))
            if expected.pop(key,None)!=buf:
                raise ValueError(f"SMBIOS field mismatch: {key}")
        if expected:
            raise ValueError("Missing SMBIOS fields")
        result["verified_smbios_bodies"] = count
    tokens = root/"platform"/"tokens.csv"
    if tokens.is_file():
        stream = iter(rows(tokens))
        count = 0
        for expr in rows(root/"platform"/"expressions.csv"):
            buf = bytearray()
            for i in range(int(expr["token_count"])):
                r = next(stream,None)
                if (not r or r["entity_id"]!=expr["entity_id"] or int(r["token"])!=i or
                        int(r["expression_offset"])!=len(buf)):
                    raise ValueError("Incorrect PlatDef token sequence")
                buf.extend(bytes.fromhex(r["raw_hex"]))
            if expr["status"]=="parsed":
                if buf!=bytes.fromhex(expr["expression_hex"]):
                    raise ValueError("PlatDef expression mismatch")
                count += 1
        if next(stream,None):
            raise ValueError("Unexpected trailing PlatDef token")
        result["verified_platdef_expressions"] = count
    regions = root/"mrc"/"regions.csv"
    if regions.is_file():
        blocks = size = 0
        for name,group in itertools.groupby(rows(regions),lambda r:r["block"]):
            buf = bytearray()
            for r in group:
                data = bytes.fromhex(r["raw_hex"])
                if len(buf)!=int(r["block_offset"]) or len(data)!=int(r["bytes"]):
                    raise ValueError(f"Incorrect MRC region in {name}")
                buf.extend(data)
            if buf!=(root/"memory_blocks"/(Path(name).name+".bin")).read_bytes():
                raise ValueError(f"MRC export mismatch in {name}")
            blocks += 1
            size += len(buf)
        result.update(verified_mrc_blocks=blocks,verified_mrc_bytes=size)
    options = root/"boot"/"options.csv"
    if options.is_file():
        def key(r):
            return r["section"],r["offset"]
        expected = {key(r):r for r in rows(options) if r["status"]=="complete"}
        paths = {}
        nodes = root/"boot"/"nodes.csv"
        if nodes.is_file():
            for r in rows(nodes):
                k = key(r)
                if k not in expected:
                    continue
                buf = paths.setdefault(k,bytearray())
                data = bytes.fromhex(r["raw_hex"])
                if (len(buf)!=int(r["path_offset"]) or len(data)!=int(r["bytes"]) or
                        len(buf)+int(expected[k]["path_offset"])!=int(r["value_offset"])):
                    raise ValueError(f"Incorrect EFI node offset or length: {k}")
                buf.extend(data)
        count = len(expected)
        for r in rows(root/"ev_values.csv"):
            k = key(r)
            if k not in expected:
                continue
            opt = expected.pop(k)
            raw = bytes.fromhex(r["value_hex"])
            off,n = int(opt["path_offset"]),int(opt["path_bytes"])
            if (k not in paths or len(paths[k])!=n or raw[off:off+n]!=paths[k] or
                    raw[off+n:]!=bytes.fromhex(opt["optional_hex"])):
                raise ValueError(f"EFI device path mismatch: {k}")
        if expected:
            raise ValueError("Missing EFI option source")
        result["verified_efi_paths"] = count
    return result


def verify(root):
    root = Path(root)
    with (root/"sections"/"sections.csv").open(encoding="utf-8-sig",newline="") as f:
        sections = {r["section"]:r for r in csv.DictReader(f)}
    with (root/"logs.csv").open(encoding="utf-8-sig",newline="") as f:
        expected = {r["section"]:int(r["bytes"]) for r in csv.DictReader(f)}
    count = size = 0
    done = set()
    current = None
    chif = {}
    dimm_path = root/"dimm_temperatures.csv"
    dimms = iter(rows(dimm_path)) if dimm_path.is_file() else iter(())
    dimm_count = 0

    def check(number,buf):
        desc = sections[number]
        if number in done or len(buf)!=expected[number]:
            raise ValueError(f"Incorrect reconstructed length or repeated section {number}")
        if hashlib.sha256(buf).hexdigest()!=desc["sha256_unpacked"]:
            raise ValueError(f"Incorrect reconstructed data in section {number}")
        if buf!=(root/"sections"/Path(desc["file"]).name).read_bytes():
            raise ValueError(f"Extracted file mismatch in section {number}")
        done.add(number)

    with (root/"records.csv").open(encoding="utf-8-sig",newline="") as f:
        csv.field_size_limit(max(262144,csv.field_size_limit()))
        buf = bytearray()
        for r in csv.DictReader(f):
            number = r["section"]
            if number!=current:
                if current is not None:
                    check(current,buf)
                current = number
                buf.clear()
            payload = bytes.fromhex(r["payload_hex"])
            prefix = bytes.fromhex(r["prefix_hex"])
            if len(buf)!=int(r["offset"]) or len(payload)!=int(r["size"]):
                raise ValueError(f"Incorrect offset or payload size at record {count+1}")
            if r["key"] in ("0406","0407"):
                chif[r["key"],number,r["offset"],r["instance"]] = payload
            if r["key"]=="0303" and len(payload)==18:
                dimm = next(dimms,None)
                cols = ("handle","embedded_unix_candidate","raw6","current8_candidate",
                        "min10","max12","word14","word16")
                if (not dimm or any(r[k]!=dimm[k] for k in ("section","offset","instance"))
                        or struct.pack("<HI6H",*(int(dimm[k]) for k in cols))!=payload):
                    raise ValueError(f"DIMM sample mismatch at record {count+1}")
                dimm_count += 1
            buf.extend(prefix)
            buf.extend(struct.pack("<IH",int(r["tick"]),len(payload)))
            buf.extend(payload)
            count += 1
            size += len(prefix)+6+len(payload)
        if current is not None:
            check(current,buf)
    if not done or done != set(expected):
        raise ValueError("Missing or unexpected logs")
    if next(dimms,None):
        raise ValueError("Unexpected trailing DIMM sample")
    return {"verified_logs":len(done),"verified_bytes":size,"verified_records":count,
            "verified_dimm_samples":dimm_count,**extra_checks(root,chif)}


if __name__=="__main__":
    import sys
    print(verify(sys.argv[1]))
