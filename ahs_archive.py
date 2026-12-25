"""ABJR checksums, package inventory and links from clist.pkg to captured frames."""
from __future__ import annotations

import datetime as dt
import re
import struct
import zlib
from collections import Counter, defaultdict

from ahs_schema import text


def date(raw):
    try:
        return dt.date(*struct.unpack("<HBB",raw)).isoformat()
    except ValueError:
        return ""


def checksum(raw):
    stored = int.from_bytes(raw[-4:],"little")
    calculated = zlib.adler32(raw[:-4])
    return f"{stored:08x}",f"{calculated:08x}",stored==calculated


def section(d,s,data):
    add = d.tables.add
    h = s.header
    known = h[4:8]==b"\0\x02\x02\0"
    stored,calc,ok = checksum(h)
    if known:
        d.totals["abjr_checks"] += 1
        if ok:
            d.totals["abjr_checks_passed"] += 1
        else:
            d.issues.append(f"Section {s.number}: ABJR header Adler-32 mismatch")
    flags = int.from_bytes(h[16:20],"little")
    seq = int.from_bytes(h[60:64],"little")
    add("archive/headers","section offset name version_hex bytes flags_hex low_byte high_byte "
        "date1 date2 sequence_hex sequence_matches_name reserved_hex stored_adler32 calculated_adler32 check_ok",
        s.number,s.offset,s.name,h[4:8].hex(),len(s.body),hex(flags),flags&255,flags>>24,date(h[52:56]),
        date(h[56:60]),hex(seq),seq==int(s.name.split("-")[0]) if s.log else "",h[64:112].hex(),
        stored,calc,ok if known else "")
    if s.name=="counters.pkg" and len(data)>=32:
        words = struct.unpack_from("<8I",data)
        size,n = words[3:5]
        end = 32+size*n
        check = checksum(data) if end+4==len(data) else ("","","")
        add("archive/counter_header","section word0 word4 word8 entry_bytes entries word20 word24 word28 "
            "stored_adler32 calculated_adler32 check_ok",s.number,*words,*check)
        if check[2] is False and size==84:
            d.issues.append(f"Section {s.number}: counters.pkg Adler-32 mismatch")
        if size==84 and end<=len(data):
            for i in range(n):
                p = 32+i*size
                raw = data[p:p+size]
                add("archive/counter_slots","section slot offset empty number word2 width value label raw_hex",
                    s.number,i,p,not any(raw),*struct.unpack_from("<HHQQ",raw),text(raw[20:]),raw.hex())
    elif s.name=="clist.pkg":
        pos = 0
        while pos+2<=len(data):
            n = data[pos+1]
            if n<21 or pos+n>len(data):
                break
            d.archive_items.append((s.number,pos,text(data[pos+20:pos+n]),data[pos+6:pos+8][::-1].hex()))
            pos += n
    elif s.name=="file.pkg":
        for i,line in enumerate(data.splitlines()):
            match = re.fullmatch(rb"\s*(-?\d+)\s*(Bytes|% Used)\s*",line)
            if match:
                v = int(match[1])
                add("archive/file_footer","section line unit value unsigned32_candidate raw_hex",
                    s.number,i+1,text(match[2]),v,v&0xffffffff if -2**31<=v<0 else "",line.hex())
    elif s.name=="CUST_INFO.DAT":
        add("archive/customer_info","section bytes zero_bytes nonzero_bytes",s.number,len(data),
            data.count(0),len(data)-data.count(0))


def export(d):
    logs = defaultdict(list)
    for s,_,_ in d.logs:
        logs[s.name].append(s.number)
    counts = Counter()
    for sec,pos,name,key in d.archive_items:
        m = re.fullmatch(r"(\d+)-(\d{4}-\d\d-\d\d|unknown)\.zbb",name,re.I)
        numbers = logs.get(name,())
        n = numbers[0] if len(numbers)==1 else ""
        hits = d.archive_keys.get((n,key),[]) if n!="" else []
        status = ("unavailable" if not numbers else "ambiguous" if n=="" else
                  "matched" if hits else "no_matching_key")
        counts[status] += 1
        d.tables.add("archive/index","section offset name sequence date_text key_candidate label log_section "
                     "status matching_records first_offset",sec,pos,name,*(m.groups() if m else ("","")),
                     key,d.schema.label(key),n,status,len(hits) if n!="" else "",hits[0] if hits else "")
    d.summary["archive_index"] = dict(counts)
