"""Section-local links between firmware, device inventory and address maps."""
from __future__ import annotations

import datetime as dt
import re
import struct
from collections import Counter, defaultdict

from ahs_dmi import WHERE, bdf, decode_section, u
from ahs_schema import text


ATTRS = {0:"UC",1:"WC",2:"WT",3:"WB",4:"UCE",12:"WP",13:"RP",14:"XP",15:"NV",
         16:"MORE_RELIABLE",17:"RO",18:"SP",19:"CPU_CRYPTO",63:"RUNTIME"}
GCD = {"io":("NonExistent","Reserved","IO"),
       "memory":("NonExistent","Reserved","SystemMemory","MMIO","Persistent","MoreReliable")}
FV = re.compile(r"Fv\(([0-9a-f-]{36})\)/FvFile\(([0-9a-f-]{36})\)",re.I)


def bits(x):
    return "|".join(ATTRS.get(i,f"bit{i}") for i in range(64) if x&(1<<i))


def gcd(add, records):
    for kind,header,key,width in (("io","13f5","13f6",32),("memory","13f7","13f8",48)):
        sums = [(w,struct.unpack("<5Q",b)) for k,idx,b,w in records if k==header and len(b)==40]
        nodes = [(idx,w,struct.unpack("<4Q" if width==32 else "<6Q",b))
                 for k,idx,b,w in records if k==key and len(b)==width]
        totals = Counter()
        last = -1
        ordered = True
        for i,(idx,w,row) in enumerate(nodes):
            typ,start,end = row[:3]
            size = end-start+1 if end>=start else None
            ordered &= idx==i and start==last+1 and size is not None
            totals[typ] += size or 0
            cap,attr = row[3:5] if width==48 else (None,None)
            add("uefi/gcd_nodes",WHERE+" space instance type name start_hex end_hex bytes contiguous "
                "capabilities_hex attributes_hex capability_bits attribute_bits image_handle_hex",*w,kind,idx,
                typ,GCD[kind][typ] if typ<len(GCD[kind]) else "",hex(start),hex(end),size,start==last+1,
                hex(cap) if cap is not None else "",hex(attr) if attr is not None else "",
                bits(cap or 0),bits(attr or 0),hex(row[-1]))
            last = end
        for w,words in sums:
            comparable = len(sums)==1 and len(nodes)==words[0]
            expected = words[2:] if kind=="io" else words[1:]
            matches = ordered and (kind!="io" or sum(totals.values())==words[1])
            matches &= all(totals[i]==x for i,x in enumerate(expected)) and all(i<len(expected) for i in totals)
            add("uefi/gcd_summary",WHERE+" space declared_nodes captured_nodes comparable contiguous "
                "bytes declared_by_type captured_by_type counts_match",*w,kind,words[0],len(nodes),
                comparable,ordered if nodes else "",sum(totals.values())," ".join(map(str,expected)),
                " ".join(str(totals[i]) for i in range(len(expected))),matches if comparable else "")


def match_path(s, paths):
    path = s.casefold()
    hits = [v for k,items in paths.items() if path==k or path.startswith(k+"/") for v in items]
    return hits[0] if len(hits)==1 else ("","","")


def driver(add, b, where, idx, paths, memory):
    name,path = text(b[:64]),text(b[64:192])
    managed,children,version,base,size = struct.unpack_from("<IIIQQ",b,192)
    fv = FV.fullmatch(path)
    hits = [(i,t) for i,t,start,end,*_ in memory if size and start<=base and base+size-1<=end]
    loc = (*where,idx,name)
    count = 0
    parent = ""
    for i in range(10):
        raw = b[220+64*i:284+64*i]
        if not any(raw):
            continue
        count += 1
        label = text(raw)
        role,sep,value = label.partition(": ")
        if not sep or role not in ("CTRL","CHILD"):
            role,value = "",label
        if role=="CTRL":
            parent = i
        add("uefi/driver_devices",WHERE+" instance driver entry role parent_candidate label possible_truncation "
            "device_handle identifier bdf raw_hex",*loc,i,role,parent if role=="CHILD" else "",value,
            len(raw.split(b"\0",1)[0])>=63,*match_path(value,paths),raw.hex())
    add("uefi/drivers",WHERE+" instance driver path fv_guid file_guid version_hex base_hex bytes end_hex "
        "uefi_node uefi_type managed children captured_labels device_handle identifier bdf",*loc,path,
        *(fv.groups() if fv else ("","")),hex(version),hex(base),size,hex(base+size-1) if size else "",
        *(hits[0] if len(hits)==1 else ("","")),managed,children,count,*match_path(path,paths))


def export(d):
    add = d.tables.add
    d.boot_devices = defaultdict(set)
    for sec,records in d.firmware_records.items():
        paths,addresses,target = decode_section(d,sec,records)
        gcd(add,records)
        regions = defaultdict(list)
        macs = defaultdict(set)
        for k,idx,b,w in records:
            if k.startswith("05") and len(b)>=14 and b[0]==233 and 14<=b[1]<=len(b):
                macs[bdf(b[6],b[7])].add(b[8:14].hex(":"))
            if k.startswith("05") and len(b)>=4 and b[0]==229 and 4<=b[1]<=len(b):
                for pos in range(4,b[1]-15,16):
                    sig,addr,size = struct.unpack_from("<4sQI",b,pos)
                    regions[sig].append((addr,size))
        for path,items in paths.items():
            for handle,ident,addr in items:
                for mac in macs.get(addr) or ("",):
                    d.boot_devices[path].add((handle,ident,addr,mac))
        for k,idx,b,w in records:
            if k=="13f9" and len(b)==860:
                driver(add,b,w,idx,paths,d.map_nodes.get(sec,()))
            elif k=="2001" and len(b)==44:
                words = struct.unpack("<11I",b)
                ver,size,limit,width,addr,interval,count,checksum = words[:8]
                ranges = regions.get(b"$OCS",())
                base,n = ranges[0] if len(ranges)==1 else (None,None)
                prefix = addr-base if base is not None and addr else None
                add("firmware/ocsd",WHERE+" version buffer_bytes capacity card_bytes cards_hex interval count "
                    "checksum_hex sum32_ok smbios_base_hex smbios_bytes size_matches header_bytes_candidate "
                    "layout_matches",*w,ver,size,limit,width,hex(addr),interval,count,hex(checksum),
                    sum(words[:8])%2**32==0 if any(words[:8]) else "",hex(base) if base is not None else "",
                    n,size==n if size and n is not None else "",prefix,
                    prefix>=0 and prefix+width*limit==size if prefix is not None else "")
            elif k=="0402" and len(b)>=4:
                hits = regions.get(b[:4],())
                add("firmware/whea",WHERE+" signature captured_bytes nonzero_body smbios_base_hex "
                    "smbios_region_bytes body_hex",*w,text(b[:4]),len(b),any(b[4:]),
                    hex(hits[0][0]) if len(hits)==1 else "",hits[0][1] if len(hits)==1 else "",b[4:].hex())
            elif k=="3803" and len(b)==339:
                index,eid,bus,dev,other = struct.unpack_from("<5H",b)
                addr = bdf(b[15],b[16])
                seg = target(bus)[0]
                item = target(dev)[0]
                hits = addresses.get(addr,())
                add("firmware/pmci",WHERE+" index eid segment_handle device_handle other_handle segment "
                    "segment_matches bdf type41_matches type203_handle identifier product firmware source",
                    *w,index,eid,bus,dev,other,b[10],seg[4]==b[10] if len(seg)>=5 and seg[0]==228 else "",
                    addr,item[9:11]==b[15:17] if len(item)>=11 and item[0]==41 else "",
                    *(next(iter(hits)) if len(hits)==1 else ("","")),text(b[81:177]),text(b[273:305]),text(b[305:321]))


def cper_time(b):
    # CPER: BCD seconds, minutes, hours, flags, day, month, year and century.
    if len(b)!=8:
        return ""
    try:
        ss,mm,hh,day,month,year,century = (int(f"{x:02x}") for x in b[:3]+b[4:])
        if century:
            return dt.datetime(100*century+year,month,day,hh,mm,ss).isoformat()
        dt.date(2000+year,month,day)
        return f"YY={year:02d}-{month:02d}-{day:02d} {dt.time(hh,mm,ss)}"
    except ValueError:
        return ""


def engineering(add,b,w):
    n,_,valid,size = struct.unpack_from("<HIII",b,10)
    status = "empty_declaration" if not size and not n else "partial" if size>len(b) else (
        "invalid_length" if size<128+72*n else "declared")
    add("firmware/engineering",WHERE+" timestamp_candidate precise section_count declared available status "
        "nonzero_tail_bytes last_nonzero_offset tail_hex",*w,cper_time(b[24:32]) if valid&2 else "",
        bool(b[27]&1),n,size,len(b),status,sum(bool(x) for x in b[128:]),
        len(b.rstrip(b"\0"))-1 if any(b[128:]) else "",b[128:].hex())
    if not n and not size:
        for pos in range(128,len(b)-1,2):
            if any(b[pos:pos+2]):
                add("firmware/engineering_words",WHERE+" payload_offset low high word_hex",
                    *w,pos,b[pos],b[pos+1],hex(u(b[pos:pos+2])))
    if 128+72*n<=size:
        from ahs_boot import guid
        for i in range(min(n,(len(b)-128)//72)):
            p = 128+72*i
            off,length,rev,flags,_,attrs = struct.unpack_from("<IIHBBI",b,p)
            ok = off>=128+72*n and off+length<=size
            data = b[off:off+length] if ok else b""
            add("firmware/cper_sections",WHERE+" index section_offset declared available revision valid_bits "
                "flags section_guid fru_guid severity fru_text status",*w,i,off,length,len(data),hex(rev),flags,
                hex(attrs),guid(b[p+16:p+32]),guid(b[p+32:p+48]),u(b[p+48:p+52]),text(b[p+52:p+72]),
                "invalid_range" if not ok else "partial" if len(data)<length else "captured")
