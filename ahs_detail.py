"""Additional record formats, source-preserving XML export and unified log."""
from __future__ import annotations

import datetime as dt
import json
import struct
import uuid
from collections import Counter
from xml.parsers import expat

from ahs_schema import safe, scalar, text
from ahs_boot import OPTION, option


WHERE = "utc_estimated tick section offset"
EFI_TYPES = ("Reserved", "LoaderCode", "LoaderData", "BootServicesCode", "BootServicesData",
             "RuntimeServicesCode", "RuntimeServicesData", "Conventional", "Unusable",
             "ACPIReclaim", "ACPINVS", "MMIO", "MMIOPortSpace", "PalCode", "Persistent", "Unaccepted")
MAP_ORDER = (7,0,1,2,3,4,5,6,9,10,11)
TSOD_IDS = {(0x54,0x2201):("Microchip","MCP98244"),(0x1114,0x2200):("Atmel","AT30TSE004"),
            (0x104a,0x2201):("STMicroelectronics","STTS2004")}
DETAILS = {"0103":"rtc","0104":"boot_markers","020b":"fields/020b","0301":"spd_ddr4",
           "0302":"microcontroller","0303":"dimm_temperatures","0402":"whea","0d02":"nvram",
           "0d03":"cper_headers","0d04":"ev_values","0d09":"events","1103":"internal_signals",
           "1104":"internal_signals","1301":"pci/config","1302":"rom_versions","1305":"cmos",
           "130b":"mrc_revision","130d":"memory_chunks","1319":"memory_chunks","13f2":"uefi/summary",
           "13f3":"uefi/nodes","2201":"web_labels","2204":"web_labels","2501":"post_codes"}


def detail_table(key, kind):
    if kind in ("efi_load_option","boot_order"):
        return "boot/options" if kind=="efi_load_option" else "boot/order"
    if kind=="delta":
        return "fields/deltas"
    if key in DETAILS:
        return DETAILS[key]
    if key in ("0c04","0c06","0c07"):
        return "telemetry"
    if kind=="platdef":
        return "platform/definitions"
    if kind=="smbios":
        return "smbios_records"
    if kind=="schema":
        return "fields/"+key
    if kind=="text" and key not in ("0105","0106"):
        return "messages"
    if kind=="integer":
        return "power" if key in ("0e03","0e04") else "settings"
    return "records"


def tsod_c(raw):
    return ((raw & 4095) - (raw & 4096))/16


def factory(d, section, data):
    """Do not resolve entities, accept DTDs or use tag names as file paths."""
    nodes, stack = [], []
    def reject(*args):
        raise ValueError("DTD or entity not supported")

    def start(tag, attrs):
        if len(stack) >= 48 or len(nodes) >= 50000 or len(tag) > 256:
            raise ValueError("XML structural limit")
        parent = stack[-1] if stack else None
        if parent:
            parent["counts"][tag] += 1
        ordinal = parent["counts"][tag] if parent else 1
        path = (parent["path"] if parent else "")+f"/{tag}[{ordinal}]"
        if len(path) > 2048:
            raise ValueError("XML path too long")
        node = dict(id=len(nodes)+1, parent=parent["id"] if parent else "", tag=tag, path=path,
                    attrs=attrs, counts=Counter(), parts=[], start=parser.CurrentByteIndex)
        nodes.append(node)
        stack.append(node)

    def characters(value):
        if stack:
            stack[-1]["parts"].append(value)

    try:
        if len(data) > 4*1024*1024:
            raise ValueError("XML size limit")
        parser = expat.ParserCreate()
        parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = parser.ExternalEntityRefHandler = reject
        parser.StartElementHandler = start
        parser.EndElementHandler = lambda tag: stack.pop()
        parser.CharacterDataHandler = characters
        parser.Parse(data, True)
        if nodes[0]["tag"] != "BC":
            raise ValueError("unknown XML root")
    except (ValueError, expat.ExpatError) as exc:
        d.issues.append(f"Section {section} bcert.pkg: {exc}")
        return
    directory = d.out/"factory"
    directory.mkdir(exist_ok=True)
    (directory/f"{section:04d}_bcert.xml").write_bytes(data)
    for node in nodes:
        value = "".join(node["parts"]).strip()
        d.tables.add("factory/elements","section element parent byte_offset tag path attributes_json value",
                     section, node["id"], node["parent"], node["start"], node["tag"], node["path"],
                     json.dumps(node["attrs"],ensure_ascii=False), value)
        if node["parent"] and not node["counts"]:
            parent = nodes[node["parent"]-1]
            d.tables.add("factory/properties","section parent component component_path property value element",
                         section, parent["id"], parent["tag"], parent["path"], node["tag"], value, node["id"])


def bcd(x):
    if x > 0x99 or x & 15 > 9:
        raise ValueError("invalid BCD")
    return (x>>4)*10+(x&15)


def cmos_time(b):
    convert = int if b[11]&4 else bcd
    try:
        hour = convert(b[4]&127)
        if not b[11]&2:
            if not 1 <= hour <= 12:
                return ""
            hour = hour%12+12*(b[4]>>7)
        year = convert(b[50])*100+convert(b[9])
        return dt.datetime(year,convert(b[8]),convert(b[7]),hour,convert(b[2]),convert(b[0])).isoformat()
    except ValueError:
        return ""


def rom_date(b):
    try:
        return dt.datetime.strptime(b.decode("ascii"),"%Y%m%d").date().isoformat()
    except ValueError:
        return ""


def maps(d):
    for section, summaries in d.map_headers.items():
        rows = d.map_nodes[section]
        for where, data in summaries:
            # Last eight bytes exceed the 26 fields described by the iLO dictionary.
            words = struct.unpack("<27Q",data)
            comparable = (len(summaries)==1 and len(rows)==words[0] and
                          [r[0] for r in rows] == list(range(len(rows))))
            pages = Counter()
            for idx, typ, start, end, count, attrs in rows:
                pages[typ] += count
            matches = (comparable and sum(pages.values())==words[2] and words[2]*4096==words[3])
            for i,typ in enumerate(MAP_ORDER):
                n, size = words[4+i*2:6+i*2]
                matches = matches and n==pages[typ] and size==4096*n
                d.tables.add("uefi/totals", WHERE+" type name pages size_bytes node_pages matches",
                             *where,typ,EFI_TYPES[typ],n,size,pages[typ] if comparable else "",
                             n==pages[typ] and size==4096*n if comparable else "")
            d.tables.add("uefi/summary", WHERE+" nodes total_mb pages size_bytes tail_hex captured_nodes "
                         "comparable counts_match", *where,*words[:4],data[208:].hex(),len(rows),
                         comparable,matches if comparable else "")


def spd(d, b, where, idx):
    # DDR4 SPD, base configuration. Keep raw codes when the package is non-monolithic.
    ranks = 1+((b[12]>>3)&7)
    width = 4 << (b[12]&7) if b[12]&7 <= 3 else 0
    bus = 8 << (b[13]&7) if b[13]&7 <= 3 else 0
    density = 256 << (b[4]&15) if b[4]&15 <= 7 else 0
    size = density//8*bus//width*ranks if width and bus and density and not b[6]&128 and not b[12]&64 else ""
    def time(i, fine):
        return b[i]*125 + int.from_bytes(b[fine:fine+1],"little",signed=True) if b[17]==0 else ""
    def timing(mtb,fine=None):
        if b[17]!=0 or not mtb:
            return ""
        return mtb*125+(int.from_bytes(b[fine:fine+1],"little",signed=True) if fine is not None else 0)
    cas = int.from_bytes(b[20:24],"little")
    base = 23 if cas>>31 else 7
    flags = [base+i for i in range(30) if cas&(1<<i)]
    d.tables.add("mrc/ddr4_timings",WHERE+" instance cas_latencies_json tras_ps trc_ps trfc1_ps trfc2_ps "
                 "trfc4_ps tfaw_ps trrd_s_ps trrd_l_ps tccd_l_ps twr_ps twtr_s_ps twtr_l_ps raw_hex",
                 *where,idx,json.dumps(flags),timing((b[27]&15)*256+b[28]),timing((b[27]>>4)*256+b[29],120),
                 *(timing(n) for n in struct.unpack_from("<3H",b,30)),timing((b[36]&15)*256+b[37]),
                 timing(b[38],119),timing(b[39],118),timing(b[40],117),timing((b[41]&15)*256+b[42]),
                 timing((b[43]&15)*256+b[44]),timing((b[43]>>4)*256+b[45]),b[17:46].hex())
    d.tables.add("mrc/ddr4_geometry",WHERE+" instance bank_address_bits bank_group_bits row_bits "
                 "column_bits package_code die_count_code signal_loading thermal_sensor_present "
                 "rank_mix tsod_byte_hex raw_card_hex module_block_hex",*where,idx,
                 2+((b[4]>>4)&3),b[4]>>6,12+((b[5]>>3)&7),9+(b[5]&7),b[6]>>7,(b[6]>>4)&7,
                 b[6]&3,bool(b[14]&128),bool(b[12]&64),hex(b[14]),hex(b[130]),b[128:256].hex())
    if len(b)>=384:
        d.tables.add("mrc/ddr4_extension",WHERE+" instance serial revision_hex manufacturer_specific_hex "
                     "available_user_bytes hpt_marker part_digits_candidate user_hex",*where,idx,b[325:329].hex().upper(),
                     hex(b[349]),b[352:381].hex(),len(b)-384,b[384:388]==b"HPT\0",
                     text(b[402:411]) if b[384:388]==b"HPT\0" and len(b)>=411 and b[402:411].isdigit() else "",
                     b[384:].hex())
    d.tables.add("spd_ddr4", WHERE+" instance revision module_type_code density_mbit ranks device_width "
                 "bus_width extension_code size_mib_est tck_min_ps tck_max_ps taa_min_ps trcd_min_ps trp_min_ps "
                 "cas_mask_hex module_mfr_hex location date_bcd_hex serial part dram_mfr_hex", *where,idx,
                 f"{b[1]>>4}.{b[1]&15}",b[3]&15,density or "",ranks,width or "",bus or "",(b[13]>>3)&3,size,
                 time(18,125),time(19,124),time(24,123),time(25,122),time(26,121),b[20:24][::-1].hex(),
                 b[320:322].hex(),b[322],b[323:325].hex(),b[325:329].hex().upper(),text(b[329:349]),b[350:352].hex())


def detail(d, key, idx, b, where):
    add = d.tables.add
    if key.startswith("05") or key in ("1301","1310","13f5","13f6","13f7","13f8","13f9","2001","3803","0402"):
        d.firmware_records[where[2]].append((key,idx,b,where))
    if key in ("1319","130d"):
        d.memory_chunks[key].append((idx,b,where))
    elif key == "1301":
        from ahs_pci import decode
        decode(d,b,idx,where)
    elif key == "130b":
        add("mrc_revision",WHERE+" version hex",*where,text(b),b.hex())
    elif key == "1302" and len(b)==18:
        add("rom_versions",WHERE+" byte0 date1 date2 byte17 raw_hex",*where,b[0],rom_date(b[1:9]),
            rom_date(b[9:17]),b[17],b.hex())
    elif key == "1305" and len(b)==128:
        add("cmos",WHERE+" rtc_candidate weekday_raw mode_24h mode_binary status_a status_b status_c "
            "status_d century_candidate_hex raw_hex", *where,cmos_time(b),b[6],bool(b[11]&2),
            bool(b[11]&4),*b[10:14],hex(b[50]),b.hex())
    elif key=="13f2" and len(b)==216:
        d.map_headers[where[2]].append((where,b))
    elif key=="13f3" and len(b)==40:
        typ,start,end,pages,attrs = struct.unpack("<5Q",b)
        d.map_nodes[where[2]].append((idx,typ,start,end,pages,attrs))
        add("uefi/nodes",WHERE+" instance type name start_hex end_hex pages size_bytes attributes_hex "
            "range_matches",*where,idx,typ,EFI_TYPES[typ] if typ < len(EFI_TYPES) else "",hex(start),
            hex(end),pages,pages*4096,hex(attrs),end-start+1==pages*4096)
    elif key=="0301" and len(b)>=352 and b[2]==12:
        spd(d,b,where,idx)
    elif key=="0302" and len(b) in (20,24):
        slots = d.dimm_ordinals.get(idx,set())
        slot = next(iter(slots)) if len(slots)==1 else ("","")
        add("microcontroller", WHERE+" instance handle_candidate slot_candidate bytes "+
            " ".join(f"u16_{i:02x}" for i in range(0,24,2)),*where,idx,*slot,len(b),
            *(hex(n) for n, in struct.iter_unpack("<H",b)),*([""]*((24-len(b))//2)))
        cap, cfg, hi, lo, crit, temp, maker, device = struct.unpack_from("<8H",b)
        if (maker,device) in TSOD_IDS:
            add("tsod", WHERE+" instance handle_candidate slot_candidate vendor model_candidate "
                "manufacturer_id device_revision capabilities config upper_c lower_c critical_c ambient_c "
                "temp_bit13 temp_bit14 temp_bit15 tail_hex", *where,idx,*slot,*TSOD_IDS[maker,device],
                hex(maker),hex(device),hex(cap),hex(cfg),tsod_c(hi),tsod_c(lo),tsod_c(crit),tsod_c(temp),
                (temp>>13)&1,(temp>>14)&1,temp>>15,b[16:].hex())
    elif key=="0d02":
        for pos in range(0,len(b),16):
            part = b[pos:pos+16]
            add("nvram",WHERE+" instance byte_offset hex ascii",*where,idx,pos,part.hex(),
                "".join(chr(c) if 32<=c<127 else "." for c in part))
    elif key=="0d03" and len(b)>=128 and b.startswith(b"CPER"):
        from ahs_firmware import engineering
        engineering(add,b,where)
        add("cper_headers",WHERE+" revision_hex signature_end_hex section_count severity valid_bits "
            "declared_length timestamp_hex platform_id partition_id creator_id notification_type record_id_hex "
            "flags persistence_hex reserved_hex payload_after_header", *where,b[4:6].hex(),b[6:10].hex(),
            *struct.unpack_from("<HIII",b,10),b[24:32].hex(),
            *(str(uuid.UUID(bytes_le=b[i:i+16])) for i in range(32,96,16)),b[96:104][::-1].hex(),
            int.from_bytes(b[104:108],"little"),b[108:116].hex(),b[116:128].hex(),len(b)-128)
    elif key=="0d04" and b"\0" in b:
        name, _, value = b.partition(b"\0")
        name = text(name)
        previous = d.ev[name][-1][2] if d.ev[name] else None
        printable = value.rstrip(b"\0")
        add("ev_values",WHERE+" name occurrence status bytes value_hex unsigned_le_candidate "
            "ascii_candidate", *where,name,len(d.ev[name])+1,
            "initial" if previous is None else "same" if value==previous else "change",len(value),value.hex(),
            int.from_bytes(value,"little") if len(value) in (1,2,4,8) else "",
            printable.decode("ascii") if all(32<=x<=126 for x in printable) else "")
    elif key.startswith("05") and len(b)>=4 and 4<=b[1]<=len(b):
        add("smbios_records",WHERE+" instance type handle formatted_size formatted_hex strings_json",
            *where,idx,b[0],int.from_bytes(b[2:4],"little"),b[1],b[:b[1]].hex(),
            json.dumps([text(s) for s in b[b[1]:].rstrip(b"\0").split(b"\0")],ensure_ascii=False))


def log_record(d, key, idx, field, b, where):
    """One line per frame, in source order. The unabridged payload is in records.csv."""
    label = d.schema.label(key)
    fmt, value = "raw", ""
    if key in ("0105","0106","0e01","0e05","0e06","1102","1103","1104","130b","1313",
               "1316","1502","1503","1b02","2006","3302"):
        fmt, value = "text", text(b)
    elif key == "0d09" and len(b)>=26 and 26+b[25]<=len(b):
        fmt, value = "text", text(b[26:26+b[25]])
    elif key=="0d04" and b"\0" in b:
        name,_,raw = b.partition(b"\0")
        fmt, value = "variable", f"{text(name)}={raw.hex()}"
        if OPTION.fullmatch(text(name)) and (entry:=option(raw)):
            fmt = "efi_load_option"
            value = f"{text(name)}: {entry[0]} | {entry[1]} | {entry[8]} | {raw.hex()}"
        elif name==b"CQHBOOTORDER" and raw and len(raw)%2==0:
            fmt,value = "boot_order","CQHBOOTORDER: "+", ".join(f"{n:04X}" for n, in struct.iter_unpack("<H",raw))
    elif key in ("0c04","0c06","0c07") and len(b)>=2:
        eid = int.from_bytes(b[:2],"little")
        label = f"{label}: {d.unique.get(eid,(None,''))[1]} [{eid}]"
    elif key=="0303" and len(b)==18:
        handle,ts,raw,current,lo,hi,x,y = struct.unpack("<HI6H",b)
        fmt, value = "dimm", f"handle={handle} unix={ts} raw={raw} current={current} min={lo} max={hi} word14={x} word16={y}"
    elif key=="1301" and len(b)>=68:
        fmt, value = "pci", f"{b[1]:02x}:{b[0]>>3:02x}.{b[0]&7} {b[4:6][::-1].hex()}:{b[6:8][::-1].hex()}"
    elif key in ("2201","2204") and not len(b)%2:
        fmt = "u16_array"
        value = f"count={len(b)//2}; nonzero: "+", ".join(f"{i}={v}" for i,(v,) in enumerate(struct.iter_unpack("<H",b)) if v)
    elif key=="1305" and len(b)==128:
        fmt, value = "cmos", f"RTC candidate={cmos_time(b)}; status A-D={b[10:14].hex()}"
    elif key=="1302" and len(b)==18:
        fmt, value = "rom", f"{rom_date(b[1:9])} / {rom_date(b[9:17])}"
    elif key=="13f2" and len(b)==216:
        nodes,mb,pages,size = struct.unpack_from("<4Q", b)
        fmt, value = "uefi", f"nodes={nodes} total_mb={mb} pages={pages} bytes={size} tail={b[208:].hex()}"
    elif key=="0301" and len(b)>=352 and b[2]==12:
        fmt, value = "spd", f"DDR4 {text(b[329:349])} serial={b[325:329].hex().upper()}"
    elif key=="0302" and len(b) in (20,24):
        maker, device = struct.unpack_from("<HH",b,12)
        if (maker, device) in TSOD_IDS:
            fmt = "tsod"
            value = f"{TSOD_IDS[maker,device][0]} temperature={tsod_c(int.from_bytes(b[10:12],'little'))} C; tail={b[16:].hex()}"
        else:
            fmt, value = "u16_array", " ".join(f"{v:04x}" for v, in struct.iter_unpack("<H",b))
    elif key=="0d03" and len(b)>=128 and b.startswith(b"CPER"):
        fmt, value = "cper", f"revision={b[4:6].hex()} sections={int.from_bytes(b[10:12],'little')} timestamp={b[24:32].hex()}"
    elif key=="0402" and b.startswith(b"$WHE"):
        fmt, value = "whea_marker", f"$WHE; body={b[4:].hex()}"
    elif key=="0d02" and len(b)==512:
        fmt, value = "nvram_page", f"page={idx}; nonzero={sum(bool(x) for x in b)}; hex={b.hex()}"
    elif key=="2501" and len(b)%8==0:
        fmt, value = "post", "; ".join(f"{ts}:{code:08x}" for code,ts in struct.iter_unpack("<II",b))
    elif key in ("1319","130d"):
        fmt, value = "chunk", f"instance={idx}"
    elif key.startswith("05") and len(b)>=4 and 4<=b[1]<=len(b):
        fmt, value = "smbios", f"type={b[0]} handle={int.from_bytes(b[2:4],'little')} "+b[b[1]:].rstrip(b"\0").replace(b"\0",b" | ").decode("utf-8","replace")
    elif key.startswith("0c") and len(b)>=32:
        fmt, value = "platdef", f"id={int.from_bytes(b[2:4],'little')} {text(b[16:32])}"
    elif key in ("0102","0103","0104","0108","0112","0e03","0e04","0e07","0e08","0e09","0e0a") and len(b)<=8:
        fmt, value = "integer", int.from_bytes(b,"little")
    if fmt=="raw" and key in d.schema.layouts:
        cols, layout, size = d.schema.layouts[key]
        if field is not None:
            spec = d.schema.fields[key].get(field)
            if spec and len(b)==spec[2]:
                fmt, value = "delta", f"{spec[0]}={scalar(b,spec[1])}"
        elif len(b)==size or (key.startswith("31") and 0<len(b)-size<=3 and not any(b[size:])):
            fmt = "schema"
            value = "; ".join(f"{col[3:]}={scalar(b[lo:hi],kind)}" for col,(lo,hi,kind) in zip(cols,layout))
    if fmt=="raw":
        value = b[:48].hex()+("..." if len(b)>48 else "")
    d.log_kinds[key,fmt] += 1
    d.log_writer.writerow((*where,key,idx,field,safe(label),len(b),fmt,safe(value),detail_table(key,fmt)+".csv"))
