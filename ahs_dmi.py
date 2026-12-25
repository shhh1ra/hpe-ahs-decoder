"""SMBIOS 2.x/3.x fields and HPE extensions. Offsets include the four-byte header."""
from __future__ import annotations

import datetime as dt
import struct
from collections import defaultdict

from ahs_boot import TYPES, LOCATIONS, guid
from ahs_schema import text


WHERE = "utc_estimated tick section offset"
LOC = WHERE+" type handle"

# Sequential fields from +4. S = string index, H = handle, Xn = n raw bytes.
# Preserve any unrecognized suffix, including incomplete fields.
LAYOUT = {
    0:"vendor:S version:S segment:2 date:S rom_size_code:1 features:X8 extensions:X2 bios_major:1 bios_minor:1 ec_major:1 ec_minor:1 extended_rom:2",
    1:"manufacturer:S product:S version:S serial:S uuid:X16 wakeup:1 sku:S family:S",
    2:"manufacturer:S product:S version:S serial:S asset:S features:1 location:S chassis:H board_type:1 contained_count:1",
    3:"manufacturer:S chassis_type:1 version:S serial:S asset:S boot_state:1 supply_state:1 thermal_state:1 security:1 oem:X4 height_u:1 power_cords:1 elements:1 element_size:1",
    4:"socket:S processor_type:1 family:1 manufacturer:S cpuid:4 feature_flags:X4 model:S voltage_code:1 clock_mhz:2 max_mhz:2 current_mhz:2 status:1 upgrade:1 l1:H l2:H l3:H serial:S asset:S part:S cores:1 enabled:1 threads:1 characteristics:2 family2:2 cores2:2 enabled2:2 threads2:2",
    7:"socket:S configuration:2 max_size:2 installed_size:2 supported_sram:2 current_sram:2 speed_ns:1 ecc:1 kind:1 associativity:1 max_size2:4 installed_size2:4",
    9:"slot:S slot_type:1 width:1 usage:1 length:1 slot_id:2 characteristics:1 characteristics2:1 segment:2 bus:1 devfn:1",
    11:"count:1",
    16:"location:1 use:1 ecc:1 max_kib:4 error:H devices:2 extended_max_bytes:8",
    17:"array:H error:H total_bits:2 data_bits:2 size_code:2 form:1 device_set:1 slot:S bank:S memory_type:1 detail:2 rated_speed:2 manufacturer:S serial:S asset:S part:S attributes:1 extended_size:4 configured_speed:2 min_mv:2 max_mv:2 configured_mv:2",
    32:"reserved:X6 boot_status:1",
    38:"interface:1 spec_revision:X1 i2c_slave:1 nvram_address:1 base:8 modifier:1 interrupt:1",
    39:"group:1 location:S name:S manufacturer:S serial:S asset:S model:S revision:S max_w_code:2 flags:2 voltage:H cooling:H current:H",
    41:"name:S device_type:1 instance:1 segment:2 bus:1 devfn:1",
    194:"super_io:1",
    197:"cpu:H apic:1 flags:1 slot:1 socket:1 max_w:2 x2apic:4 processor_id:8 interconnect_mt_s:2 qdf:X6",
    202:"dimm_candidate:H byte6:1 slot_candidate:1 processor_candidate:1 ordinal_candidate:1",
    203:"device:H smbus:H vendor_id:2 device_id:2 subvendor:2 subsystem:2 class_code:1 subclass:1 parent:H flags:2 dev_type:1 location:1 instance:1 subinstance:1 bay:1 enclosure:1 path:S identifier:S name:S display_location:S slot_handle_raw:2 part:S serial:S segment:2 bus:1 devfn:1",
    211:"cpu_candidate:H byte6:1",
    216:"component_id:2 name:S version:S format:1 data:X12 flash_id:2",
    219:"power_flags:4 omega_flags:4 reserved:X4 misc_flags:4",
    224:"status:1 extended:1 module_type:1 attributes:1 firmware:H chip_id:2",
    226:"uuid_candidate:X16 serial_candidate:S",
    227:"cpu_candidate:H dimm_candidate:H segment_candidate:1 spd_addr_candidate:1 byte10:1 byte11:1 unknown12:X4 channel_candidate:1",
    228:"segment_candidate:1 method_candidate:1 data:X8",
    230:"supply:H manufacturer:S revision:S access:1 bus_segment:1 address:1",
    232:"dimm_candidate:H flags_candidate:4 min_mv_candidate:2 max_mv_candidate:2",
    233:"segment:2 bus:1 devfn:1 mac:X6 padding:X26 port:1 path:S",
    234:"smbus_candidate:H address_candidate:1",
    236:"fru_address:1 box:2 nvram_id:2 sas_wwid:X8 bays:1 a0_bays:1 a2_bays:1 name:S",
    237:"dimm:H manufacturer:S part:S serial:S date_bcd:X2",
    240:"device:H package_version:4 version:S image_bytes:8 defined:8 enabled:8 lowest_supported:4",
}


def u(b):
    return int.from_bytes(b,"little")


def bdf(bus, devfn):
    return f"{bus:02x}:{devfn>>3:02x}.{devfn&7}"


def fields(b, strings):
    pos = 4
    for spec in LAYOUT.get(b[0],"").split():
        name,kind = spec.split(":")
        n = 1 if kind=="S" else 2 if kind=="H" else int(kind.lstrip("X"))
        raw = b[pos:pos+n]
        if len(raw)<n:
            break
        value = raw.hex() if kind.startswith("X") else u(raw)
        if kind=="S":
            value = strings[value-1] if 1<=value<=len(strings) else ""
        yield pos,name,kind,raw,value
        pos += n
    if pos<len(b):
        yield pos,"unmapped","raw",b[pos:],b[pos:].hex()


def version(fmt, p):
    a,b = p[:2]
    if fmt==1:
        return f"0x{b&127:02X}"+(f" B.0x{a&127:02X}" if a&128 else "")
    if fmt in (2,4):
        return f"{a>>4}.{a&15}"+(f".{b&127}" if fmt==4 else "")
    if fmt==3:
        return ""
    if fmt==6:
        return f"{b}.{a}"
    if fmt==7:
        return f"v{a}.{b:02d} ({p[2]:02d}/{p[3]:02d}/{u(p[4:6])})"
    if fmt==12:
        return ".".join(map(str,struct.unpack_from("<4H",p)))
    if fmt==14:
        return ".".join(map(str,p[:4]))
    return ""


def decode_section(d, sec, records):
    add = d.tables.add
    handles = defaultdict(list)
    paths = defaultdict(set)
    addresses = defaultdict(set)
    pci = defaultdict(set)
    ppin = defaultdict(list)
    for key,idx,b,w in records:
        if key.startswith("05") and len(b)>=4 and 4<=b[1]<=len(b):
            strings = [text(x) for x in b[b[1]:].rstrip(b"\0").split(b"\0")]
            handles[u(b[2:4])].append((b[:b[1]],strings,w))
        elif key=="1301" and len(b)>=68:
            pci[bdf(b[1],b[0])].add((u(b[4:6]),u(b[6:8]),u(b[48:50]),u(b[50:52])))
        elif key=="1310" and len(b)==13:
            ppin[u(b[5:])].append((b[0],u(b[1:5]),w[3]))
    def target(h):
        rows = handles.get(h,[])
        return rows[0] if h not in (65534,65535) and len(rows)==1 else (b"",[],None)
    for handle,items in handles.items():
        for b,strings,w in items:
            t = b[0]
            loc = (*w,t,handle)
            f = {}
            for pos,name,kind,raw,value in fields(b,strings):
                f[name] = value
                add("dmi/fields",LOC+" field_offset field kind value raw_hex",*loc,pos,name,kind,value,raw.hex())
                if kind=="H":
                    dest,labels,where = target(value)
                    status = ("sentinel" if value in (65534,65535) else "linked" if dest else
                              "ambiguous" if handles.get(value) else "missing")
                    add("dmi/links",LOC+" field target_handle status target_type target_offset first_string",
                        *loc,name,value,status,dest[0] if dest else "",where[3] if where else "",labels[0] if labels else "")
            if t==11:
                for i,s in enumerate(strings,1):
                    add("dmi/oem_strings",LOC+" index value",*loc,i,s)
            if t in (1,226) and len(b)>=20+(4 if t==1 else 0):
                p = 8 if t==1 else 4
                add("dmi/identifiers",LOC+" uuid_le_candidate uuid_hex serial",*loc,guid(b[p:p+16]),
                    b[p:p+16].hex(),f.get("serial",f.get("serial_candidate","")))
            if t==4 and len(b)>=26:
                cpuid = f["cpuid"]
                family = (cpuid>>8)&15
                model = (cpuid>>4)&15
                add("dmi/cpu",LOC+" socket model cpuid_hex family_x86_candidate model_x86_candidate "
                    "stepping populated status voltage_v clock_mhz max_mhz current_mhz cores enabled threads",
                    *loc,f["socket"],f["model"],hex(cpuid),family+((cpuid>>20)&255 if family==15 else 0),
                    model+((cpuid>>12)&240 if family in (6,15) else 0),cpuid&15,bool(b[24]&64),b[24]&7,
                    (b[17]&127)/10 if b[17]&128 else "",f["clock_mhz"],f["max_mhz"],f["current_mhz"],
                    *(f.get(k+"2","") if f.get(k)==255 else f.get(k,"") for k in ("cores","enabled","threads")))
            elif t==7 and len(b)>=11:
                cfg = f["configuration"]
                def kib(k):
                    val = f[k]
                    if val==65535:
                        if k+"2" not in f:
                            return ""
                        val = f[k+"2"]
                        return (val&0x7fffffff)*(64 if val>>31 else 1)
                    return (val&32767)*(64 if val>>15 else 1)
                add("dmi/cache",LOC+" label level socketed location enabled mode max_kib installed_kib "
                    "ecc kind associativity",*loc,f["socket"],1+(cfg&7),bool(cfg&8),(cfg>>5)&3,
                    bool(cfg&128),(cfg>>8)&3,kib("max_size"),kib("installed_size"),
                    *(f.get(k,"") for k in ("ecc","kind","associativity")))
            elif t==194 and len(b)>=5:
                add("dmi/super_io",LOC+" serial_a serial_b parallel floppy virtual_serial",*loc,
                    *(bool(b[4]&(1<<i)) for i in range(5)))
            elif t==197 and len(b)>=24:
                matches = ppin.get(f["processor_id"],[])
                cpu = target(f["cpu"])[0]
                node,family,off = matches[0] if len(matches)==1 else ("","","")
                add("dmi/processor_ids",LOC+" cpu apic bsp x2apic_valid thermal_margin socket max_w "
                    "id_hex ppin_matches node source_1310_offset cpuid_matches",*loc,f["cpu"],b[6],
                    bool(b[7]&1),bool(b[7]&2),bool(b[7]&4),b[9],f["max_w"],b[16:24][::-1].hex(),
                    len(matches),node,off,u(cpu[8:12])==family if len(cpu)>=12 and cpu[0]==4 and off!="" else "")
            elif t==199:
                for pos in range(4,len(b)-11,12):
                    rev,date,cpuid = struct.unpack_from("<III",b,pos)
                    stamp = f"{date&65535:04x}-{date>>24:02x}-{date>>16&255:02x}"
                    try:
                        dt.date.fromisoformat(stamp)
                    except ValueError:
                        stamp = ""
                    add("dmi/microcode",LOC+" field_offset revision_hex date cpuid_hex",*loc,pos,hex(rev),stamp,hex(cpuid))
            elif t==203 and len(b)>=32:
                device = target(f["device"])[0]
                off = {9:13,41:7}.get(device[0]) if device else None
                addr = bdf(*device[off+2:off+4]) if off and len(device)>=off+4 else ""
                ids = struct.unpack_from("<4H",b,8)
                if f["path"]:
                    paths[f["path"].casefold()].add((handle,f["identifier"],addr))
                if addr:
                    addresses[addr].add((handle,f["identifier"]))
                add("dmi/devices",LOC+" device_handle smbus_handle bdf vendor device subvendor subsystem "
                    "pci_ids_match device_type location instance subinstance identifier name display_location path",
                    *loc,f["device"],f["smbus"],addr,*(f"{v:04x}" for v in ids),
                    ids in pci[addr] if addr and ids[0]!=65535 and pci.get(addr) else "",
                    TYPES.get(b[22],b[22]),LOCATIONS.get(b[23],b[23]),b[24],b[25],
                    f["identifier"],f["name"],f["display_location"],f["path"])
            elif t==216 and len(b)>=23:
                rendered = version(b[8],b[9:21])
                add("dmi/firmware",LOC+" component_id name format version_string decoded_version same "
                    "version_hex flash_id",*loc,f["component_id"],f["name"],b[8],f["version"],rendered,
                    rendered==f["version"] if rendered and f["version"] else "",f["data"],f["flash_id"])
            elif t==227 and len(b)>=17:
                dimm = target(f["dimm_candidate"])[0]
                add("dmi/dimm_bus",LOC+" cpu_candidate dimm_candidate segment_candidate address7_candidate "
                    "channel_candidate type17_size_code",*loc,f["cpu_candidate"],f["dimm_candidate"],
                    b[8],hex(b[9]>>1),b[16],u(dimm[12:14]) if len(dimm)>=14 and dimm[0]==17 else "")
            elif t==229:
                for pos in range(4,len(b)-15,16):
                    sig,addr,size = struct.unpack_from("<4sQI",b,pos)
                    hits = [(i,typ) for i,typ,start,end,*_ in d.map_nodes.get(sec,())
                            if size and start<=addr and addr+size-1<=end]
                    i,typ = hits[0] if len(hits)==1 else ("","")
                    add("dmi/regions",LOC+" field_offset signature start_hex bytes end_hex uefi_node uefi_type "
                        "raw_hex",*loc,pos,text(sig),hex(addr),size,hex(addr+size-1) if size else "",i,typ,b[pos:pos+16].hex())
            elif t==230 and len(b)>=11:
                add("dmi/psu",LOC+" supply manufacturer revision access bus_segment address7",*loc,
                    f["supply"],f["manufacturer"],f["revision"],{1:"IPMI I2C",2:"iLO",3:"Chassis manager"}.get(b[8],b[8]),
                    b[9],hex(b[10]>>1) if b[10]!=255 else "")
            elif t==240 and len(b)>=39:
                for i,attribute in enumerate(("updatable","reset_required","authentication_required","in_use","uefi_image")):
                    add("dmi/image_flags",LOC+" device version attribute defined enabled_raw",*loc,
                        f["device"],f["version"],attribute,bool(f["defined"]&(1<<i)),bool(f["enabled"]&(1<<i)))
    for handle,items in handles.items():
        for b,strings,w in items:
            if b[0]==233 and len(b)>=14:
                addr = bdf(b[6],b[7])
                hits = addresses.get(addr,())
                add("dmi/nics",LOC+" segment bdf port mac device_handle identifier",*w,b[0],handle,
                    u(b[4:6]),addr,b[40] if len(b)>40 else "",b[8:14].hex(":"),
                    *(next(iter(hits)) if len(hits)==1 else ("","")))
    return paths,addresses,target
