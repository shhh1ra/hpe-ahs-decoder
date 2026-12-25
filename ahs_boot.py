"""HPE EV wrappers, EFI_LOAD_OPTION and binary EFI device paths."""
from __future__ import annotations

import ipaddress
import json
import re
import struct
import uuid
from collections import defaultdict
from functools import lru_cache


WHERE = "utc_estimated tick section offset"
OPTION = re.compile(r"CQSBOOT([0-9A-Fa-f]{4})")
TYPES = {3:"Flexible LOM",4:"Embedded LOM",5:"Slot NIC",6:"Storage controller",
         7:"Smart Array",8:"USB disk",9:"PCI",10:"RAM disk",11:"Firmware volume",
         12:"UEFI shell",13:"Generic USB",14:"Dynamic Smart Array",15:"File",16:"NVMe",17:"NVDIMM"}
LOCATIONS = {1:"Embedded",2:"Virtual media",3:"Front USB",4:"Rear USB",5:"Internal USB",
             6:"Internal SD",7:"Internal virtual USB",8:"Embedded SATA",9:"Embedded Smart Array",
             10:"PCI slot",11:"RAM",12:"USB",14:"URL",15:"NVMe bay"}


def guid(b):
    return str(uuid.UUID(bytes_le=b))


def node(t, s, p):
    key = t, s
    if key == (1,1) and len(p)==2:
        return "Pci", dict(device=p[1],function=p[0])
    if key == (2,1) and len(p)==8:
        hid, uid = struct.unpack("<II",p)
        return ("PciRoot" if hid in (0x0a0341d0,0x0a0841d0) else "Acpi"), dict(hid=hex(hid),uid=uid)
    if key == (3,11) and len(p)==33:
        return "MAC", dict(address=p[:6].hex(":") if p[32] in (0,1) else p[:32].hex(),if_type=p[32])
    if key in ((3,12),(3,13)):
        n = 4 if s==12 else 16
        if (n==4 and len(p) in (15,23)) or (n==16 and len(p)==56):
            local, remote, proto, mode = struct.unpack_from("<HHHB",p,2*n)
            addr = lambda raw: str(ipaddress.ip_address(raw))
            fields = dict(local=addr(p[:n]),remote=addr(p[n:2*n]),local_port=local,remote_port=remote,
                          protocol=proto)
            if n==4:
                fields.update(static=mode)
                if len(p)==23:
                    fields.update(gateway=addr(p[15:19]),mask=addr(p[19:]))
            else:
                fields.update(origin=mode,prefix_length=p[39],gateway=addr(p[40:]))
            return ("IPv4" if n==4 else "IPv6"), fields
    if key == (3,15) and len(p)==7:
        v,d,c,sc,pr = struct.unpack("<HHBBB",p)
        return "UsbClass", dict(vendor=hex(v),product=hex(d),class_code=c,subclass=sc,protocol=pr)
    if key == (3,18) and len(p)==6:
        port, multi, lun = struct.unpack("<3H",p)
        return "Sata", dict(port=port,port_multiplier=multi,lun=lun)
    if key == (4,1) and len(p)==38:
        number, start, size, sig, fmt, typ = struct.unpack("<IQQ16sBB",p)
        return "HD", dict(partition=number,start_lba=start,size_lba=size,format=fmt,
                          signature_type=typ,signature=guid(sig) if typ==2 else sig.hex())
    if key == (4,4) and len(p)%2==0 and p.endswith(b"\0\0"):
        return "File", dict(path=p[:-2].decode("utf-16le","replace"))
    if t==4 and s in (6,7) and len(p)==16:
        return ("FvFile" if s==6 else "Fv"), dict(guid=guid(p))
    if t==127 and not p and s in (1,255):
        return ("EndInstance" if s==1 else "End"), {}
    return "Unknown", {}


def path_nodes(data):
    nodes = []
    pos = 0
    while pos+4<=len(data):
        t,s,n = struct.unpack_from("<BBH",data,pos)
        if n<4 or pos+n>len(data):
            return nodes,"invalid_node_length"
        raw = data[pos:pos+n]
        kind, fields = node(t,s,raw[4:])
        nodes.append((pos,t,s,raw,kind,fields))
        pos += n
        if kind=="End":
            return nodes,"complete" if pos==len(data) else "bytes_after_end"
    return nodes,"missing_end"


@lru_cache(64)
def option(b):
    if len(b)<18 or b[:4]!=b"\x01\0\x0a\0":
        return None
    n = int.from_bytes(b[14:16],"little")
    start = 18+n
    raw_name = b[16:start-2].rstrip(b"\0")
    if not raw_name or start+6>len(b) or b[start-3]!=0 or not all(32<=v<127 for v in raw_name):
        return None
    name = raw_name.decode("ascii")
    size, attr, plen = struct.unpack_from("<HIH",b,start-2)
    limit = min(len(b),start+size)
    end = next((i for i in range(start+6,limit-1,2) if b[i:i+2]==b"\0\0"),None)
    if end is None:
        return None
    description = b[start+6:end].decode("utf-16le","replace")
    pos = end+2
    nodes, status = path_nodes(b[pos:min(pos+plen,limit)])
    if start+size>len(b) or pos+plen>limit:
        status = "partial"
    elif start+size<len(b):
        status = "wrapper_tail"
    return name,description,start,size,attr,pos,plen,nodes,status,b[pos+plen:limit],b[limit:]


def pci_path(nodes):
    parts = []
    for _,_,_,_,kind,fields in nodes:
        if not parts and kind=="PciRoot":
            parts.append(f"PciRoot(0x{fields['uid']:X})")
        elif parts and kind=="Pci":
            parts.append(f"Pci(0x{fields['device']:X},0x{fields['function']:X})")
        else:
            break
    return "/".join(parts) if len(parts)>1 else ""


def export(d):
    add = d.tables.add
    opts = defaultdict(list)
    for name, entries in d.ev.items():
        match = OPTION.fullmatch(name)
        for occurrence,(tick,at,b,sec,pos) in enumerate(entries,1):
            where = at,tick,sec,pos
            if match:
                number = int(match[1],16)
                parsed = option(b)
                if not parsed:
                    add("boot/unparsed",WHERE+" variable bytes value_hex",*where,name,len(b),b.hex())
                    continue
                label,desc,start,size,attr,base,plen,nodes,status,extra,tail = parsed
                opts[number].append((label,desc,status,b))
                path = pci_path(nodes)
                if path and status=="complete":
                    macs = [x[-1]["address"] for x in nodes if x[4]=="MAC"]
                    hits = d.boot_devices.get(path.casefold(),())
                    handle,ident,addr,mac = next(iter(hits)) if len(hits)==1 else ("","","","")
                    add("boot/devices",WHERE+" variable identifier pci_path inventory_variants "
                        "type203_handle smbios_identifier bdf mac_in_path mac_in_inventory mac_matches",
                        *where,name,label,path,len(hits),handle,ident,addr,
                        macs[0] if len(macs)==1 else "",mac,mac==macs[0] if len(macs)==1 and mac else "")
                add("boot/options",WHERE+" variable occurrence number identifier description header_hex "
                    "type_candidate location_candidate instance_candidate subinstance_candidate "
                    "load_offset declared available attributes_hex active force_reconnect hidden category_hex "
                    "path_offset path_bytes node_count node_types status optional_hex optional_guid_candidate tail_hex",
                    *where,name,occurrence,number,label,desc,b[:16].hex(),TYPES.get(b[4],""),
                    LOCATIONS.get(b[5],""),b[6],b[7],start,size,len(b)-start,hex(attr),bool(attr&1),
                    bool(attr&2),bool(attr&8),hex(attr&0x1f00),base,plen,len(nodes),
                    "/".join(x[4] for x in nodes),status,extra.hex(),guid(extra) if len(extra)==16 else "",tail.hex())
                for i,(off,t,s,raw,kind,fields) in enumerate(nodes):
                    add("boot/nodes",WHERE+" variable number node value_offset path_offset type subtype "
                        "kind bytes fields_json raw_hex",*where,name,number,i,base+off,off,t,s,kind,len(raw),
                        json.dumps(fields,ensure_ascii=False),raw.hex())
            elif name=="CQHORD" and len(b)%8==0:
                for i,(vendor,sub,segment,bus,devfn,flags) in enumerate(struct.iter_unpack(">HH4B",b)):
                    address = f"{bus:02x}:{devfn>>3:02x}.{devfn&7}"
                    hits = [v for v in d.pci if v[0]==address and v[-2:]==(f"{vendor:04x}",f"{sub:04x}")]
                    add("boot/legacy_pci",WHERE+" entry subvendor_candidate subsystem_candidate segment_raw "
                        "bdf_candidate flags_hex pci_matches raw_hex",*where,i,f"{vendor:04x}",f"{sub:04x}",
                        segment,address,hex(flags),len(hits),b[i*8:i*8+8].hex())
            elif name in ("CQHIPL","CQHLDB","CQHNIC","CQHSNIC","CQHUDB","CQHDPS","CQHATA",
                          "CQHDVSPL","CQHSDISK","CQHICRU","CQSBKT","CQHSANITIZE"):
                add("boot/arrays",WHERE+" variable bytes u8_json u16_le_candidate_json",*where,name,len(b),
                    json.dumps(list(b)),json.dumps([v for v, in struct.iter_unpack("<H",b)]) if len(b)%2==0 else "")
    # A stable value can be linked even if successive EV dumps cross log boundaries.
    stable = {}
    for number,rows in opts.items():
        if len(set(rows))==1 and len(rows)==len(d.ev.get(f"CQSBOOT{number:04X}",())):
            stable[number] = rows[0][:3]
    for occurrence,(tick,at,b,sec,pos) in enumerate(d.ev.get("CQHBOOTORDER",()),1):
        for i,(number,) in enumerate(struct.iter_unpack("<H",b[:len(b)//2*2]),1):
            label,desc,status = stable.get(number,("","","unresolved"))
            add("boot/order",WHERE+" occurrence position number variable identifier description option_status "
                "odd_tail_hex",at,tick,sec,pos,occurrence,i,number,f"CQSBOOT{number:04X}",label,desc,status,
                b[-1:].hex() if len(b)%2 else "")
