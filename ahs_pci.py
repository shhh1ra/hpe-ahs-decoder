"""Decode the captured prefix of PCI configuration space. Never probe a device."""
from __future__ import annotations

import struct


CAP = {1:"PM", 2:"AGP", 3:"VPD", 4:"Slot ID", 5:"MSI", 6:"CompactPCI Hot Swap",
       7:"PCI-X", 8:"HyperTransport", 9:"Vendor", 10:"Debug", 11:"CompactPCI Central",
       12:"Hot Plug", 13:"Bridge Subsystem ID", 14:"AGP 8x", 15:"Secure Device",
       16:"PCI Express", 17:"MSI-X", 18:"SATA", 19:"Advanced Features"}
EXT = {1:"AER", 2:"Virtual Channel", 3:"Device Serial Number", 4:"Power Budgeting",
       5:"Root Complex Link", 6:"Root Complex Internal Link", 7:"Root Complex Event Collector",
       8:"MFVC", 9:"VC", 10:"RCRB", 11:"Vendor", 13:"ACS", 14:"ARI", 15:"ATS",
       16:"SR-IOV", 17:"MR-IOV", 18:"Multicast", 19:"PRI", 21:"Resizable BAR",
       22:"Dynamic Power Allocation", 23:"TPH", 24:"LTR", 25:"Secondary PCIe",
       26:"PMUX", 27:"PASID", 29:"DPC", 30:"L1 PM Substates", 31:"PTM", 35:"DVSEC"}
WHERE = "utc_estimated tick section offset instance bdf"


def walk(cfg, ptr, extended=False):
    """Return all validated nodes and the reason traversal stopped."""
    seen, nodes = set(), []
    low, high, width = (256, min(4096, len(cfg)), 4) if extended else (64, min(256, len(cfg)), 2)
    while ptr:
        if ptr in seen:
            return nodes, "cycle"
        if ptr < low or ptr & 3:
            return nodes, "invalid_pointer"
        if ptr+width > high:
            return nodes, "outside_capture"
        seen.add(ptr)
        if extended:
            header, = struct.unpack_from("<I", cfg, ptr)
            if header in (0, 0xffffffff):
                return nodes, "empty_header"
            code, version, nxt = header & 65535, (header >> 16) & 15, header >> 20
        else:
            code, nxt = cfg[ptr:ptr+2]
            version = ""
        nodes.append((ptr, code, version, nxt))
        ptr = nxt
    return nodes, "end"


def bars(cfg, count):
    i = 0
    while i < count:
        value, = struct.unpack_from("<I", cfg, 16+4*i)
        if value in (0, 0xffffffff):
            i += 1
            continue
        io = value & 1
        kind = "IO" if io else ("mem32","mem_below_1M","mem64","reserved")[(value>>1)&3]
        size = 8 if kind == "mem64" and i+1 < count else 4
        raw = int.from_bytes(cfg[16+4*i:16+4*i+size], "little")
        address = raw & (~3 if io else ~15)
        if kind == "reserved" or (kind == "mem64" and size < 8):
            address = None
        yield i, kind, "" if io else bool(value & 8), hex(raw), hex(address) if address is not None else ""
        i += size//4


def decode(d, b, instance, where):
    if len(b) < 68:
        return
    cfg = b[4:]
    vendor, device, command, status = struct.unpack_from("<4H", cfg)
    bdf = f"{b[1]:02x}:{b[0]>>3:02x}.{b[0]&7}"
    typ = cfg[14] & 127
    ident = (bdf, f"{vendor:04x}", f"{device:04x}", cfg[9:12][::-1].hex(), cfg[8],
             cfg[44:46][::-1].hex() if typ == 0 else "", cfg[46:48][::-1].hex() if typ == 0 else "")
    d.pci[ident] += 1
    add = d.tables.add
    loc = (*where, instance, bdf)
    ptr = cfg[52] if typ in (0, 1) and status & 16 else 0
    normal, stop = walk(cfg, ptr)
    extended, ext_stop = walk(cfg, 256, True) if len(cfg) >= 260 else ([], "not_captured")
    add("pci/registers",WHERE+" nonzero_dwords_json",*loc,
        "{"+",".join(f'"0x{i:03x}":"0x{v:08x}"' for i in range(0,len(cfg)-3,4)
                     if (v := int.from_bytes(cfg[i:i+4],"little")))+"}")
    add("pci/config", WHERE+" prefix_hex cfg_bytes vendor device class_hex revision subvendor subsystem "
        "command_hex status_hex io_enable memory_enable bus_master header_type multifunction irq_line irq_pin "
        "primary_bus secondary_bus subordinate_bus caps caps_stop ext_caps ext_stop", *loc, b[:4].hex(),
        len(cfg), *ident[1:], hex(command), hex(status), command&1, (command>>1)&1, (command>>2)&1,
        typ, cfg[14]>>7, cfg[60], cfg[61], *(cfg[24:27] if typ == 1 else ("","","")),
        len(normal), stop, len(extended), ext_stop)
    for row in bars(cfg, {0:6, 1:2}.get(typ,0)):
        add("pci/bars", WHERE+" bar kind prefetchable raw_hex base_hex", *loc, *row)
    for is_ext, nodes in ((False, normal), (True, extended)):
        for pos, code, version, nxt in nodes:
            name = (EXT if is_ext else CAP).get(code, "")
            start = (*loc, hex(pos))
            add("pci/capabilities", WHERE+" cfg_offset_hex extended id_hex name version next_hex header_hex",
                *start, is_ext, hex(code), name, version, hex(nxt), cfg[pos:pos+(4 if is_ext else 2)].hex())
            limit = min(len(cfg), 4096 if is_ext else 256, nxt if nxt > pos else 4096)
            available = limit-pos
            if not is_ext and code == 16 and available >= 12:
                flags, dev, ctl, stat = struct.unpack_from("<HIHH", cfg, pos+2)
                port = (flags>>4)&15
                link = [""]*5
                if port not in (9,10) and available >= 20:
                    cap, _, ls = struct.unpack_from("<IHH", cfg, pos+12)
                    link = [cap&15, (cap>>4)&63, ls&15, (ls>>4)&63, hex(ls)]
                add("pci/pcie", WHERE+" cfg_offset_hex version port_type device_cap_hex device_control_hex "
                    "device_status_hex max_speed_code max_width speed_code width link_status_hex",
                    *start, flags&15, port, hex(dev), hex(ctl), hex(stat), *link)
            elif not is_ext and code in (5,17) and available >= 4:
                ctrl, = struct.unpack_from("<H", cfg, pos+2)
                add("pci/interrupts", WHERE+" cfg_offset_hex mode control_hex enabled max_vectors",
                    *start, name, hex(ctrl), (ctrl>>15 if code==17 else ctrl&1),
                    (ctrl&2047)+1 if code==17 else 1<<((ctrl>>1)&7))
            elif not is_ext and code==13 and available >= 8:
                add("pci/bridge_ids", WHERE+" cfg_offset_hex subvendor subsystem",*start,
                    cfg[pos+4:pos+6][::-1].hex(),cfg[pos+6:pos+8][::-1].hex())
            elif not is_ext and code==1 and available >= 6:
                cap, ctrl = struct.unpack_from("<HH",cfg,pos+2)
                add("pci/pm",WHERE+" cfg_offset_hex capabilities_hex control_hex power_state_code pme_enable pme_status",
                    *start,hex(cap),hex(ctrl),ctrl&3,(ctrl>>8)&1,ctrl>>15)
            elif is_ext and code==3 and available >= 12:
                add("pci/serial",WHERE+" cfg_offset_hex device_serial_hex",*start,cfg[pos+4:pos+12][::-1].hex())
            elif is_ext and code == 1 and available >= 28:
                add("pci/aer", WHERE+" cfg_offset_hex uncorrectable_status uncorrectable_mask severity "
                    "correctable_status correctable_mask capabilities", *start,
                    *(hex(x) for x in struct.unpack_from("<6I", cfg, pos+4)))
    previous = d.pci_previous.get(b[:8])
    if previous is not None and len(previous) == len(cfg):
        for off in range(0,len(cfg),4):
            old, new = previous[off:off+4], cfg[off:off+4]
            if old != new:
                add("pci/changes", WHERE+" cfg_offset_hex old_le_hex new_le_hex",
                    *loc, hex(off), old.hex(), new.hex())
    d.pci_previous[b[:8]] = cfg
