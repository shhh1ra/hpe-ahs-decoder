"""Reassemble POST records and read UEFI BDAT 4B and RMT 5. All offsets are byte offsets."""
from __future__ import annotations

import binascii
import hashlib
import json
import struct
import uuid
from collections import defaultdict

from ahs_schema import text


MEM4B = "5b274dc7-4222-4033-bac8-5f13a111a215"
RMT5 = "1838678e-ed14-4e70-a90d-48572bf053d2"
LOCATION = "block schema node channel dimm"


class DimmSamples:
    """Keep the original fields and test the two observed candidates for whole degrees."""
    def __init__(self,add):
        self.add = add
        self.batch = []
        self.previous = {}

    def sample(self,w,idx,handle,ts,raw,whole,current,low,high,a,b):
        if self.batch:
            last,ordinal,*_ = self.batch[-1]
            if (w[2]!=last[2] or not isinstance(idx,int) or not isinstance(ordinal,int)
                    or idx!=ordinal+1 or not 0<=w[1]-self.batch[0][0][1]<=1):
                self.flush()
        candidate = b if a==0x80 else a
        prev = self.previous.get((w[2],handle))
        self.add("mrc/dimm_readings","utc_estimated tick section offset instance handle embedded_unix "
                 "previous_offset embedded_delta flag13 flag14 flag15 whole_c_est word8 word14 word16 "
                 "word14_is_128 selected_offset_candidate selected_matches word8_matches "
                 "within_limits_candidate",*w,idx,handle,ts,prev[0] if prev else "",ts-prev[1] if prev else "",
                 (raw>>13)&1,(raw>>14)&1,raw>>15,whole,current,a,b,a==128,16 if a==128 else 14,
                 candidate==whole,current==whole,low<=whole<=high)
        self.previous[w[2],handle] = w[3],ts
        self.batch.append((w,idx,handle,ts,candidate==whole))

    def flush(self):
        if not self.batch:
            return
        first = self.batch[0][0]
        stamps = [r[3] for r in self.batch]
        handles = [r[2] for r in self.batch]
        self.add("mrc/dimm_batches","utc_estimated tick section offset last_offset tick_span "
                 "first_instance last_instance observations unique_handles first_embedded last_embedded "
                 "matching_readings handles_json",*first,self.batch[-1][0][3],self.batch[-1][0][1]-first[1],
                 self.batch[0][1],self.batch[-1][1],len(handles),len(set(handles)),min(stamps),max(stamps),
                 sum(r[4] for r in self.batch),json.dumps(handles))
        self.batch.clear()


def slot_index(dimms):
    slots = defaultdict(set)
    for row in dimms:
        serial = row[8].upper()
        if len(serial) == 8 and serial not in ("00000000", "FFFFFFFF"):
            slots[serial].add((row[0], row[1]))
    return {s: next(iter(v)) for s, v in slots.items() if len(v) == 1}


def training(add, loc, offset, rank, data, n):
    # BDAT_RANK_TRAINING_4_STRUCTURE: four arrays, scalar settings, TxVref.
    rec = struct.unpack_from(f"<{n}H", data)
    wl = struct.unpack_from(f"<{n}H", data, 2*n)
    clocks = struct.unpack_from("<5HBB", data, 6*n)
    add("bdat/ranks", LOCATION+" rank block_offset clk_delay ctl_delay cmd0 cmd1 cmd2 io_latency roundtrip",
        *loc, rank, offset, *clocks)
    for strobe in range(n):
        add("bdat/training", LOCATION+" rank strobe rec_en_delay wl_delay rx_dq_delay tx_dq_delay tx_vref",
            *loc, rank, strobe, rec[strobe], wl[strobe], data[4*n+strobe], data[5*n+strobe],
            data[6*n+12+strobe])


def memory4b(add, block, index, base, data, slots, spd_index=None):
    if len(data) < 31:
        return "short_header"
    revision, nodes, channels, dimms, ranks, strobes = struct.unpack_from("<I5B", data, 22)
    rank_size = 13+7*strobes
    dimm_size = 1+ranks*rank_size+576
    expected = 31+nodes*(17+channels*(2+dimms*dimm_size))
    if not all((nodes, channels, dimms, ranks, strobes)) or expected != len(data):
        return "layout_mismatch"
    add("bdat/topology", "block schema ref_revision_hex nodes channels dimms ranks strobes",
        block, index, f"{revision:08x}", nodes, channels, dimms, ranks, strobes)
    pos = 31
    for node in range(nodes):
        socket = struct.unpack_from("<BHBHB4HBB", data, pos)
        add("bdat/sockets", "block schema node imc_enabled imc_did imc_rid ddr_freq_raw ddr_voltage_raw "
            "pi_step rx_vref_step tx_vref_step ca_vref_step recv_en_step wr_lev_step header_hex",
            block, index, node, *socket, data[pos:pos+17].hex())
        pos += 17
        for ch in range(channels):
            enabled, num = data[pos:pos+2]
            pos += 2
            for dimm in range(dimms):
                loc = (block, index, node, ch, dimm)
                start = pos
                active = data[pos]
                pos += 1
                rank_flags = []
                for rank in range(ranks):
                    rank_flags.append(data[pos])
                    if data[pos]:
                        training(add, loc, base+pos, rank, data[pos+1:pos+rank_size], strobes)
                    pos += rank_size
                mask, spd = data[pos:pos+64], data[pos+64:pos+576]
                valid = {i for i in range(512) if mask[i//8] & (1 << (i%8))}
                serial = spd[325:329].hex().upper() if valid.issuperset(range(325,329)) else ""
                part = text(spd[329:349]) if valid.issuperset(range(329,349)) else ""
                handle, slot = slots.get(serial, ("",""))
                if spd_index is not None and serial and serial not in ("00000000","FFFFFFFF"):
                    spd_index[serial].append((loc,spd,valid))
                add("bdat/dimms", LOCATION+" block_offset channel_enabled channel_slots dimm_enabled "
                    "rank_flags_hex valid_spd_bytes serial part smbios_handle slot",
                    *loc, base+start, enabled, num, active, bytes(rank_flags).hex(), len(valid),
                    serial, part, handle, slot)
                if valid or active:
                    add("bdat/spd", LOCATION+" spd_offset serial valid_mask_hex spd_hex",
                        *loc, base+pos+64, serial, mask.hex(), spd.hex())
                    for i in sorted(valid):
                        add("bdat/spd_bytes", LOCATION+" serial spd_index block_offset value",
                            *loc, serial, i, base+pos+64+i, spd[i])
                pos += 576
    return "decoded"


def rmt5(add, block, index, base, data, size):
    if len(data) < 35:
        return "short_header"
    revision, nodes, channels, dimms, ranks, dq, loops = struct.unpack_from("<I5BI", data, 22)
    rank_size = 17 + 8*dq
    if (not all((nodes, channels, dimms, ranks, dq)) or
            35+nodes*(1+channels*(2+dimms*(1+ranks*rank_size))) != size):
        return "layout_mismatch"
    add("bdat/rmt", "block schema ref_revision_hex nodes channels dimms ranks dq loop_count",
        block, index, f"{revision:08x}", nodes, channels, dimms, ranks, dq, loops)
    pos = 35
    for node in range(nodes):
        if pos >= len(data):
            return "partial"
        imc = data[pos]
        pos += 1
        for ch in range(channels):
            if pos+2 > len(data):
                return "partial"
            enabled, num = data[pos:pos+2]
            pos += 2
            for dimm in range(dimms):
                if pos >= len(data):
                    return "partial"
                active = data[pos]
                pos += 1
                for rank in range(ranks):
                    chunk = data[pos:pos+rank_size]
                    if len(chunk) < 3:
                        return "partial"
                    loc = (block, index, node, ch, dimm, rank)
                    add("bdat/rmt_ranks", LOCATION+" rank block_offset imc_enabled channel_enabled channel_slots "
                        "dimm_enabled rank_enabled rank_margin_enabled dq_margin_enabled available expected margin_hex",
                        *loc, base+pos, imc, enabled, num, active, *chunk[:3], len(chunk), rank_size, chunk[3:17].hex())
                    if chunk[2]:
                        for bit in range((len(chunk)-17)//8):
                            add("bdat/rmt_dq", LOCATION+" rank dq rx_left rx_right tx_left tx_right rx_low "
                                "rx_high tx_low tx_high", *loc, bit, *chunk[17+8*bit:25+8*bit])
                    if len(chunk) < rank_size:
                        return "partial"
                    pos += rank_size
    return "decoded"


def bdat(add, block, data, slots, spd_index=None):
    if len(data) < 44 or data[:8] != b"BDATHEAD":
        return "unknown_header"
    total, crc, major, minor, oem = struct.unpack_from("<IH2xHHI", data, 8)
    count = int.from_bytes(data[32:34], "little")
    add("bdat/headers", "block version declared available missing crc16_hex oem_offset schema_count timestamp_hex",
        block, f"{major}.{minor}", total, len(data), max(0,total-len(data)), f"{crc:04x}", oem,
        count, data[36:44].hex())
    end = 44+count*4
    if major != 4 or end > min(total, len(data)):
        return "unsupported_header"
    offsets = struct.unpack_from(f"<{count}I", data, 44)
    state = "partial" if total > len(data) else "complete"
    for idx, start in enumerate(offsets):
        guid = check = stored = size = ""
        length = 0
        status = "missing_header"
        limit = offsets[idx+1] if idx+1 < count else total
        if end <= start and start+22 <= min(len(data), limit, total):
            guid = str(uuid.UUID(bytes_le=data[start:start+16]))
            size, crc = struct.unpack_from("<IH", data, start+16)
            stored = f"{crc:04x}"
            if size < 22 or start+size > min(limit, total):
                status = "invalid_length"
            else:
                body = data[start:start+size]
                length = len(body)
                if length == size:
                    check = binascii.crc_hqx(body[:20]+b"\0\0"+body[22:], 0) == crc
                status = "unknown_schema" if length == size else "partial"
                if check is False:
                    status = "crc_mismatch"
                elif guid == MEM4B and check is True:
                    status = memory4b(add, block, idx, start, body, slots, spd_index)
                elif guid == RMT5:
                    status = rmt5(add, block, idx, start, body, size)
        add("bdat/schemas", "block schema block_offset guid declared available crc16_hex crc_ok status",
            block, idx, start, guid, size, length, stored, check, status)
    return state


def mrc_layout(add,block,data,spd_index):
    """Partition the observed image losslessly. Table boundaries are empirical."""
    def region(start,end,label,group="",entry=""):
        raw = data[start:end]
        add("mrc/regions","block block_offset bytes region group entry nonzero_bytes raw_hex",
            block,start,len(raw),label,group,entry,sum(bool(x) for x in raw),raw.hex())
        return raw

    region(0,290,"prefix")
    for pair in range(8):
        start = 290+2759*pair
        h = region(start,start+27,"group_header",pair)
        add("mrc/groups","block group block_offset flag0 byte1 id_candidate byte4 byte7 byte8 byte11 "
            "word20_hex matches_tail_word",block,pair,start,h[0],h[1],h[2],h[4],h[7],h[8],h[11],
            h[20:24].hex(),h[20:24]==data[25213:25217])
        for j in range(4):
            pos = start+27+542*j
            row = region(pos,pos+542,"member_candidate",pair,j)
            if not any(row):
                continue
            p = row[233:]
            serial = p[35:39].hex().upper()
            add("mrc/members","block group member block_offset flag0 word1_hex flag3 flag194 "
                "type_candidate module_candidate byte6 byte7 byte8 maker_candidate location_candidate "
                "date_bcd_candidate serial part",block,pair,j,pos,row[0],row[1:3].hex(),row[3],row[194],
                p[4],p[5],p[6],p[7],p[8],hex(p[12]),p[32],p[33:35].hex(),serial,text(p[57:77]))
            hits = spd_index.get(serial,())
            if len(hits)!=1:
                continue
            loc,spd,valid = hits[0]
            mapping = [(4,2),(5,3),(6,7),(7,4),(8,8),(12,321)]
            mapping += [(32+i,322+i) for i in range(7)]+[(57+i,329+i) for i in range(20)]
            checked = [(a,b) for a,b in mapping if b in valid]
            add("mrc/spd_links","block group member serial bdat_block schema node channel dimm "
                "topology_candidate_matches compared matching part_matches",block,pair,j,serial,*loc,
                (pair//2,2*(pair%2)+j,0)==loc[2:],len(checked),sum(p[a]==spd[b] for a,b in checked),
                p[57:77]==spd[329:349] if valid.issuperset(range(329,349)) else "")
            for a,b in checked:
                add("mrc/spd_comparison","block group member block_offset bdat_block serial spd_index "
                    "mrc_value spd_value matches",block,pair,j,pos+233+a,loc[0],serial,b,p[a],spd[b],p[a]==spd[b])
        region(start+2195,start+2483,"group_middle",pair)
        for j in range(12):
            pos = start+2483+23*j
            raw = region(pos,pos+23,"table23",pair,j)
            add("mrc/table23","block group entry block_offset flag0 dword1_hex byte5 byte6 byte7 "
                "dword8_hex tail_hex",block,pair,j,pos,raw[0],raw[1:5][::-1].hex(),*raw[5:8],
                raw[8:12][::-1].hex(),raw[12:].hex())
    region(22362,22841,"trailer_prefix")
    for group in range(4):
        start = 22841+97*group
        region(start,start+3,"matrix_header",group)
        for j in range(4):
            pos = start+3+23*j
            raw = region(pos,pos+23,"matrix_entry",group,j)
            add("mrc/matrix","block group entry block_offset word0 word2 byte4 word17 byte21 byte22",
                block,group,j,pos,*struct.unpack_from("<HHB",raw),int.from_bytes(raw[17:19],"little"),*raw[21:])
        region(start+95,start+97,"matrix_suffix",group)
    region(23229,24509,"trailer_middle")
    for j in range(20):
        pos = 24509+21*j
        raw = region(pos,pos+21,"table21","",j)
        add("mrc/table21","block entry block_offset flag0 dword1_hex byte5 tail_hex",block,j,pos,
            raw[0],raw[1:5][::-1].hex(),raw[5],raw[6:].hex())
    region(24929,len(data),"suffix")


def mrc(add, block, data, slots, spd_index=None):
    # Gen9 layout hypothesis: only export candidate positions corroborated by SMBIOS.
    found = 0
    if data.startswith(b"\x01\x02") and len(data) == 27*968:
        for pair in range(8):
            for sub in range(2):
                pos = 607+2759*pair+542*sub
                serial = data[pos-22:pos-18].hex().upper()
                if serial not in slots:
                    continue
                add("mrc_dimms", "block pair_candidate member_candidate part_offset serial_offset "
                    "serial part smbios_handle slot preceding7_hex", block, pair, sub, pos, pos-22,
                    serial, text(data[pos:pos+20]), *slots[serial], data[pos-25:pos-18].hex())
                found += 1
        if found:
            mrc_layout(add,block,data,spd_index or {})
    return "partial" if found else "raw"


def export(d, dimms):
    slots = slot_index(dimms)
    add = d.tables.add
    by_section = defaultdict(lambda:defaultdict(list))
    for key in ("1319","130d"):
        records = d.memory_chunks.get(key,())
        groups = []
        for idx, b, where in records:
            if not groups or idx == 0 or where[2] != groups[-1][0][2][2]:
                groups.append([])
            groups[-1].append((idx, b, where))
        for seq, group in enumerate(groups, 1):
            block = f"{key}_{seq:04d}"
            valid = all(i == idx and len(b) == 968 for i,(idx,b,_) in enumerate(group))
            for i,(idx,b,where) in enumerate(group):
                add("memory_chunks", "block ordinal instance block_offset bytes utc_estimated tick section offset",
                    block, i, idx, i*968 if valid else "", len(b), *where)
            status, filename, digest = "noncontiguous_or_unknown_width", "", ""
            if valid:
                data = b"".join(b for _, b, _ in group)
                filename = f"memory_blocks/{block}.bin"
                (d.out/filename).parent.mkdir(exist_ok=True)
                (d.out/filename).write_bytes(data)
                digest = hashlib.sha256(data).hexdigest()
                status = (bdat if key == "1319" else mrc)(add, block, data, slots,by_section[group[0][2][2]])
            add("memory_blocks", "block key utc_estimated tick section offset chunks bytes status file sha256",
                block, key, *group[0][2], len(group), sum(len(b) for _, b, _ in group), status, filename, digest)
