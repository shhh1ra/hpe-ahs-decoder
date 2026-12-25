"""iLO counters, bus addressing and repeated nonvolatile data pages."""
from __future__ import annotations

import datetime as dt
import json
import re
import struct
from collections import defaultdict

from ahs_schema import text


WHERE = "utc_estimated tick section offset"
KEYS = {"0107","0108","0206","020b","020c","0210","0401","0404","0406","0407","0d02","0d09","13f0","1504","1901","1b03",
        "1f04","1f05","2005","2006","2101","2201","2202","2203","2204","2601","3808"}
OCSD = re.compile(r"OCSD device \((-?\d{1,8}):slot/type (0x\w+)/(0x\w+), instance (0x\w+), "
                  r"handle (0x\w+)\) Sensor (\d+) ([^\n]+?) at ([^\n]+)\s+"
                  r"\(Status changed from ([^\n]+?) to ([^\n]+)\)")


def inventory(d):
    spd = defaultdict(set)
    supplies = defaultdict(set)
    for data in d.hardware:
        if len(data)<4 or not 4<=data[1]<=len(data):
            continue
        b = data[:data[1]]
        if b[0]==227 and len(b)>=17:
            cpu,dimm = struct.unpack_from("<HH",b,4)
            spd[b[8],b[9]].add((cpu,dimm,b[16]))
        elif b[0]==230 and len(b)>=11 and b[8]==2:
            supplies[b[9],b[10]].add(int.from_bytes(b[4:6],"little"))
    d.bus_dimms = {k:next(iter(v)) for k,v in spd.items() if len(v)==1}
    d.bus_psu = {k:next(iter(v)) for k,v in supplies.items() if len(v)==1}
    d.ilo_last = {}
    d.nvram_variants = {}
    d.web_group = []
    d.log_sequences = {s.number:int(s.name.split("-")[0]) for s,_,_ in d.logs}
    d.counters = Counters(d.tables.add)


class Counters:
    """Track sparse updates in file order. Do not invent a baseline for unseen instances."""
    def __init__(self,add):
        self.add = add
        self.sequence = None
        self.chif = None
        self.last_chif = None
        self.channels = {}
        self.services = {}
        self.previous = {}
        self.pending = defaultdict(list)

    def section(self,seq):
        self.flush_chif()
        if self.sequence is not None and seq!=self.sequence+1:
            self.reset()
        self.sequence = seq

    def reset(self):
        self.channels.clear()
        self.services.clear()
        self.previous.clear()
        self.unpaired()

    def unpaired(self):
        for idx,pending in self.pending.items():
            for w,name,state in pending:
                self.link(w,idx,name,state,self.previous.get(idx),None,"")
        self.pending.clear()

    def link(self,w,idx,name,state,prior,end,label):
        self.add("ilo/event_links",WHERE+" instance signal transition prior_section prior_offset "
                 "next_section next_offset next_label name_matches",*w,idx,name,state,
                 *(prior[0][2:] if prior else ("","")),*(end[2:] if end else ("","")),
                 label,"EVT_"+name==label if label else "")

    def statistics(self,w,idx,b):
        number,raw,*values = struct.unpack("<I32s3I4x",b)
        name = text(raw)
        prev = self.previous.get(idx)
        signals = self.pending.pop(idx,[])
        counts = [0,0,0]
        matched = True
        for loc,signal,state in signals:
            self.link(loc,idx,signal,state,prev,w,name)
            counts[("Raised","Lowered","Pulsed").index(state)] += 1
            matched &= "EVT_"+signal==name
        comparable = (prev is not None and prev[0][1]<=w[1] and prev[1:3]==(number,name)
                      and idx==number)
        diff = [x-y for x,y in zip(values,prev[3])] if comparable else [None]*3
        self.add("ilo/event_intervals",WHERE+" instance number name index_matches previous_section "
                 "previous_offset tick_delta raised_diff lowered_diff pulsed_diff raised_seen lowered_seen "
                 "pulsed_seen names_match counts_match",*w,idx,number,name,idx==number,
                 *(prev[0][2:] if prev else ("","")),w[1]-prev[0][1] if prev else "",
                 *diff,*counts,matched if signals else "",diff==counts if comparable and matched and signals else "")
        self.previous[idx] = w,number,name,values

    def update_chif(self,w,key,idx,b):
        if key=="0401":
            self.flush_chif()
            if self.last_chif is not None and w[1]<self.last_chif:
                self.channels.clear()
                self.services.clear()
            self.last_chif = w[1]
            if len(b)==20:
                self.chif = w,struct.unpack("<5I",b),{},{}
            return
        if not self.chif:
            return
        start,_,channels,services = self.chif
        if w[2]!=start[2] or not 0<=w[1]-start[1]<=1 or not isinstance(idx,int):
            return
        target,n = (channels,14) if key=="0406" else (services,9)
        if len(b)==n*4:
            target[idx] = w,struct.unpack(f"<{n}I",b)

    def flush_chif(self):
        if not self.chif:
            return
        w,global_values,channels,services = self.chif
        self.chif = None
        for key,new,stored in (("0406",channels,self.channels),("0407",services,self.services)):
            stored.update(new)
            for idx,(loc,values) in sorted(stored.items()):
                self.add("ilo/chif_instances",WHERE+" key instance refreshed source_section source_offset "
                         "id_field id_matches words_json",*w,key,idx,idx in new,*loc[2:],values[0],
                         idx==values[0],json.dumps(values,separators=(",",":")))
        sums = tuple(sum(row[i] for _,row in self.channels.values()) for i in range(1,5))
        requests = sum(row[1] for _,row in self.services.values())
        self.add("ilo/chif_totals",WHERE+" updated_channels known_channels updated_services known_services "
                 "opens closes gets puts errors channel_opens channel_closes channel_gets channel_puts "
                 "service_requests channels_match requests_match",*w,len(channels),len(self.channels),
                 len(services),len(self.services),*global_values,*(sums if self.channels else ("",)*4),
                 requests if self.services else "",global_values[:4]==sums if self.channels else "",
                 global_values[2]==requests if self.services else "")


def delta(d,identity,where,values):
    prior = d.ilo_last.get(identity)
    d.ilo_last[identity] = where,values
    if not prior:
        return "","","",{}
    old,previous = prior
    elapsed = where[1]-old[1]
    return old[2], old[3], elapsed, {i:v-previous[i] for i,v in enumerate(values) if v!=previous[i]}


def nvram(d,idx,b,w):
    add = d.tables.add
    variant = d.nvram_variants.setdefault((idx,b),len(d.nvram_variants)+1)
    old = d.ilo_last.get(("nvram",idx))
    changed = ""
    if old and len(old[1])==len(b):
        changed = 0
        for i,(before,after) in enumerate(zip(old[1],b)):
            if before!=after:
                changed += 1
                add("firmware/nvram_changes",WHERE+" instance previous_section previous_offset "
                    "byte_offset old new xor_hex",*w,idx,*old[0][2:],i,before,after,hex(before^after))
    d.ilo_last["nvram",idx] = w,b
    form = "unclassified"
    if len(b)==512 and idx==0 and b[45:49]==bytes.fromhex("efbeadde") and b[76:79]==b"CPQ":
        form = "cpq_header"
        add("firmware/nvram_cpq",WHERE+" variant word0 word2 dword4 dword16 dword20 dword24 dword28 "
            "marker_hex ascii76 bytes352_hex bytes474_hex",*w,variant,*struct.unpack_from("<HHI",b),
            *struct.unpack_from("<4I",b,16),b[45:49].hex(),text(b[76:79]),b[352:368].hex(),b[474:484].hex())
    elif len(b)==512 and idx==2:
        form = "page2"
        add("firmware/nvram_page2",WHERE+" variant prefix_hex word32_hex word36_hex tail_nonzero",
            *w,variant,b[:32].hex(),b[32:36][::-1].hex(),b[36:40][::-1].hex(),any(b[40:]))
    add("firmware/nvram_pages",WHERE+" instance variant layout bytes nonzero_bytes last_nonzero_offset "
        "changed_bytes",*w,idx,variant,form,len(b),len(b)-b.count(0),len(b.rstrip(b"\0"))-1 if any(b) else "",changed)


def web(d,key,b,w):
    order = ("2201","2204","2202","2203")
    group = d.web_group
    if key=="2201":
        group.clear()
    if (key!=order[len(group)] or len(b)%2 or
            group and (w[2]!=group[0][0][2] or not 0<=w[1]-group[0][0][1]<=1)):
        group.clear()
        return
    group.append((w,b))
    if len(group)<4:
        return
    if len(b)==10:
        requests,replies,connections,protocols,handshakes = struct.unpack("<5H",b)
        urls,clients,responses = [sum(n for n, in struct.iter_unpack("<H",raw)) for _,raw in group[:3]]
        first = group[0][0]
        d.tables.add("ilo/web_samples",WHERE+" clients_offset responses_offset statistics_offset span_ticks "
                     "url_slots client_slots url_sum client_sum response_sum requests replies connections "
                     "protocols handshakes requests_minus_urls requests_minus_clients replies_match",
                     *first,*(loc[3] for loc,_ in group[1:]),w[1]-first[1],len(group[0][1])//2,len(group[1][1])//2,
                     urls,clients,responses,requests,replies,connections,protocols,handshakes,
                     requests-urls,requests-clients,replies==responses)
    group.clear()


def decode(d,key,idx,b,w):
    add = d.tables.add
    if key in ("0401","0406","0407"):
        d.counters.update_chif(w,key,idx,b)
        return
    if key.startswith("22"):
        web(d,key,b,w)
    if key=="0108" and len(b)==4:
        seq, = struct.unpack("<I",b)
        name = d.log_sequences[w[2]]
        add("archive/sequences",WHERE+" filename_number sequence difference",*w,name,seq,name-seq)
    elif key=="0107" and len(b)==172:
        status,sig,_,_,size,count,stride,allocated = struct.unpack_from("<8I",b)
        cl,code,version,impl = b[96:100]
        words = struct.unpack_from("<18I",b,100)
        key_id = f"{cl:02x}{code:02x}"
        mask = int.from_bytes(b[64:96],"little")
        add("ilo/feeders",WHERE+" instance name status_hex signature_hex signature_low16 instance_match "
            "class_hex code_hex key_candidate label version implementation_hex size count stride "
            "allocation size_matches map_set_bits_json class_bit calls transmitted written lost_records "
            "lost_bytes desc_fields desc_total sample_rate",*w,idx,text(b[32:64]),hex(status),hex(sig),
            sig&65535,idx==sig&65535,hex(cl),hex(code),key_id,d.schema.label(key_id),version,hex(impl),
            size,count,stride,allocated,size==count*stride if stride else "",
            json.dumps([i for i in range(256) if mask>>i&1]),bool(mask>>cl&1),*words[4:9],
            words[11],words[12],words[15])
    elif key=="0404" and len(b)==96:
        ident,size,_,n,opts = struct.unpack_from("<HHIII",b)
        peak,total,qpeak,qtotal = struct.unpack_from("<4I",b,80)
        add("ilo/smif",WHERE+" instance id name size iterations options_hex maximum total mean_candidate "
            "queue_max queue_total queue_mean_candidate",*w,idx,ident,text(b[16:80]),size,n,hex(opts),peak,
            total,total/n if n else "",qpeak,qtotal,qtotal/n if n else "")
    elif key=="2101" and len(b)==256:
        fs,flags,block,io,total,free,avail = struct.unpack_from("<HH5I",b)
        add("archive/filesystem",WHERE+" type mount_flags_hex block_bytes io_block_bytes total_bytes "
            "free_bytes available_bytes used_bytes fs_name mount partition",*w,fs,hex(flags),block,io,
            total*block,free*block,avail*block,(total-free)*block if total>=free else "",
            text(b[60:76]),text(b[76:166]),text(b[166:256]))
    elif key=="0d02":
        nvram(d,idx,b,w)
    elif key in ("0206","0210") and len(b)==(44 if key=="0206" else 24):
        if key=="0206":
            address,reserved,segment,target = b[:4]
            count,ok = struct.unpack_from("<II",b,4)
            flag = ""
        else:
            segment,address,flag,reserved = b[:4]
            target,ok = "",""
            count, = struct.unpack_from("<I",b,4)
        addr = address
        role = ""
        if 0x30<=addr<=0x3e and not addr&1:
            addr += 0x70
            role = "TSOD"
        elif 0xa0<=addr<=0xae and not addr&1:
            role = "SPD"
        elif addr in (0x6c,0x6e):
            role = "SPD_page0" if addr==0x6c else "SPD_page1"
        cpu,dimm,ch = d.bus_dimms.get((segment,addr),("","","")) if role in ("SPD","TSOD") else ("","","")
        slots = d.dimms.get(dimm,())
        add("ilo/peci_targets",WHERE+" key instance target_hex segment address_hex byte_reserved flag "
            "transactions transactions_ok cpu_candidate dimm_candidate slot_candidate channel_candidate "
            "role_candidate address7_candidate spd_address8_candidate",
            *w,key,idx,hex(target) if target!="" else "",segment,hex(address),reserved,flag,count,ok,cpu,dimm,
            next(iter(slots)) if len(slots)==1 else "",ch,role,hex(address>>1) if role else "",
            hex(addr) if role in ("SPD","TSOD") else "")
    elif key=="0d09" and len(b)>=26 and 26+b[25]<=len(b):
        end = 26+b[25]
        add("ilo/event_envelopes",WHERE+" byte0 byte1 word2 id_candidate wall_text terminator "
            "text_bytes tail_hex payload_bytes",*w,*struct.unpack_from("<BBHI",b),text(b[8:24]),b[24],
            b[25],b[end:].hex(),len(b))
    elif key in ("020b","020c") and len(b)==148:
        if key=="020b":
            root, = struct.unpack_from("<I",b)
            seg,addr,flag,psu = "","","",""
        else:
            root,seg,addr,flag = b[:4]
            psu = d.bus_psu.get((seg,addr),"")
            d.routes.bus[seg,addr] += 1
        # 020c descriptor labels for the two address bytes are preserved in fields/020c.
        attempted,errors,elapsed,sent,received,*rc = struct.unpack_from("<36I",b,4)
        add("ilo/i2c",WHERE+" key instance root segment_candidate address8_candidate flags psu_candidate "
            "attempted errors ms sent received ok rc_sum rc_errors attempts_match errors_match",
            *w,key,idx,root,seg,hex(addr) if addr!="" else "",flag,psu,attempted,errors,elapsed,sent,
            received,rc[0],sum(rc),sum(rc[1:]),attempted==sum(rc),errors==sum(rc[1:]))
    elif key=="13f0" and len(b)==8:
        code,typ = struct.unpack("<II",b)
        add("uefi/status_codes",WHERE+" instance value_hex class_hex subclass_hex operation_hex type_hex "
            "type_code type_label severity_bits",*w,idx,hex(code),hex(code>>24),hex((code>>16)&255),
            hex(code&65535),hex(typ),typ&255,{1:"progress",2:"error",3:"debug"}.get(typ&255,""),typ>>24)
    elif key=="1504" and len(b)==332:
        values = struct.unpack("<83I",b)
        for i,op in ((0,"read"),(40,"write")):
            sectors = values[i:i+7]
            latency = values[i+7:i+31]
            errors = values[i+31:i+39]
            add("ilo/media",WHERE+" operation sector_count_sum latency_count_sum sums_match "
                "error_count_sum first_error sector_bins_json latency_bins_json error_bins_json",*w,op,
                sum(sectors),sum(latency),sum(sectors)==sum(latency),sum(errors),values[i+39],
                json.dumps(sectors),json.dumps(latency),json.dumps(errors))
    elif key=="1b03" and len(b)==21:
        device,state,count,errors,last,ts = struct.unpack("<B5I",b)
        add("ilo/fru",WHERE+" instance device state accesses errors last_error timestamp utc_candidate",
            *w,idx,device,state,count,errors,last,ts,
            dt.datetime.fromtimestamp(ts,dt.timezone.utc).isoformat() if 946684800<=ts<4102444800 else "")
    elif (key=="1901" and len(b)==92) or (key=="2601" and len(b)==88):
        v = struct.unpack(f"<{len(b)//4}I",b)
        interface = v[0] if key=="1901" else ""
        sec,off,secs,changed = delta(d,(key,idx,interface),w,v)
        add("ilo/network_deltas",WHERE+" key instance interface previous_section previous_offset tick_delta "
            "changed decreases signed_differences_json",*w,key,idx,interface,sec,off,secs,len(changed),
            sum(x<0 for x in changed.values()),json.dumps(changed))
    elif key=="1f04" and len(b)==388:
        for i,group in ((8,"UDP"),(14,"UDP_unread"),(20,"TCP"),(26,"TCP_unread"),(32,"all")):
            raw = b[i*4:i*4+16]
            name = raw.split(b"\0")[0]
            add("ilo/proxy_owners",WHERE+" group word_index maximum owner_candidate raw_hex",*w,
                group,i,int.from_bytes(b[i*4-4:i*4],"little"),
                text(name) if all(32<=x<=126 for x in name) else "",raw.hex())
        for i in range(16):
            size,total,free = struct.unpack_from("<3I",b,144+12*i)
            add("ilo/network_pools",WHERE+" pool unit_size total free used_candidate bytes_in_use_candidate",
                *w,i,size,total,free,total-free if free<=total else "",size*(total-free) if free<=total else "")
    elif key=="1f05" and len(b)==256:
        values = struct.unpack("<64I",b)
        sec,off,secs,changed = delta(d,key,w,values)
        add("ilo/interrupts",WHERE+" previous_section previous_offset tick_delta changed decreases "
            "signed_differences_json",*w,sec,off,secs,len(changed),sum(v<0 for v in changed.values()),
            json.dumps(changed,separators=(",",":")))
    elif key=="2005" and len(b)==44:
        card,sensor,kind,loc,warn,maximum,flags,reading,n,check,tail = struct.unpack("<11I",b)
        add("ilo/option_sensors",WHERE+" card sensor type location caution maximum config_low16 "
            "status_high16 reading updates checksum_hex tail_hex",*w,card,sensor,kind,loc,warn,maximum,
            flags&65535,flags>>16,reading,n,hex(check),hex(tail))
    elif key=="2006" and len(b)<=4096:
        m = OCSD.fullmatch(text(b))
        if m:
            parts = m.groups()
            if all(re.fullmatch(r"0x[0-9a-fA-F]{1,8}",x) for x in parts[1:5]) and len(parts[5])<=8:
                slot,typ,instance,handle = (int(x,16) for x in parts[1:5])
                d.routes.options[slot,typ,instance].append((w,int(parts[0]),handle,int(parts[5])))
            add("ilo/option_messages",WHERE+" card slot_hex type_hex instance_hex handle_hex sensor "
                "action embedded_time_text previous current",*w,*m.groups())
    elif key=="2202" and len(b)%2==0 and key in d.schema.layouts:
        cols,layout,total = d.schema.layouts[key]
        if total==len(b) and all(hi-lo==2 for lo,hi,_ in layout):
            values = [v for v, in struct.iter_unpack("<H",b)]
            add("ilo/web_responses",WHERE+" total nonzero counts_json",*w,sum(values),sum(v!=0 for v in values),
                json.dumps({k:v for k,v in zip(cols,values) if v},ensure_ascii=False))
    elif key=="3808" and len(b)==85:
        v = struct.unpack("<21IB",b)
        sec,off,secs,changed = delta(d,(key,idx,v[0],v[1]),w,v)
        add("ilo/ncsi",WHERE+" instance eid slot valid_code tx rx speed_mbps previous_section previous_offset "
            "tick_delta tx_diff rx_diff signed_differences_json",*w,idx,v[0],v[1],v[6],v[7],v[8],v[20],
            sec,off,secs,changed.get(7,0) if sec!="" else "",changed.get(8,0) if sec!="" else "",json.dumps(changed))
