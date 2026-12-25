"""Observed PlatDef I/O descriptors and independent cross-checks against AHS frames."""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from ahs_platdef import single
from ahs_schema import text


WHERE = "utc_estimated tick section offset"
SLOTS = {12:5,13:3,14:4,15:4,16:1,17:3,18:4,20:4}
METHOD = {0:"constant",1:"GPI",2:"GPO",3:"MEMID",4:"I2C",11:"I2C",
          12:"controller",13:"internal",23:"PMBus",26:"supply",27:"OCSD",
          28:"I2C",32:"derived"}
BUS = {4,11,23,28}


def register_value(raw, registers):
    """Return a candidate and the exact source of the byte used, if known."""
    flags,method,index,mask = raw[1:5]
    if method==1:
        key,byte,mask = "0202",index//8,1<<(index%8)
    elif method==3 and mask:
        key,byte = "0201",index
    else:
        return None
    source = registers.get((key,byte))
    if source is None:
        return None
    value,w = source
    result = (value if flags&128 else ~value)&mask
    if method==1:
        result = int(bool(result))
    return key,byte,w[2],w[3],value,mask,not bool(flags&128),result


def tail_parts(b):
    """Only recognize this suffix when the SDR and following header agree."""
    if (len(b)!=208 or b[:4]!=b"\xff\x02\xff\xff" or b[98:101]!=b"\x51\x01\x3b"
            or b[160:162]!=b"\x0a\x0d" or b[143]>>6!=3 or not 1<=b[143]&31<=16):
        return
    first = int.from_bytes(b[96:98],"little")
    second = int.from_bytes(b[162:164],"little")
    if not first or second!=first+1 or not text(b[176:192]):
        return
    yield first,32,80,text(b[144:144+(b[143]&31)]),b[32:160]
    yield second,160,0,text(b[176:192]),b[160:]


class Routes:
    def __init__(self,d):
        self.add = d.tables.add
        candidates = defaultdict(set)
        ordinals = defaultdict(set)
        for records in d.platform_frames.values():
            for _,sub,idx,b in records:
                eid = int.from_bytes(b[2:4],"little")
                candidates[eid].add((sub,b))
                ordinals[eid].add(idx)
        self.defs = {eid:single(v) for eid,v in candidates.items() if len(v)==1}
        self.ordinals = {eid:single(v) for eid,v in ordinals.items()}
        self.names = {eid:text(b[16:32]) for eid,(_,b) in self.defs.items()}
        self.registers = {}
        self.bus = Counter()
        self.options = defaultdict(list)
        self.counts = Counter()
        self.section = None
        self.derived = {}
        self.option_ids = defaultdict(set)
        for eid,(sub,b) in self.defs.items():
            if sub==12 and len(b)>=80 and b[66:68]==b"\x20\x02":
                self.derived[eid] = int.from_bytes(b[68:70],"little")
            if sub==12 and len(b)>=80 and b[66]==27:
                self.option_ids[tuple(b[68:71])].add(eid)

    def scan(self,key,field,b,w):
        if self.section!=w[2]:
            self.section = w[2]
            self.registers.clear()
        total,step = (128,1) if key=="0201" else (8,4)
        if field is None:
            for i in range(total):
                self.registers.pop((key,i),None)
        start = (field or 0)*step
        if len(b)!=(step if field is not None else total) or start+len(b)>total:
            for i in range(start,min(start+step,total)):
                self.registers.pop((key,i),None)
            return
        for i,value in enumerate(b,start):
            self.registers[key,i] = value,w

    def state(self,key,idx,b,w):
        eid = int.from_bytes(b[:2],"little")
        self.counts[key,idx,eid] += 1
        sub,record = self.defs.get(eid,(None,b""))
        if key!="0c04" or sub not in (12,14,15,18,20) or len(record)<64 or self.section!=w[2]:
            return
        for pos,role,actual in ((32,"detect",b[49]),(48,"monitor",b[48])):
            result = register_value(record[pos:pos+16],self.registers)
            if result is not None:
                self.add("platform/register_checks",WHERE+" entity_id name role route_offset key byte_index "
                         "source_section source_offset source_byte mask inverted_candidate computed_candidate "
                         "observed matches",*w,eid,self.names[eid],role,pos,*result,actual,result[-1]==actual)

    def export(self,d):
        for (key,idx,eid),n in sorted(self.counts.items(),key=lambda x:str(x[0])):
            sub = self.defs.get(eid,(None,None))[0]
            ordinal = self.ordinals.get(eid)
            compare = (key,sub) in (("0c06",12),("0c07",13)) and isinstance(ordinal,int)
            self.add("platform/sensor_indices","key instance entity_id name observations definition_subtype "
                     "definition_instance same_instance",key,idx,eid,self.names.get(eid,""),n,sub,ordinal,
                     idx==ordinal if compare else "")
        for eid,(sub,b) in sorted(self.defs.items()):
            for slot in range(SLOTS.get(sub,0)):
                pos = 32+slot*16
                raw = b[pos:pos+16]
                if len(raw)!=16:
                    break
                code,flags,method,a,c,e,f,g = raw[:8]
                role = ""
                if sub in (12,14,15,18,20):
                    role = ("detect","monitor","reading","","")[slot]
                n = self.bus[a,c] if method in BUS else None
                self.add("platform/routes","entity_id name subtype payload_offset role_candidate code_hex "
                         "flags_hex method_hex method_candidate arg0 arg1 arg2 arg3 arg4 tail_hex "
                         "i2c_observations psu_handle_candidate raw_hex",eid,self.names[eid],sub,pos,role,
                         hex(code),hex(flags),hex(method),METHOD.get(method,"") if any(raw) else "",
                         a,c,e,f,g,raw[8:].hex(),n,d.bus_psu.get((a,c)) if method in BUS else None,raw.hex())
                if method==27 and sub==12 and pos==64:
                    self.option_links(eid,c,e,f)
        self.compare_derived(d.samples)

    def option_links(self,eid,slot,typ,instance):
        if self.option_ids[slot,typ,instance]!={eid}:
            return
        for w,card,handle,sensor in self.options.get((slot,typ,instance),()):
            ordinal = self.ordinals[eid]
            self.add("platform/ocsd_links",WHERE+" slot type device_instance card handle sensor entity_id "
                     "name definition_instance ordinal_matches",*w,slot,typ,instance,card,handle,sensor,eid,
                     self.names[eid],ordinal,sensor==ordinal if isinstance(ordinal,int) else "")

    def compare_derived(self,samples):
        by_tick = defaultdict(list)
        for source in set(self.derived.values()):
            for t,_,_,_,status,raw,adj,sec,off in samples.get((source,6),()):
                by_tick[source,sec,t].append((off,raw,adj,status))
        for eid,source in sorted(self.derived.items()):
            for t,at,_,_,status,raw,adj,sec,off in samples.get((eid,6),()):
                hits = by_tick.get((source,sec,t),())
                src = hits[0] if len(hits)==1 else (None,)*4
                self.add("platform/derived_readings",WHERE+" entity_id name source_candidate source_name "
                         "same_tick_hits source_offset raw adjusted status source_raw source_adjusted "
                         "source_status all_match",at,t,sec,off,eid,self.names[eid],source,self.names.get(source,""),
                         len(hits),src[0],raw,adj,status,*src[1:],(raw,adj,status)==src[1:] if len(hits)==1 else "")


def fragments(d,sec,off,b,known,patches):
    for eid,pos,begin,label,raw in tail_parts(b):
        alternatives = patches.get(eid,{})
        compared = {k:sorted({item[-1] for item in v}) for k,v in alternatives.items()
                    if begin<=k<begin+len(raw)}
        d.tables.add("platform/status_fragments","section offset payload_offset entity_id_candidate "
                     "label_candidate basis definition_captured record_offset_candidate expected_bytes "
                     "available missing_before missing_after overlapping_patch_bytes_json raw_hex",
                     sec,off,pos,eid,label,"SDR" if begin else "header",eid in known,begin,208,len(raw),
                     begin,208-begin-len(raw),json.dumps(compared),raw.hex())
