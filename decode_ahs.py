#!/usr/bin/env python3
"""Local decoder for HPE Active Health System (iLO 4 / Gen9, ABJR)."""
from __future__ import annotations

import argparse
import bisect
import datetime as dt
import hashlib
import json
import math
import re
import struct
import sys
import zlib
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from ahs_container import extract, frames
from ahs_schema import Schema, Tables, identify, package, text
from ahs_detail import detail, detail_table, factory, log_record, tsod_c
import ahs_ilo

VERSION = "1.6"
UTC = dt.timezone.utc
SIGNAL = re.compile(rb"([A-Z][A-Z_0-9]+)\s+\((Raised|Lowered|Pulsed)\) @ (\d+\.\d+)s")
WHERE = "utc_estimated tick section offset"


def u(b):
    return int.from_bytes(b, "little")


def iso(epoch):
    try:
        return dt.datetime.fromtimestamp(epoch, UTC).isoformat(timespec="milliseconds")
    except (ValueError, OverflowError, OSError):
        return ""


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    tmp.replace(path)


class Clock:
    """Use the nearest RTC in this log only. Avoid extrapolating across iLO boots."""
    def __init__(self, anchors, override):
        self.pairs = sorted(anchors)
        self.ticks = [a for a,b in self.pairs]
        self.override = override

    def epoch(self, tick):
        if self.override is not None:
            return tick+self.override
        if self.pairs:
            i = bisect.bisect_left(self.ticks,tick)
            t,wall = min(self.pairs[max(0,i-1):i+1], key=lambda x:abs(x[0]-tick))
            if abs(t-tick) <= 120:
                return wall+tick-t
        return None

    @lru_cache(16384)
    def at(self,tick):
        epoch = self.epoch(tick)
        return "" if epoch is None else iso(epoch)


class Decoder:
    def __init__(self, src, out, args):
        self.src, self.out, self.args = src, out, args
        self.tables = Tables(out)
        self.schema = Schema(self.tables)
        self.defs = defaultdict(set)
        self.hardware = Counter()
        self.platform = Counter()
        self.platform_frames = defaultdict(list)
        self.dimms = defaultdict(set)
        self.dimm_ordinals = defaultdict(set)
        self.memory_chunks = defaultdict(list)
        self.map_nodes = defaultdict(list)
        self.map_headers = defaultdict(list)
        self.firmware_records = defaultdict(list)
        self.archive_items = []
        self.archive_keys = defaultdict(list)
        self.log_kinds = Counter()
        self.pci_previous = {}
        self.dimm_temps = defaultdict(list)
        self.efuse = []
        self.gpi = []
        self.scan = []
        self.power_registers = []
        self.signal_counts = defaultdict(list)
        self.exceptions = []
        self.i2c = defaultdict(list)
        self.cores = []
        self.boot_markers = []
        self.pci = Counter()
        self.ev = defaultdict(list)
        self.devices = defaultdict(set)
        self.logs = []
        self.clocks = {}
        self.samples = defaultdict(list)
        self.signals, self.events, self.notes, self.power = [], [], [], []
        self.types, self.cross, self.keys, self.pwm = Counter(), Counter(), Counter(), Counter()
        self.totals = Counter()
        self.anchors = []
        self.issues = []
        self.summary = dict(decoder_version=VERSION, source=src.name, source_bytes=src.stat().st_size,
                            source_sha256=hashlib.sha256(src.read_bytes()).hexdigest(),
                            warnings=self.issues, tick_offset_override=args.tick_offset,
                            wall_offset_minutes=args.wall_offset_minutes)

    def progress(self, stage):
        self.tables.flush()
        self.summary.update(self.totals)
        self.summary["stage"] = stage
        save(self.out/"summary.json", self.summary)
        print(stage, flush=True)

    def prepare(self):
        from ahs_archive import section as archive_section, export as archive_export
        for s,data,members in extract(self.src,self.out/"sections",self.args.max_mib):
            archive_section(self,s,data)
            self.totals.update(sections=1,gzip_members=len(members),unpacked_bytes=len(data))
            if s.log:
                self.logs.append((s,data,members))
                continue
            if s.name.lower().endswith("boot_support.zbb"):
                try:
                    self.schema.load(s.number,data)
                except ValueError as exc:
                    self.issues.append(f"Section {s.number}: {exc}")
            elif s.name.lower()=="bcert.pkg":
                factory(self,s.number,data)
            elif package(self.tables,s,data):
                self.issues.append(f"Unparsed package tail: section {s.number}")
        if not self.logs:
            raise ValueError("No dated ZBB sections in this ABJR container")
        self.logs.sort(key=lambda x:int(x[0].name.split("-")[0]))
        self.schema.finish()
        self.summary["schema_conflicts"] = sorted(self.schema.conflicts)
        self.summary["schema_entries"] = self.tables.count["schema"]
        self.totals["dated_logs"] = len(self.logs)
        self.progress("1/4: ABJR, gzip, schema")
        wanted = {row[3] for row in self.archive_items}
        for s,data,members in self.logs:
            anchors = []
            pos_end = 0
            try:
                for pos,h,t,b in frames(data):
                    pos_end = pos+len(h)+6+len(b)
                    key,idx,field = identify(h)
                    if key in wanted:
                        self.archive_keys[s.number,key].append(pos)
                    if key == "0103" and len(b)==4 and 946684800 <= u(b) < 4102444800:
                        anchors.append((t,u(b)))
                        self.anchors.append(u(b)-t)
                        self.tables.add("rtc","section offset tick unix_time rtc_utc unix_minus_tick",
                                        s.number,pos,t,u(b),iso(u(b)),u(b)-t)
                    elif h[0]==0x6b and key.startswith("0c") and 11 <= h[4] <= 33 and len(b)>=32:
                        self.platform[h[4],b] += 1
                        self.platform_frames[s.number].append((pos,h[4],idx,b))
                        name = text(b[16:32])
                        if name and name.isascii() and name.isprintable():
                            self.defs[u(b[2:4])].add((h[4],name))
                    elif key in ("0105","0106"):
                        self.devices[key].add(text(b))
                    elif key.startswith("05") and h[0] == 0x7b:
                        self.hardware[b] += 1
                        if key=="0511" and len(b)>17 and 17<=b[1]<=len(b):
                            strings = b[b[1]:].split(b"\0")
                            if 0<b[16]<=len(strings):
                                slot = text(strings[b[16]-1])
                                self.dimms[u(b[2:4])].add(slot)
                                if idx != "":
                                    self.dimm_ordinals[idx].add((u(b[2:4]),slot))
            except ValueError as exc:
                self.issues.append(f"Section {s.number}: {exc}")
            self.totals["unframed_log_bytes"] += len(data)-pos_end
            self.totals["dated_log_bytes"] += len(data)
            self.clocks[s.number] = Clock(anchors, self.args.tick_offset)
        archive_export(self)
        self.unique = {eid:next(iter(v)) for eid,v in self.defs.items() if len(v)==1}
        for eid,values in sorted(self.defs.items()):
            for kind,name in sorted(values):
                self.tables.add("sensor_definitions","entity_id subtype name ambiguous class_name",
                                eid,kind,name,len(values)>1,self.schema.label(f"0c{kind:02x}"))
        self.summary.update(rtc_anchors=len(self.anchors),
                            rtc_offset_range=[min(self.anchors),max(self.anchors)] if self.anchors else [],
                            systems=sorted(self.devices["0105"]),ilo=sorted(self.devices["0106"]))
        if not self.anchors and self.args.tick_offset is None:
            self.issues.append("No usable RTC; UTC left empty.")
        self.progress("2/4: RTC, definitions, SMBIOS")

    def index(self):
        from ahs_routes import Routes
        from ahs_memory import DimmSamples
        ahs_ilo.inventory(self)
        self.routes = Routes(self)
        self.dimm_samples = DimmSamples(self.tables.add)
        w = self.tables.table("records", WHERE+" key instance field prefix_hex size payload_hex ahs_member_offset member_offset crosses_member")
        self.log_writer = self.tables.table("log", WHERE+" key instance field label bytes representation details table")
        for s,data,members in self.logs:
            clock = self.clocks[s.number]
            self.counters.section(self.log_sequences[s.number])
            starts = [m[0] for m in members]
            count = crossed = end = 0
            lo,hi = 2**32,-1
            iterator = frames(data)
            for pos,h,t,b in self.valid_frames(iterator):
                key,idx,field = identify(h)
                end = pos+len(h)+6+len(b)
                member = bisect.bisect_right(starts,pos)-1
                base,source = members[member][:2]
                split = member+1<len(starts) and end>starts[member+1]
                at = clock.at(t)
                where = (at,t,s.number,pos)
                w.writerow((*where,key,idx,field,h.hex(),len(b),b.hex(),source,pos-base,int(split)))
                if not at:
                    self.totals["records_without_time"] += 1
                count += 1
                lo,hi = min(lo,t),max(hi,t)
                self.types[key,h[0],len(b)] += 1
                self.keys[key] += 1
                if split:
                    crossed += 1
                    self.cross[key] += 1
                    self.tables.add("stitched",WHERE+" key first_member last_member bytes_in_first header_size payload_bytes",
                                    *where,key,source,members[bisect.bisect_left(starts,end)-1][1],
                                    starts[member+1]-pos,len(h)+6,len(b))
                self.schema.export(key,field,idx,b,where)
                detail(self,key,idx,b,where)
                if key in ahs_ilo.KEYS and field is None:
                    ahs_ilo.decode(self,key,idx,b,where)
                log_record(self,key,idx,field,b,where)
                self.decode(key,idx,field,b,clock,where)
            self.tables.add("logs","section file records crossed bytes decoded_bytes first_tick last_tick first_utc last_utc rtc_count",
                            s.number,s.name,count,crossed,len(data),end,lo,hi,clock.at(lo),clock.at(hi),len(clock.pairs))
            self.totals.update(records=count,crossed_members=crossed,framed_bytes=end)
            self.tables.flush()
        self.counters.flush_chif()
        self.counters.unpaired()
        self.dimm_samples.flush()
        for (key,kind),n in sorted(self.log_kinds.items()):
            self.tables.add("coverage","key name representation rows family_rows schema_conflict table",
                            key,self.schema.label(key),kind,n,self.keys[key],key in self.schema.conflicts,
                            detail_table(key,kind)+".csv")
        self.summary["log_rows"] = sum(self.log_kinds.values())
        for key,n in sorted(self.keys.items()):
            self.tables.add("catalog","key subsystem name records crossed fields_exported",
                            key," | ".join(sorted(self.schema.classes[key[:2]])),self.schema.label(key),
                            n,self.cross[key],self.schema.exports[key])
        for (key,tag,size),n in sorted(self.types.items()):
            self.tables.add("record_type_counts","key tag_hex payload_size count",key,f"{tag:02x}",size,n)
        self.summary.update(record_families=len(self.keys),platdef_records=sum(n for k,n in self.keys.items() if k.startswith("0c")),
                            platdef_stitched=sum(n for k,n in self.cross.items() if k.startswith("0c")),
                            records_with_schema_label=sum(n for k,n in self.keys.items() if self.schema.label(k)),
                            schema_field_rows=sum(self.schema.exports.values()))
        self.progress("3/4: records, telemetry, events")

    @staticmethod
    def valid_frames(iterator):
        # prepare() already recorded the exact failure and size of the undecoded tail.
        while True:
            try:
                yield next(iterator)
            except (StopIteration,ValueError):
                return

    def decode(self,key,idx,field,b,clock,where):
        at,t,section,pos = where
        add = self.tables.add
        if key in ("0201","0202","0203","0204"):
            self.scan.append((key,field,b,where))
            if key in ("0201","0202"):
                self.routes.scan(key,field,b,where)
        if key in ("0c04","0c06","0c07"):
            if len(b)==(54 if key=="0c04" else 8):
                self.routes.state(key,idx,b,where)
            self.sensor(key,b,where)
        elif key=="0202" and ((field is None and len(b)==8) or (field==0 and len(b)==4)):
            self.gpi.append((t,at,section,pos,u(b[:4]),"snapshot" if field is None else "delta"))
        elif key=="1101" and len(b)==52:
            self.counters.statistics(where,idx,b)
            self.signal_counts[text(b[4:36])].append((at,*struct.unpack_from("<3I",b,36)))
        elif key=="0402":
            add("whea",WHERE+" marker_hex nonzero_after_marker payload_hex",*where,b[:4].hex(),any(b[4:]),b.hex())
        elif key in ("0102","0108","0112","0e07","0e08","0e09","0e0a") and len(b)<=8:
            add("settings",WHERE+" key name value_unsigned value_hex",*where,key,self.schema.label(key),u(b),b.hex())
        elif key in ("2201","2204") and not len(b)%2 and any(b):
            for i,(value,) in enumerate(struct.iter_unpack("<H",b)):
                if value:
                    add("web_counts",WHERE+" key index raw_u16",*where,key,i,value)
                    names = self.schema.web_names[key,i]
                    labels = {label for _,label in names}
                    status = ("conflict" if len(labels)>1 else "agreed" if len({s for s,_ in names})>1
                              else "single_schema" if names else "unknown")
                    add("web_labels",WHERE+" key index raw_u16 status agreed_label candidates_json",
                        *where,key,i,value,status,names[0][1] if status=="agreed" else "",
                        json.dumps(names,ensure_ascii=False))
                    matches = [(s,v) for s,v in names if self.schema.web_widths.get((key,s))==len(b)//2]
                    add("ilo/web_candidates",WHERE+" key index raw_u16 field_count status "
                        "width_matched_section width_matched_candidate",*where,key,i,value,len(b)//2,
                        status,*(matches[0] if len(matches)==1 else ("","")))
        elif key == "0d09" and len(b)>=26 and 26+b[25]<=len(b):
            wall = text(b[8:25])
            msg = b[26:26+b[25]].decode("utf-8","replace")
            delta = ""
            try:
                wall_time = dt.datetime.strptime(wall,"%m/%d/%Y %H:%M").replace(tzinfo=UTC)
                if at:
                    delta = round(clock.epoch(t)+60*self.args.wall_offset_minutes-wall_time.timestamp(),3)
            except ValueError:
                pass
            add("events",WHERE+" ilo_wall_minute candidate_event_id message rtc_minus_wall_minute_s metadata_hex",
                *where,wall,u(b[4:8]),msg,delta,b[:4].hex())
            self.events.append((t,at,wall,msg,section,pos,delta))
        elif key in ("1102","1103","1104"):
            match = SIGNAL.search(b)
            if match:
                tick = float(match[3])
                name,state = match[1].decode(),match[2].decode()
                self.counters.pending[idx].append((where,name,state))
                self.signals.append((tick,clock.at(tick),name,state,section,pos))
                add("internal_signals","utc_estimated tick_seconds signal transition section offset header_tick event_index category",
                    clock.at(tick),tick,name,state,section,pos,t,idx,self.schema.label(key))
        elif key in ("0e03","0e04") and len(b)==2:
            self.power.append((t,at,key,u(b),section,pos))
            add("power",WHERE+" metric value_w_assumed",*where,self.schema.label(key),u(b))
        elif key=="0303" and len(b)==18:
            handle,ts,raw,current,minimum,maximum,x,y = struct.unpack("<HI6H",b)
            # Compare a candidate JEDEC TSOD reading with the next integer field.
            tsod = tsod_c(raw)
            matches = math.floor(tsod)==current
            self.dimm_samples.sample(where,idx,handle,ts,raw,math.floor(tsod),current,minimum,maximum,x,y)
            slots = self.dimms[handle]
            slot = next(iter(slots)) if len(slots)==1 else ""
            self.dimm_temps[handle].append((current,matches))
            add("dimm_temperatures",WHERE+" instance handle slot embedded_unix_candidate raw6 current8_candidate min10 max12 word14 word16 tsod_c_est agrees_with_integer",
                *where,idx,handle,slot,ts,raw,current,minimum,maximum,x,y,tsod,matches)
        elif key=="0104" and len(b)==4:
            self.boot_markers.append((t,at,u(b),section,pos))
            add("boot_markers",WHERE+" embedded_unix embedded_utc",*where,u(b),iso(u(b)))
        elif key=="020b" and len(b)==148:
            v = struct.unpack("<37I",b)
            self.i2c[v[0]].append((at,v[1],v[2],v[9],v[11],v[17]))
        elif key=="1f01" and len(b)==16:
            up,sleep = struct.unpack("<QQ",b)
            if self.cores:
                dt_up,dt_sleep = up-self.cores[0],sleep-self.cores[1]
                if 0<=dt_sleep<=dt_up and dt_up>0:
                    add("ilo_cpu",WHERE+" elapsed_us_candidate sleep_us_candidate busy_pct_est",
                        *where,dt_up,dt_sleep,round(100*(1-dt_sleep/dt_up),3))
            self.cores = [up,sleep]
        elif key=="0d04" and b"\0" in b:
            name,_,value = b.partition(b"\0")
            self.ev[text(name)].append((t,at,value,section,pos))
        elif key=="0301" and len(b)>=352 and b[2]==12:
            import binascii
            add("spd",WHERE+" instance type year_bcd week_bcd serial_hex part crc_base_ok crc_module_ok",
                *where,idx,"DDR4",b[323:324].hex(),b[324:325].hex(),b[325:329].hex(),text(b[329:349]),
                binascii.crc_hqx(b[:126],0)==u(b[126:128]),binascii.crc_hqx(b[128:254],0)==u(b[254:256]))
        elif key=="2501" and len(b)%8==0:
            for code,stamp in struct.iter_unpack("<II",b):
                add("post_codes",WHERE+" port84_hex embedded_unix embedded_utc",*where,f"{code:08x}",stamp,iso(stamp))
        elif key=="0d03" and b.startswith(b"CPER") and len(b)>=128:
            add("cper",WHERE+" sections severity declared_bytes timestamp_bcd_hex flags payload_size",
                *where,u(b[10:12]),u(b[12:16]),u(b[20:24]),b[24:32].hex(),u(b[104:108]),len(b))
        elif key in ("0e01","0e05","0e06","1502","1503","1313","1316","1b02","3302","2006"):
            msg = text(b)
            add("messages",WHERE+" key category message",*where,key,self.schema.label(key),msg)
            self.notes.append((t,at,key,msg,section,pos))
        elif key.startswith("31") and len(b)>=8:
            self.power_registers.append((key,b,where))
            if key=="31000004" and len(b)>=27 and b[1:5]==b"\x01\x00\x00\x04":
                registers = struct.unpack_from("<4H",b,19)
                self.efuse.append((t,at,section,pos,*registers))
                add("efuse",WHERE+" status79_hex reg8b reg8c reg8d fault_id",
                    *where,f"0x{registers[0]:04x}",*registers[1:],b[0])
            add("register_snapshots",WHERE+" key label fault_id device_type class byte bit register_bytes reg_data_hex",
                *where,key,self.schema.label(key),*b[:6],b[8:8+b[5]].hex())

    def sensor(self,key,b,where):
        sub = int(key[2:],16)
        flag = raw2 = error = init = state = driver = value = unit = ""
        if sub==4 and len(b)==54:
            eid,state,init,error,raw = struct.unpack_from("<HBBii",b)
        elif sub in (6,7) and len(b)==8:
            eid,raw,raw2,flag = struct.unpack("<HhhH" if sub==6 else "<4H",b)
        else:
            return
        kind,name = self.unique.get(eid,(None,""))
        if sub==7:
            driver = self.unique.get(raw2,(None,""))[1]
            self.pwm[eid,raw2] += 1
            if 0<=raw<=255:
                value,unit = round(raw*100/255,2),"PWM_pct_est"
        elif kind==12 and sub==6:
            if raw>=0 and "CPU" not in name:
                value,unit = raw/100,"degC_est"
            else:
                unit = "signed_thermal_raw"
        elif kind==12 and sub==4:
            value,unit = raw,"degC_integer_est"
        elif kind in (15,18) and sub==4 and (name.startswith("Power Supply ") or name=="Power Meter"):
            value,unit = raw*5,"W_est"
        if (sub==6 and flag not in (0,1)) or (sub==4 and error!=0):
            meaning = f"{name} id={eid} sub={sub} raw={raw}, status={flag}, error={error}"
            self.exceptions.append((where[1],where[0],"sensor",meaning,where[2],where[3]))
            self.tables.add("sensor_exceptions",WHERE+" name entity_id subtype raw1 raw2 status error",
                            *where,name,eid,sub,raw,raw2,flag,error)
        self.tables.add("telemetry",WHERE+" subtype entity_id sensor_name raw1 raw2 status state initialized error driver_name_candidate value unit",
                        *where,sub,eid,name,raw,raw2,flag,state,init,error,driver,value,unit)
        self.samples[eid,sub].append((where[1],where[0],value,unit,flag,raw,raw2,where[2],where[3]))

    def run(self):
        from ahs_report import finish
        try:
            self.prepare()
            self.index()
            finish(self)
            self.tables.flush()
            if self.args.verify and not self.totals["unframed_log_bytes"]:
                from ahs_verify import verify
                self.summary.update(verify(self.out))
            self.progress("4/4: complete" if not self.issues else "4/4: partial; see warnings")
        finally:
            self.tables.close()
        return 2 if self.issues else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ahs",type=Path)
    p.add_argument("output",nargs="?",type=Path,help="New or empty output directory")
    p.add_argument("--max-mib",type=int,default=256,help="Total unpacking limit (default 256 MiB)")
    p.add_argument("--verify",action="store_true",help="Reconstruct all dated logs from records.csv and compare bytes")
    p.add_argument("--correlate",action="store_true",help="Also generate the optional v1.3 power incident comparisons")
    p.add_argument("--tick-offset",type=float,help="Override RTC: Unix time minus device tick")
    p.add_argument("--wall-offset-minutes",type=int,default=0,help="iLO text time east of UTC, for comparison only")
    args = p.parse_args(argv)
    if not 1<=args.max_mib<=4096 or not -1439<=args.wall_offset_minutes<=1439:
        p.error("invalid size limit or wall offset")
    if args.tick_offset is not None and not math.isfinite(args.tick_offset):
        p.error("invalid tick offset")
    if not args.ahs.is_file():
        p.error("input file not found")
    out = args.output or args.ahs.with_suffix(".decoded")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        p.error("output must be a new or empty directory")
    try:
        out.mkdir(parents=True,exist_ok=True)
        result = Decoder(args.ahs,out,args).run()
    except (OSError,ValueError,zlib.error) as exc:
        print(f"Stopped: {exc}",file=sys.stderr)
        return 2
    print(out.resolve())
    return result


if __name__=="__main__":
    raise SystemExit(main())
