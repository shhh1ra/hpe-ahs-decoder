import argparse
import binascii
import csv
import gzip
import hashlib
import json
import struct
import tempfile
import unittest
import uuid
import zlib
from collections import Counter
from pathlib import Path

from ahs_container import frames, sections, unpack
from ahs_report import parse_delta
from ahs_power import analyze, changes, flags, linear11, register_data
from ahs_schema import Tables, descriptors, identify
from ahs_verify import verify
from ahs_detail import cmos_time, factory, tsod_c
from ahs_memory import bdat, MEM4B
from ahs_memory import mrc_layout, DimmSamples
from ahs_archive import checksum
from ahs_boot import option, path_nodes
from ahs_dmi import fields, version
from ahs_firmware import gcd, engineering, cper_time
from ahs_platdef import expression, sdr, patch_bytes, comparison, predicates
from ahs_ilo import web, decode as ilo_decode, Counters
from ahs_routes import Routes, register_value, tail_parts
from ahs_pci import bars, walk, decode as pci_decode
from decode_ahs import Clock, main


def section(name, body):
    return struct.pack("<4s4xQ4x32s64x",b"ABJR",len(body),name.encode())+body


def frame(prefix,tick,b):
    return bytes.fromhex(prefix)+struct.pack("<IH",tick,len(b))+b


class FormatTests(unittest.TestCase):
    def collect(self):
        rows = []
        def add(table,header,*values):
            self.assertEqual(len(header.split()),len(values),table)
            rows.append((table,dict(zip(header.split(),values))))
        return rows,add

    def test_header_adler(self):
        h = section("sample",b"")[:112]
        data = h+struct.pack("<I",zlib.adler32(h))
        self.assertTrue(checksum(data)[2])
        self.assertFalse(checksum(b"Z"+data[1:])[2])

    def test_partial_status_records(self):
        b = bytearray(208)
        b[:4] = bytes.fromhex("ff02ffff")
        b[96:101] = bytes.fromhex("760051013b")
        b[143:147] = b"\xc3One"
        b[160:164] = bytes.fromhex("0a0d7700")
        b[176:179] = b"Two"
        parts = list(tail_parts(bytes(b)))
        self.assertEqual([x[:4] for x in parts],[(118,32,80,"One"),(119,160,0,"Two")])
        self.assertEqual(b"".join(x[-1] for x in parts),b[32:])
        self.assertFalse(list(tail_parts(b[:-1])))
        b[162] += 1
        self.assertFalse(list(tail_parts(b)))

    def test_register_sources(self):
        _,add = self.collect()
        routes = Routes(argparse.Namespace(tables=argparse.Namespace(add=add),platform_frames={}))
        routes.scan("0201",None,bytes(128),("",1,2,3))
        route = bytes.fromhex("0010030504")+bytes(11)
        self.assertEqual(register_value(route,routes.registers)[-1],4)
        routes.scan("0201",5,b"\x04",("",2,2,4))
        self.assertEqual(register_value(route,routes.registers)[-1],0)
        routes.scan("0202",1,bytes([0,2,0,0]),("",2,3,5))
        self.assertIsNone(register_value(route,routes.registers))
        gpi = bytes.fromhex("00800129")+bytes(12)
        self.assertEqual(register_value(gpi,routes.registers)[-1],1)
        routes.scan("0202",1,b"\xff",("",2,3,6))
        self.assertIsNone(register_value(gpi,routes.registers))

    def test_chif_sparse_updates(self):
        rows,add = self.collect()
        c = Counters(add)
        c.section(10)
        for i in range(2):
            c.update_chif(("",10+i,1,i),"0401","",struct.pack("<5I",0,0,9,8,0))
            if not i:
                c.update_chif(("",11,1,1),"0406",4,struct.pack("<5I",0,0,0,9,8)+bytes(36))
                c.update_chif(("",11,1,2),"0407",2,struct.pack("<II",2,9)+bytes(28))
        c.section(12)
        sums = [r for t,r in rows if t=="ilo/chif_totals"]
        self.assertEqual(len(sums),2)
        self.assertTrue(all(r["channels_match"] and r["requests_match"] for r in sums))
        self.assertEqual(sums[-1]["updated_services"],0)
        self.assertFalse(c.channels)
        self.assertFalse(c.services)

    def test_event_bounds(self):
        rows,add = self.collect()
        c = Counters(add)
        for i in range(2):
            c.statistics(("",10+i,1,i*10),5,struct.pack("<I32s4I",5,b"EVT_FOO",0,0,i,0))
            c.pending[5].append((("",10+i,1,i*10+1),"FOO","Pulsed"))
        c.unpaired()
        self.assertTrue(rows[-2][1]["counts_match"])
        self.assertEqual(rows[-1][1]["next_section"],"")

    def test_sdr_coefficients(self):
        rows,add = self.collect()
        raw = bytearray(64)
        raw[2:5] = bytes.fromhex("51013b")
        raw[24:30] = bytes.fromhex("ffc0018000f2")
        sdr(add,1,2,3,raw,0,"status")
        r = rows[-1][1]
        self.assertEqual((r["m"],r["b"],r["r_exp"],r["b_exp"]),(-1,-511,-1,2))

    def test_comparison_hypotheses(self):
        rows,add = self.collect()
        data = bytes.fromhex("20ec0720a9023a13040236fe")
        tokens,status,_,value = expression(data,{},{},{})
        form = comparison(tokens)
        self.assertEqual(form,(19,(236,7,169,2),"36",2))
        self.assertIsNone(value)
        d = argparse.Namespace(tables=argparse.Namespace(add=add))
        records = [("05ec",0,bytes.fromhex("ec092300a00100a900"),None)]
        predicates(d,1,records,[(208,form,0)])
        self.assertEqual(rows[0][1]["left_candidate"],1)
        self.assertIn(">=",json.loads(rows[0][1]["compatible_relations_json"]))
        predicates(d,1,records*2,[(208,form,0)])
        self.assertEqual(len(rows),1)

    def test_dimm_batches(self):
        rows,add = self.collect()
        d = DimmSamples(add)
        for i,(tick,idx,a) in enumerate([(10,0,10),(11,1,128),(12,0,10)]):
            d.sample(("",tick,1,i),idx,2+idx,1000,160,10,9,0,20,a,10)
        d.flush()
        batches = [r for t,r in rows if t.endswith("batches")]
        self.assertEqual([r["matching_readings"] for r in batches],[2,1])
        self.assertEqual(rows[1][1]["selected_offset_candidate"],16)

    def test_boot_option(self):
        name = b"Disk\0\0"
        head = bytes.fromhex("01000a00")+bytes(10)+struct.pack("<H",len(name))+name
        path = bytes.fromhex("01010600031c7fff0400")
        load = struct.pack("<IH",1,len(path))+"Диск\0".encode("utf-16le")+path+b"extra"
        raw = head+struct.pack("<H",len(load))+load
        entry = option(raw)
        self.assertEqual(entry[:2],("Disk","Диск"))
        self.assertEqual(entry[7][0][-1],{"device":28,"function":3})
        self.assertEqual(entry[8:10],("complete",b"extra"))
        self.assertEqual(option(raw[:-6])[8],"partial")
        self.assertIsNone(option(raw[:23]))
        self.assertEqual(path_nodes(bytes.fromhex("01010000"))[1],"invalid_node_length")
        self.assertEqual(path_nodes(path+b"x")[1],"bytes_after_end")

    def test_efi_partition_and_file(self):
        ident = uuid.uuid4()
        hd = struct.pack("<BBHIQQ16sBB",4,1,42,3,2048,8192,ident.bytes_le,2,2)
        filename = "\\EFI\\example.efi\0".encode("utf-16le")
        data = hd+struct.pack("<BBH",4,4,len(filename)+4)+filename+bytes.fromhex("7fff0400")
        nodes,status = path_nodes(data)
        self.assertEqual(status,"complete")
        self.assertEqual(nodes[0][-1]["signature"],str(ident))
        self.assertEqual(nodes[1][-1]["path"],"\\EFI\\example.efi")
        self.assertEqual(b"".join(row[3] for row in nodes),data)

    def test_dmi_field_boundaries(self):
        raw = bytes.fromhex("ed0907000200010203")
        parts = list(fields(raw,["Test","Part","Number"]))
        self.assertEqual([x[-1] for x in parts],[2,"Test","Part","Number"])
        self.assertEqual(b"".join(x[3] for x in parts),raw[4:])
        self.assertEqual(list(fields(raw[:5],[]))[0][1],"unmapped")
        self.assertEqual(version(7,bytes.fromhex("03040102e807")+bytes(6)),"v3.04 (01/02/2024)")

    def test_gcd_inclusive(self):
        rows,add = self.collect()
        w = ("",0,1,2)
        data = [("13f5",0,struct.pack("<5Q",2,12,4,0,8),w),
                ("13f6",0,struct.pack("<4Q",0,0,3,0),w),
                ("13f6",1,struct.pack("<4Q",2,4,11,0),w)]
        gcd(add,data)
        self.assertTrue(rows[-1][1]["counts_match"])
        gcd(add,data[:-1])
        self.assertEqual(rows[-1][1]["counts_match"],"")

    def test_engineering_bounds(self):
        rows,add = self.collect()
        b = bytearray(202)
        struct.pack_into("<HIII",b,10,1,0,2,208)
        struct.pack_into("<II",b,128,200,8)
        engineering(add,bytes(b),("",0,0,0))
        self.assertEqual(rows[-1][1]["available"],2)
        self.assertEqual(rows[-1][1]["status"],"partial")
        self.assertEqual(cper_time(bytes.fromhex("2510140129012420")),"2024-01-29T14:10:25")
        self.assertEqual(cper_time(bytes.fromhex("ff10140129012420")),"")

    def test_platdef_opcodes(self):
        data = bytes.fromhex("083a020120402a39010030fe")
        tokens,status,formula,result = expression(data,{1:"flag"},{1:1},{(2,8):127})
        self.assertEqual((status,result),("parsed",1))
        self.assertIn("flag",formula)
        self.assertEqual(b"".join(bytes.fromhex(x[-1]) for x in tokens),data)
        self.assertEqual(expression(bytes.fromhex("23024100013a0502fe"),{},{},{(5,"A",1):5})[-1],5)
        for raw in ("30","3900","230741","3a0302","00fe01","ff","fe"):
            self.assertNotEqual(expression(bytes.fromhex(raw),{},{},{})[1],"parsed")

    def test_sdr_bounds(self):
        rows,add = self.collect()
        raw = bytes.fromhex("010051031c2000020301076f00000000c3")+b"CPU"+bytes(13)
        sdr(add,1,2,3,raw,0,"end_tail")
        self.assertEqual(rows[0][1]["label"],"CPU")
        sdr(add,1,2,3,raw[:-1],0,"end_tail")
        self.assertEqual(len(rows),1)

    def test_mrc_partition(self):
        rows,add = self.collect()
        raw = bytes(range(256))*102+bytes(24)
        mrc_layout(add,"test",raw,{})
        regions = [row for table,row in rows if table=="mrc/regions"]
        buf = bytearray()
        for r in regions:
            self.assertEqual(len(buf),r["block_offset"])
            buf.extend(bytes.fromhex(r["raw_hex"]))
        self.assertEqual(buf,raw)

    def test_web_group(self):
        rows,add = self.collect()
        d = argparse.Namespace(tables=argparse.Namespace(add=add),web_group=[])
        for last in (1,2):
            for i,k in enumerate(("2201","2204","2202","2203")):
                web(d,k,struct.pack("<5H",1,1,0,0,0) if i==3 else b"\x01\0",
                    ("",100+int(i==3),last if i==3 else 1,i))
        self.assertEqual(len(rows),1)
        self.assertTrue(rows[0][1]["replies_match"])

    def test_patch_alternatives(self):
        rows,add = self.collect()
        def patch(ident,val):
            return bytes([240,3,ident,0])+bytes(28)+struct.pack("<4HB",1,1,7,0x1004,val)
        d = argparse.Namespace(tables=argparse.Namespace(add=add),
                               platform={(31,patch(2,8)):1,(31,patch(3,9)):1})
        patch_bytes(d,{1:bytes(32)+bytes([1,0,0,0])},parse_delta)
        self.assertEqual(rows[0][1]["nonzero_cfg_variants"],2)
        self.assertIsNone(rows[0][1]["nonzero_cfg_candidate"])
        self.assertIsNone(rows[0][1]["observed"])

    def test_peci_address_candidate(self):
        rows,add = self.collect()
        d = argparse.Namespace(tables=argparse.Namespace(add=add),
                               bus_dimms={(5,0xa4):(1,2,3)},dimms={2:{"DIMM"}})
        for address in (0x34,0xa4,0x6c):
            ilo_decode(d,"0210",0,bytes([5,address])+bytes(22),("",0,0,0))
        self.assertEqual([r["role_candidate"] for _,r in rows],["TSOD","SPD","SPD_page0"])
        self.assertEqual([r["dimm_candidate"] for _,r in rows],[2,2,""])

    def test_pci_header_and_chain(self):
        cfg = bytearray(320)
        struct.pack_into("<HHHH",cfg,0,0x8086,0x1234,7,16)
        cfg[8:12] = bytes.fromhex("01020304")
        cfg[44:48] = bytes.fromhex("3c10ea21")
        cfg[52] = 64
        cfg[64:66] = bytes([5,80])
        cfg[80:82] = bytes([16,64])
        self.assertEqual(walk(cfg,64)[1],"cycle")
        struct.pack_into("<I",cfg,256,1 | (1<<16) | (4092<<20))
        self.assertEqual(walk(cfg,256,True)[1],"outside_capture")
        struct.pack_into("<II",cfg,16,0x1234000c,1)
        self.assertEqual(list(bars(cfg,6)),[(0,"mem64",True,"0x11234000c","0x112340000")])
        d = argparse.Namespace(pci=Counter(),pci_previous={},tables=argparse.Namespace(add=lambda *x:None))
        pci_decode(d,bytes([9,3,0,0])+bytes(cfg),0,("",0,0,0))
        self.assertIn(("03:01.1","8086","1234","040302",1,"103c","21ea"),d.pci)

    def test_bdat_crc_and_truncation(self):
        data = bytearray(31+17+2+1+20+576)
        data[:16] = uuid.UUID(MEM4B).bytes_le
        struct.pack_into("<I",data,16,len(data))
        data[26:31] = bytes([1]*5)
        data[48:52] = bytes([1]*4)
        struct.pack_into("<H",data,20,binascii.crc_hqx(data,0))
        hdr = bytearray(48)
        struct.pack_into("<8sI4xH",hdr,0,b"BDATHEAD",48+len(data),4)
        struct.pack_into("<H",hdr,32,1)
        struct.pack_into("<I",hdr,44,48)
        records = {}
        def add(name, fields, *values):
            self.assertEqual(len(fields.split()),len(values))
            records[name] = values
        self.assertEqual(bdat(add,"sample",bytes(hdr+data),{}),"complete")
        self.assertEqual(records["bdat/schemas"][-2:],(True,"decoded"))
        self.assertIn("bdat/training",records)
        records.clear()
        data[-1] ^= 1
        bdat(add,"sample",bytes(hdr+data),{})
        self.assertEqual(records["bdat/schemas"][-1],"crc_mismatch")
        self.assertNotIn("bdat/training",records)
        self.assertEqual(bdat(add,"sample",bytes(hdr+data[:-1]),{}),"partial")
        self.assertEqual(records["bdat/schemas"][-2:],("","partial"))

    def test_factory_repeated_nodes_and_dtd(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = argparse.Namespace(out=Path(tmp),tables=Tables(Path(tmp)),issues=[])
            try:
                factory(d,1,b'<BC><MfgRecord a="b">x</MfgRecord><MfgRecord>y</MfgRecord></BC>')
                factory(d,2,b'<!DOCTYPE BC [<!ENTITY x "no">]><BC>&x;</BC>')
            finally:
                d.tables.close()
            self.assertEqual(len(d.issues),1)
            self.assertFalse((d.out/"factory/0002_bcert.xml").exists())
            with (d.out/"factory/elements.csv").open(encoding="utf-8-sig") as f:
                self.assertEqual([r["path"] for r in csv.DictReader(f)],
                                 ["/BC[1]","/BC[1]/MfgRecord[1]","/BC[1]/MfgRecord[2]"])

    def test_cmos_time(self):
        data = bytearray(128)
        data[:12] = bytes.fromhex("273903080615021512262602")
        data[50] = 0x20
        self.assertEqual(cmos_time(data),"2026-12-15T06:03:27")
        data[0] = 0x6a
        self.assertEqual(cmos_time(data),"")

    def test_tsod(self):
        self.assertEqual(tsod_c(0x4070),7)
        self.assertEqual(tsod_c(0x1ffc),-0.25)
        self.assertEqual(tsod_c(0xe021),2.0625)

    def test_pmbus(self):
        self.assertEqual(linear11(0xe0c3), 12.1875)
        self.assertEqual(linear11(0xffff), -0.5)
        self.assertEqual(flags(0x1101), "NONE_OF_THE_ABOVE|UNKNOWN|MFR_SPECIFIC")
        self.assertEqual(flags(0x0002), "CML")
        b = bytes([0,4,1,0,0,49,0,0])+bytes(49)
        self.assertEqual(register_data("31010000", b), bytes(49))
        self.assertIsNone(register_data("31010100", b))
        self.assertIsNone(register_data("31010000", b[:-1]))

    def test_scan_state(self):
        rows = [("0202", None, bytes(8), ()),
                ("0202", 0, bytes.fromhex("00000002"), ()),
                ("0202", 1, bytes(3), ()),
                ("0202", None, bytes.fromhex("0000000200000000"), ()),
                ("0202", None, bytes(8), ())]
        self.assertEqual(list(changes(rows)), [
            ("0202", 0, 0, 1 << 25, (), "delta"),
            ("0202", 0, 1 << 25, 0, (), "snapshot")])

    def test_power_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            tables = Tables(Path(tmp))
            self.addCleanup(tables.close)
            def sample(t, v):
                return ("0202", 0, struct.pack("<I", v), ("", t, 1, t))
            d = argparse.Namespace(tables=tables, summary={}, power_registers=[], samples={}, efuse=[],
                scan=[sample(1,0), sample(93,1<<25), sample(125,0)],
                signals=[(100.2,"","HOSTPWR_TRANSITION_OFF","Pulsed"),
                         (125.1,"","HOSTPWR_TRANSITION_OFF","Pulsed"),
                         (100.1,"","EXPBUS_INT_SBRIDGE_ACPI","Raised"),
                         (107.4,"","EXPBUS_INT_VRD_ALERT","Raised"),
                         (107.6,"","HOSTPWR_TRANSITION_ON","Pulsed"),
                         (137.7,"","HOSTPWR_TRANSITION_ON","Pulsed"),
                         (154.1,"","HOSTPWR_TRANSITION_ON","Pulsed")])
            analyze(d, [(1,[100.2,125.1])], True)
            tables.close()
            self.assertEqual(d.summary["power_cycle_count"], 2)
            self.assertEqual(d.summary["power_timing"][0][1:], (1,32,32,32))
            with (Path(tmp)/"power_cycles.csv").open(encoding="utf-8-sig") as f:
                one, two = csv.DictReader(f)
            self.assertEqual(one["vrd_lead_to_on_ms"], "200")
            self.assertEqual(one["acpi_lead_ms"], "100")
            self.assertEqual(two["on_tick"], "137.7")
            self.assertEqual(two["vrd_lead_to_on_ms"], "")
            self.assertEqual(two["xreg_same_tick"], "False")

    def test_short_section(self):
        for raw in [b"",b"ABJR",section("test",b"abc")[:-1]]:
            with self.assertRaises(ValueError):
                list(sections(raw))

    def test_crc_and_size(self):
        gz = gzip.compress(b"abcdefgh")
        for data,limit in [(gz,7),(gz[:-1],100),(gz[:-8]+bytes(8),100)]:
            s = next(sections(section("x",data)))
            with self.assertRaises((ValueError,zlib.error)):
                unpack(s,limit)

    def test_unknown_and_truncated_frames(self):
        for raw in [b"\x00"*32,frame("290102",123,b"xy")[:-1]]:
            with self.assertRaises(ValueError):
                list(frames(raw))

    def test_dictionary(self):
        long = bytes.fromhex("840e030024020100")+b"Power Average".ljust(88,b"\0")
        short = bytes.fromhex("923100000400000005000300")+b"EFUSE1_PF".ljust(32,b"\0")
        self.assertEqual([(i,n) for i,h,n in descriptors(long+short)],[(0,"Power Average"),(96,"EFUSE1_PF")])
        self.assertEqual(identify(bytes.fromhex("27010031000004")),("31000004","",None))
        self.assertEqual(identify(bytes.fromhex("25020404")),("0204","",4))
        self.assertEqual(identify(bytes.fromhex("6b00000c0701")),("0c07",1,None))

    def test_delta(self):
        value = bytes(32)+bytes.fromhex("7b000100090098100200000000000000")
        self.assertEqual(parse_delta(value),(123,[(9,152,b"\x02")]))
        with self.assertRaises(ValueError):
            parse_delta(value[:-8])

    def test_rtc(self):
        clock = Clock([(10,1000),(20,1011)],None)
        self.assertEqual(clock.epoch(11),1001)
        self.assertEqual(clock.epoch(19),1010)
        self.assertEqual(clock.at(300),"")
        self.assertEqual(Clock([],5).epoch(12),17)

    def test_cross_member_and_roundtrip(self):
        rtc = frame("2b00000103",200,struct.pack("<I",1797000000))
        measurement = frame("6b00000c0600",201,struct.pack("<HhhH",2,1234,1000,1))
        # Split the prefix, then the payload, across three gzip members.
        data = b"".join(gzip.compress(v) for v in [rtc+measurement[:1],measurement[1:14],measurement[14:]])
        blob = section("0000001-2026-12-01.zbb",data)
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/"source.ahs"
            out = Path(tmp)/"decoded"
            src.write_bytes(blob)
            self.assertEqual(main([str(src),str(out),"--verify"]),0)
            report = json.loads((out/"summary.json").read_text(encoding="utf-8"))
            self.assertEqual(report["verified_records"],2)
            self.assertEqual(report["crossed_members"],1)
            self.assertEqual(report["telemetry_rows"],1)
            self.assertEqual(report["log_rows"],2)
            self.assertFalse(report["correlate"])
            with (out/"log.csv").open(encoding="utf-8-sig") as f:
                self.assertEqual([r["key"] for r in csv.DictReader(f)],["0103","0c06"])
            self.assertEqual(src.read_bytes(),blob)
            with (out/"records.csv").open("a",encoding="utf-8") as f:
                f.write(",,0,99,,,,,0,\n")
            with self.assertRaises(ValueError):
                verify(out)

    def test_partial_log_is_preserved(self):
        good = frame("290102",123,b"ok")
        damaged = good+b"\x00\x01"
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)/"partial.ahs"
            src.write_bytes(section("0000001-2026-12-01.zbb",gzip.compress(damaged)))
            out = Path(tmp)/"out"
            self.assertEqual(main([str(src),str(out)]),2)
            self.assertEqual(json.loads((out/"summary.json").read_text())["unframed_log_bytes"],2)
            self.assertEqual(next((out/"sections").glob("*.bin")).read_bytes(),damaged)


if __name__=="__main__":
    unittest.main()
