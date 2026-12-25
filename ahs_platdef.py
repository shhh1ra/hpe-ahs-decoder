"""Observed PlatDef stack expressions. Never execute embedded code or perform I/O."""
from __future__ import annotations

import json
import re
import struct
from collections import defaultdict

from ahs_schema import text


OPS = {0x2a:"&",0x30:"AND",0x31:"OR",0x32:"NOT",0x35:"op35",
       0x36:"op36",0x37:"==",0x38:"!="}
CALLS = {2:"MEMID?",3:"GPI?",5:"EV?",16:"PCI?",17:"entity?",18:"option?",19:"SMBIOS?",21:"I2C?"}


def single(values):
    return next(iter(values)) if len(values)==1 else None


def inputs(d):
    values = defaultdict(set)
    for key,field,b,_ in d.scan:
        if key=="0201" and ((field is None and len(b)==128) or (field is not None and len(b)==1)):
            for i,v in enumerate(b,field or 0):
                values[2,i].add(v)
        if key=="0202" and ((field is None and len(b)==8) or (field is not None and len(b)==4)):
            raw = int.from_bytes(b,"little")
            for i in range(len(b)*8):
                values[3,(field or 0)*32+i].add((raw>>i)&1)
    for name,rows in d.ev.items():
        variants = {row[2] for row in rows}
        if len(variants)==1:
            for i,v in enumerate(next(iter(variants))):
                values[5,name,i].add(v)
    return {k:single(v) for k,v in values.items()}


def binary(op,a,b):
    if not isinstance(a,int) or not isinstance(b,int):
        return None
    return {0x2a:a&b,0x30:int(bool(a and b)),0x31:int(bool(a or b)),
            0x37:int(a==b),0x38:int(a!=b)}.get(op)


def expression(data, names, flags, values):
    stack, tokens = [], []
    pos = 0
    while pos<len(data):
        start = pos
        op = data[pos]
        pos += 1
        ref = fn = arity = ""
        val = None
        if op==0xfe:
            tokens.append((start,"fe","end","","","","",len(stack),"fe"))
            if pos!=len(data) or len(stack)!=1:
                return tokens,"invalid_end","",None
            return tokens,"parsed",*stack[0]
        if op<0x20:
            val,label = op,str(op)
        elif op in (0x20,0x21,0x22,0x23,0x39,0x3a):
            n = {32:1,33:2,34:4,35:1,57:2,58:2}[op]
            if pos+n>len(data):
                return tokens,"partial_operand","",None
            raw = data[pos:pos+n]
            pos += n
            if op==0x23:
                n = raw[0]
                if pos+n>len(data):
                    return tokens,"partial_string","",None
                val = text(data[pos:pos+n])
                label = json.dumps(val,ensure_ascii=False)
                pos += n
            elif op==0x39:
                ref = int.from_bytes(raw,"little")
                label = f"ref({ref}:{names.get(ref,'')})"
                val = flags.get(ref)
            elif op==0x3a:
                fn,arity = raw
                if arity>len(stack):
                    return tokens,"call_underflow","",None
                args = stack[len(stack)-arity:]
                del stack[len(stack)-arity:]
                label = CALLS.get(fn,f"fn{fn:02x}")+"("+", ".join(x[0] for x in args)+")"
                val = values.get((fn,*(x[1] for x in args)))
            else:
                val = int.from_bytes(raw,"little")
                label = hex(val)
        elif op in OPS:
            if len(stack)<(1 if op==0x32 else 2):
                return tokens,"operator_underflow","",None
            right,b = stack.pop()
            if op==0x32:
                label = f"NOT({right})"
                val = int(not b) if isinstance(b,int) else None
            else:
                left,a = stack.pop()
                label = f"({left} {OPS[op]} {right})"
                val = binary(op,a,b)
        else:
            return tokens,f"unknown_{op:02x}","",None
        if len(label)>8192 or len(tokens)>=1024:
            return tokens,"limit","",None
        stack.append((label,val))
        token = OPS.get(op,"call" if op==58 else "reference" if op==57 else "string" if op==35 else "literal")
        tokens.append((start,f"{op:02x}",token,ref,fn,arity,val,len(stack),data[start:pos].hex()))
    return tokens,"missing_end","",None


def sdr(add,sec,offset,eid,b,p,origin):
    if p+5>len(b) or b[p+2]!=0x51 or b[p+3] not in (1,3):
        return
    r = b[p:p+5+b[p+4]]
    full = r[3]==1
    label = 47 if full else 16
    if len(r)!=5+r[4] or len(r)<=label:
        return
    n = r[label]&31
    if label+1+n>len(r):
        return
    name = text(r[label+1:label+1+n]) if r[label]>>6==3 else ""
    add("platform/sdr","section offset entity_id origin payload_offset sdr_id version_hex type bytes owner "
        "owner_lun channel sensor_number entity instance logical sensor_type event_type init capabilities "
        "assert_mask deassert_mask reading_mask id_encoding id_length label matches_name raw_hex",
        sec,offset,eid,origin,p,int.from_bytes(r[:2],"little"),hex(r[2]),r[3],len(r),r[5],r[6]&3,r[6]>>4,
        r[7],r[8],r[9]&127,bool(r[9]&128),*(r[12:14] if full else r[10:12]),
        *(r[10:12] if full else ("","")),
        *(struct.unpack_from("<3H",r,14) if full else ("","","")),r[label]>>6,n,name,
         name==text(b[16:32]) if origin=="status" else "",r.hex())
    if full:
        def signed(value,width):
            return value-(1<<width) if value&(1<<(width-1)) else value
        m = signed(r[24]|((r[25]&0xc0)<<2),10)
        intercept = signed(r[26]|((r[27]&0xc0)<<2),10)
        add("platform/sdr_full","section offset entity_id origin payload_offset sdr_id label "
            "analog_format rate modifier_relation percent base_unit modifier_unit linearization "
            "m b tolerance accuracy accuracy_exp direction r_exp b_exp reading_flags nominal_raw "
            "normal_max_raw normal_min_raw sensor_max_raw sensor_min_raw unr_raw uc_raw unc_raw "
            "lnr_raw lc_raw lnc_raw positive_hysteresis negative_hysteresis oem",
            sec,offset,eid,origin,p,int.from_bytes(r[:2],"little"),name,r[20]>>6,(r[20]>>3)&7,
            (r[20]>>1)&3,r[20]&1,r[21],r[22],r[23]&127,m,intercept,r[25]&63,
            (r[27]&63)|((r[28]>>4)<<6),(r[28]>>2)&3,r[28]&3,signed(r[29]>>4,4),
            signed(r[29]&15,4),*r[30:44],r[46])


def comparison(tokens):
    """Recognize only a single call with literal arguments followed by a comparison."""
    if len(tokens)<5 or tokens[-4][2]!="call" or tokens[-2][1] not in ("35","36","37"):
        return None
    call = tokens[-4]
    literals = tokens[:-4]+[tokens[-3]]
    if call[5]!=len(tokens)-4 or not all(t[2]=="literal" and isinstance(t[6],int) for t in literals):
        return None
    return call[4],tuple(t[6] for t in literals[:-1]),tokens[-2][1],tokens[-3][6]


def predicates(d,sec,records,forms):
    """Check possible relational operators, independently of the expression evaluator."""
    facts = defaultdict(set)
    for eid,(call,arguments,op,limit),observed in forms:
        if call==17 and op=="37" and observed==1:
            facts[arguments].add((eid,limit))
    for eid,(call,args,op,limit),observed in forms:
        if op not in ("35","36"):
            continue
        if call==19 and len(args) in (1,4) and args[0]==236:
            bodies = [b[:b[1]] for k,_,b,_ in records if k=="05ec" and len(b)>=4 and b[0]==236
                      and 4<=b[1]<=len(b)]
            if not bodies or len({b[2:4] for b in bodies})!=len(bodies):
                continue
            if len(args)==4:
                _,pos,needle,width = args
                if width not in (1,2,4) or any(pos+width>len(b) for b in bodies):
                    continue
                bodies = [b for b in bodies if int.from_bytes(b[pos:pos+width],"little")==needle]
            left = len(bodies)
            basis = "type236_count_candidate"
            refs = [int.from_bytes(b[2:4],"little") for b in bodies]
        elif call==17 and len(args)==1:
            left = single({v for _,v in facts[args]})
            if left is None:
                continue
            basis = "inferred_from_op37"
            refs = sorted(i for i,_ in facts[args])
        else:
            continue
        matches = [label for label,value in (("<",left<limit),("<=",left<=limit),(">",left>limit),
                   (">=",left>=limit),("==",left==limit),("!=",left!=limit)) if int(value)==observed]
        d.tables.add("platform/predicates","section entity_id function_hex arguments_json basis "
                     "handles_or_expressions_json left_candidate opcode_hex right observed "
                     "compatible_relations_json",sec,eid,hex(call),json.dumps(args),basis,
                     json.dumps(refs),left,op,limit,observed,json.dumps(matches))


def table_layout(d,patches):
    from ahs_routes import fragments
    add = d.tables.add
    for sec,records in d.platform_frames.items():
        regular = {}
        extras = []
        heads = []
        for offset,sub,idx,b in records:
            eid = int.from_bytes(b[2:4],"little")
            add("platform/frames","section offset subtype instance entity_id record_type name declared_bytes "
                "captured_bytes word4 entity_code_candidate entity_instance_candidate byte8 byte9 tail_hex",
                sec,offset,sub,idx,eid,b[0],text(b[16:32]),b[1]*16,len(b),int.from_bytes(b[4:6],"little"),
                *b[6:10],b[16*b[1]:].hex())
            if sub==20:
                sdr(add,sec,offset,eid,b,144,"status")
            if sub==33 and 32<=b[1]*16<len(b):
                tail = b[b[1]*16:]
                for m in re.finditer(rb"[\x20-\x7e]{5,}",tail):
                    add("platform/end_strings","section offset payload_offset value",sec,offset,
                        b[1]*16+m.start(),text(m[0]))
                for m in re.finditer(rb"\x51[\x01\x03]",tail):
                    if m.start()>=2:
                        sdr(add,sec,offset,eid,b,b[1]*16+m.start()-2,"end_tail")
            if sub==11 and len(b)>=96:
                heads.append((offset,b))
            if eid>=0xe000 and sub!=33:
                extras.append(b)
            else:
                regular[eid] = (sub,b[1]*16)
        if len(heads)!=1 or len(regular)+len(extras)!=len(records) or 65535 not in regular:
            continue
        for off,sub,_,data in records:
            if sub==33:
                fragments(d,sec,off,data,regular,patches)
        offset,b = heads[0]
        count,size = struct.unpack_from("<II",b,72)
        if not 1<=count<=8192 or any(i>=count and i!=65535 for i in regular):
            continue
        # Account for the terminator as a record. Estimate missing sizes only
        # for runs adjacent to observed fixed-width types in this Gen9 layout.
        known = sum(width for sub,width in regular.values())
        widths = defaultdict(set)
        for sub,width in regular.values():
            widths[sub].add(width)
        missing = [i for i in range(1,count) if i not in regular]
        estimates = []
        last = None
        for i in range(1,count):
            if i in regular:
                last = regular[i][0]
                continue
            width = single(widths[last]) if last in (12,20,27) else None
            estimates.append(width)
            candidates = patches.get(i,{})
            add("platform/gaps","section table_offset missing_id preceding_subtype bytes_candidate "
                "patch_bytes_with_candidates highest_offset offsets_fit",
                sec,offset,i,last,width,len(candidates),max(candidates,default=""),
                max(candidates)<width if candidates and width is not None else "")
        total = known+sum(estimates) if None not in estimates else None
        add("platform/table_layout","section offset model word64 word66 word68_hex records_candidate "
            "bytes_candidate observed_regular extra_records missing_ids captured_regular_bytes "
            "size_with_estimates size_matches data80_hex",sec,offset,text(b[32:64]),
            *struct.unpack_from("<2H",b,64),b[68:72][::-1].hex(),count,size,len(regular),len(extras),
            len(missing),known,total,total==size if total is not None else "",b[80:96].hex())


def patch_bytes(d,stable,parse_delta):
    """Keep all alternatives at an offset. Never apply or merge conflicting patches."""
    data = defaultdict(lambda:defaultdict(list))
    for (sub,b),copies in d.platform.items():
        if sub!=31:
            continue
        try:
            cfg,entries = parse_delta(b)
        except ValueError:
            continue
        patch = int.from_bytes(b[2:4],"little")
        expr = stable.get(cfg,b"")
        observed = int.from_bytes(expr[32:36],"little") if len(expr)>=36 else None
        for i,(target,off,raw) in enumerate(entries):
            for j,v in enumerate(raw):
                data[target][off+j].append((patch,i,cfg,observed,v))
    for target,positions in sorted(data.items()):
        record = stable.get(target,b"")
        for pos,items in sorted(positions.items()):
            variants = {x[4] for x in items}
            enabled = {x[4] for x in items if x[3]}
            actual = record[pos] if pos<len(record) else None
            d.tables.add("platform/patch_bytes","target_id byte_offset observed variants candidate_if_unique "
                         "nonzero_cfg_variants nonzero_cfg_candidate matches_observed sources_json",
                         target,pos,actual,len(variants),single(variants),len(enabled),single(enabled),
                         actual==single(enabled) if actual is not None and len(enabled)==1 else "",
                         json.dumps(items,separators=(",",":")))
    return data


def export(d,stable,parse_delta):
    add = d.tables.add
    table_layout(d,patch_bytes(d,stable,parse_delta))
    names = {i:x[1] for i,x in d.unique.items()}
    flags = {i:int.from_bytes(b[32:36],"little") for i,b in stable.items()
             if len(b)>=48 and d.unique.get(i,(None,))[0]==26}
    values = inputs(d)
    forms = {}
    for (sub,b),copies in sorted(d.platform.items()):
        eid = int.from_bytes(b[2:4],"little")
        loc = eid,names.get(eid,"")
        if sub==12 and len(b)>=240:
            raw = b[192:240]
            curve = list(struct.iter_unpack("<HhhBB",raw))
            used = [(i,r) for i,r in enumerate(curve) if any(r)]
            kind = "empty" if not used else "unknown"
            if used and all(mode==2 and lo<hi for _,(mode,lo,hi,_,_) in used):
                kind = "segments"
                for i,(mode,lo,hi,y0,y1) in used:
                    add("platform/curve_segments","entity_id name segment mode low_c_candidate high_c_candidate "
                        "output_low output_high",*loc,i,mode,lo/100,hi/100,y0,y1)
            elif any(raw[:12]) and not any(raw[12:]):
                kind = "six_words"
                add("platform/thermal_words","entity_id name word192 word194 word196 word198 word200 "
                    "word202 word192_scaled_candidate",*loc,*struct.unpack_from("<6h",raw),
                    struct.unpack_from("<h",raw)[0]/100)
            add("platform/thermal_layout","entity_id name format word132 word134 word136 word138 word140 "
                "word142 byte144 word146 byte149 byte150 byte151 tail_hex",*loc,kind,
                *struct.unpack_from("<6h",b,132),b[144],int.from_bytes(b[146:148],"little"),*b[149:152],raw.hex())
        elif sub==26 and len(b)>=48:
            observed,mode,state,parent,size = struct.unpack_from("<IBBHH",b,32)
            raw = b[48:48+size]
            tokens,status,formula,value = expression(raw,names,flags,values)
            if len(raw)<size:
                status,value = "partial",None
            if status=="parsed" and b==stable.get(eid) and (not parent or flags.get(parent)):
                form = comparison(tokens)
                if form:
                    forms[eid] = form,observed
            direct = value if isinstance(value,int) else None
            if status=="parsed" and parent:
                value = None if flags.get(parent) is None else value if flags[parent] else 0
            if not isinstance(value,int):
                value = None
            add("platform/expressions","entity_id name copies mode state_hex parent parent_name observed "
                "state_bit2 bit_matches_nonzero token_count status formula_candidate expression_result_candidate "
                "parent_observed computed_candidate agrees expression_hex padding_hex",
                *loc,copies,mode,hex(state),parent,names.get(parent,""),observed,bool(state&4),
                bool(state&4)==bool(observed),len(tokens),status,formula,direct,flags.get(parent),value,
                value==observed if value is not None else "",raw.hex(),b[48+size:].hex())
            for i,row in enumerate(tokens):
                add("platform/tokens","entity_id name token expression_offset opcode_hex kind ref_id "
                    "function_code argc value_candidate depth_after raw_hex",*loc,i,*row)
            for i,row in enumerate(tokens):
                if row[3]!="":
                    ref = row[3]
                    add("platform/references","entity_id name kind token target target_name observed_target",
                        *loc,"expression",i,ref,names.get(ref,""),flags.get(ref))
            if parent:
                add("platform/references","entity_id name kind token target target_name observed_target",
                    *loc,"parent","",parent,names.get(parent,""),flags.get(parent))
        elif sub==27 and len(b)>=44:
            a,c,x,other,check,y,z,item = struct.unpack_from("<BBHHHBBH",b,32)
            add("platform/validation","entity_id name copies code32 code33 word34 related_candidate related_name "
                "check_candidate check_name check_observed code40 code41 item_candidate tail_hex",
                *loc,copies,a,c,x,other,names.get(other,""),check,names.get(check,""),flags.get(check),
                y,z,item,b[44:].hex())
        elif sub==16 and len(b)>=96:
            n = b[68]
            for i in range(min(n,(len(b)-96)//2)):
                ref, = struct.unpack_from("<H",b,96+2*i)
                add("platform/redundancy","entity_id name count_candidate byte69 byte70 member target "
                    "target_name",*loc,n,b[69],b[70],i,ref,names.get(ref,""))
    for sec,records in d.platform_frames.items():
        local = {int.from_bytes(b[2:4],"little") for _,sub,_,b in records if sub==26}
        predicates(d,sec,d.firmware_records.get(sec,()),[(i,*forms[i]) for i in sorted(local&forms.keys())])
