"""SMBIOS inventory, telemetry statistics, incident correlation and offline report."""
from __future__ import annotations

import bisect
import html
import json
import statistics
import struct
from collections import Counter, defaultdict

from ahs_power import analyze
from ahs_detail import maps
from ahs_memory import export as export_memory


def u(buf):
    return int.from_bytes(buf,"little")


def parse_delta(b):
    """Split a PlatDef DeltaPatch without applying it to any system or file."""
    if len(b)<36:
        raise ValueError("short delta header")
    cfg,count = struct.unpack_from("<HH",b,32)
    pos = 36
    fields = []
    for _ in range(count):
        if pos+4>len(b):
            raise ValueError("short delta entry")
        target,descriptor = struct.unpack_from("<HH",b,pos)
        size = descriptor>>12
        pos += 4
        if not size or pos+size>len(b):
            raise ValueError("invalid delta size")
        fields.append((target,descriptor&4095,b[pos:pos+size]))
        pos += size
    if any(b[pos:]):
        raise ValueError("nonzero delta tail")
    return cfg,fields


def platform(d):
    add = d.tables.add
    variants = defaultdict(set)
    for sub,b in d.platform:
        variants[u(b[2:4])].add(b)
    stable = {eid:next(iter(group)) for eid,group in variants.items() if len(group)==1}
    from ahs_platdef import export as export_expressions
    export_expressions(d,stable,parse_delta)
    def name(eid):
        return d.unique.get(eid,(None,""))[1]

    for (sub,b),copies in sorted(d.platform.items()):
        eid = u(b[2:4])
        add("platform/definitions","entity_id name subtype copies bytes record_type blocks16 payload_hex",
            eid,name(eid),sub,copies,len(b),b[0],b[1],b.hex())
        if sub==26 and len(b)>=48:
            length = u(b[40:42])
            ref = u(b[38:40])
            add("platform/config","entity_id name flag32 mode_hex ref_candidate ref_name expression_bytes expression_hex",
                eid,name(eid),u(b[32:36]),b[36:38].hex(),ref,name(ref),length,b[48:48+length].hex())
        elif sub==31:
            try:
                cfg,fields = parse_delta(b)
            except ValueError as exc:
                d.issues.append(f"DeltaPatch {eid}: {exc}")
                continue
            config = stable.get(cfg,b"")
            for idx,(target,off,value) in enumerate(fields):
                ref = stable.get(target,b"")
                base = ref[off:off+len(value)]
                valid = len(base)==len(value)
                add("platform/deltas","patch_id cfg_id cfg_name cfg_flag32 entry target_id target_name offset size value_hex observed_hex matches_observed",
                    eid,cfg,name(cfg),u(config[32:36]) if len(config)>=36 else "",idx,target,name(target),
                    off,len(value),value.hex(),base.hex(),base==value if valid else "")
        elif sub==12 and len(b)>=240:
            curve = list(struct.iter_unpack("<HhhBB",b[192:240]))
            if all(mode==2 and lo<hi for mode,lo,hi,y0,y1 in curve):
                for idx,(mode,lo,hi,y0,y1) in enumerate(curve):
                    add("platform/thermal_curves","entity_id name segment mode low_c_est high_c_est low_out high_out",
                        eid,name(eid),idx,mode,lo/100,hi/100,y0,y1)
        elif sub==13 and len(b)>=128:
            count = u(b[114:116])
            if 124+count*4<=len(b):
                for sensor,weight in struct.iter_unpack("<HH",b[124:124+count*4]):
                    add("platform/pwm_links","pwm_id pwm sensor_id sensor weight_candidate",eid,name(eid),sensor,name(sensor),weight)
        elif sub==14 and len(b)>=134:
            pwm = u(b[132:134])
            add("platform/fans","entity_id fan pwm_id pwm",eid,name(eid),pwm,name(pwm))
    d.summary.update(platform_variants=len(d.platform),delta_entries=d.tables.count["platform/deltas"],
                     thermal_curve_segments=d.tables.count["platform/thermal_curves"])


def inventory(d):
    add = d.tables.add
    cpus, dimms, psus, firmware = [], [], [], []
    records = []
    extended = defaultdict(set)
    for data,count in sorted(d.hardware.items()):
        if len(data)<4 or not 4<=data[1]<=len(data):
            continue
        typ,n = data[:2]
        b = data[:n]
        handle = u(b[2:4])
        strings = [s.decode("utf-8","replace").strip() for s in data[n:].rstrip(b"\0").split(b"\0")]
        add("smbios","type handle occurrences formatted_hex strings_json",typ,handle,count,b.hex(),
            json.dumps(strings,ensure_ascii=False))
        if typ in (237,230) and len(b)>=6:
            extended[typ,u(b[4:6])].add(tuple(strings))
        records.append((typ,handle,b,[""]+strings))
    for typ,handle,b,strings in records:
        def string(pos):
            return strings[b[pos]] if pos<len(b) and b[pos]<len(strings) else ""

        def oem(kind):
            variants = extended[kind,handle]
            return (list(next(iter(variants))) if len(variants)==1 else [])+["","",""]

        if typ==0:
            add("bios","manufacturer version date",string(4),string(5),string(8))
        elif typ==1:
            add("system","manufacturer product version serial sku family",
                string(4),string(5),string(6),string(7),string(25),string(26))
        elif typ==4 and len(b)>=26:
            row = (string(4),string(16),u(b[22:24]),b[35] if len(b)>35 else "",
                   b[36] if len(b)>36 else "",b[37] if len(b)>37 else "")
            cpus.append(row)
            add("processors","socket model current_mhz cores enabled_cores threads handle",*row,handle)
        elif typ==17 and len(b)>=21:
            size = u(b[12:14])
            if size==0xffff:
                size = None
            elif size==0x7fff:
                size = (u(b[28:32]) & 0x7fffffff) if len(b)>=32 else None
            elif size&0x8000:
                size = (size&0x7fff)/1024
            maker,part,serial = oem(237)[:3]
            row = (handle,string(16),size,{26:"DDR4",24:"DDR3",34:"DDR5"}.get(b[18],str(b[18])),
                   u(b[21:23]),u(b[32:34]),maker or string(23),part or string(26),serial or string(24),string(26))
            dimms.append(row)
            add("memory","handle slot size_mib type rated_mt_s configured_mt_s manufacturer part serial smbios_part",*row)
        elif typ==39 and len(b)>=14:
            watts = u(b[12:14])
            row = (string(6),string(7),string(10),watts if watts!=0x8000 else "",*oem(230)[:2])
            psus.append(row)
            add("power_supplies","name manufacturer model max_w oem revision_candidate serial handle",*row,string(8),handle)
        elif typ==216 and len(strings)>1:
            row = (strings[1],strings[2] if len(strings)>2 else "")
            firmware.append(row)
            add("firmware","component version handle",*row,handle)
    for ident,n in sorted(d.pci.items()):
        add("pci","bdf_candidate vendor device class_hex revision subvendor subsystem occurrences",
            *ident,n)
    installed = [r for r in dimms if r[2]]
    stable = len({r[0] for r in dimms})==len(dimms)
    d.summary.update(cpu_entries=len(cpus),memory_slots=len(dimms),populated_slots=len(installed),
                     memory_mib=sum(r[2] for r in installed) if stable and dimms else None,
                     power_supply_entries=len(psus),pci_entries=len(d.pci))
    return cpus, installed, psus, firmware


def statistics_tables(d):
    add = d.tables.add
    for name,rows in sorted(d.signal_counts.items()):
        add("signal_counters","name snapshots first_utc last_utc raised_first raised_last lowered_first lowered_last pulsed_first pulsed_last",
            name,len(rows),rows[0][0],rows[-1][0],rows[0][1],rows[-1][1],rows[0][2],rows[-1][2],rows[0][3],rows[-1][3])
    for handle,values in sorted(d.dimm_temps.items()):
        good = [temp for temp,ok in values if ok]
        add("dimm_stats","handle slot samples agreed rejected min_c_est median_c_est max_c_est",
            handle," | ".join(sorted(d.dimms[handle])),len(values),len(good),len(values)-len(good),
            min(good,default=None),statistics.median(good) if good else None,max(good,default=None))
    for bus,values in sorted(d.i2c.items()):
        if len(values)<2:
            continue
        for i in range(1,6):
            series = [r[i] for r in values]
            monotonic = all(a<=b for a,b in zip(series,series[1:]))
            metric = ["","transactions","errors","timeout","no_ack","no_ownership"][i]
            add("i2c_summary","bus metric first_utc last_utc first last delta_if_monotone",
                bus,metric,values[0][0],values[-1][0],series[0],series[-1],series[-1]-series[0] if monotonic else "")
    for name,rows in sorted(d.ev.items()):
        prev = None
        for t,at,b,section,pos in rows:
            if b!=prev:
                add("ev_changes","name tick utc_estimated section offset action size value_hex",
                    name,t,at,section,pos,"initial" if prev is None else "change",len(b),b.hex())
                prev = b
    for (eid,driver),n in sorted(d.pwm.items()):
        add("pwm_drivers","pwm_id pwm_name driver_id driver_name_candidate rows",eid,d.unique.get(eid,(0,""))[1],
            driver,d.unique.get(driver,(0,""))[1],n)
    daily = defaultdict(list)
    sensors = []
    for (eid,sub),values in sorted(d.samples.items()):
        values.sort(key=lambda r:r[0])
        name = d.unique.get(eid,(0,""))[1]
        raw = [v[5] for v in values]
        add("sensor_stats","entity_id name subtype rows raw_min raw_median raw_max statuses",
            eid,name,sub,len(raw),min(raw),statistics.median(raw),max(raw),str(dict(Counter(v[4] for v in values))))
        good = []
        for t,at,v,unit,flag,*_ in values:
            if v=="" or (sub==6 and flag!=1):
                continue
            good.append(v)
            if at:
                daily[at[:10],name,sub,eid,unit].append(v)
        if good and sub==6:
            sensors.append((name,len(good),min(good),statistics.median(good),max(good)))
    for (day,name,sub,eid,unit),values in sorted(daily.items()):
        add("daily_sensors","date_utc entity_id name subtype unit n min median max",
            day,eid,name,sub,unit,len(values),min(values),statistics.median(values),max(values))
    for (wall,msg),count in sorted(Counter((a,b) for t,at,a,b,*_ in d.events).items()):
        add("event_summary","ilo_wall_minute message occurrences",wall,msg,count)
    for name,n in Counter(row[3] for row in d.events).most_common():
        add("event_counts","message occurrences",name,n)
    power = []
    for key in ("0e03","0e04"):
        vals = [(v,at) for t,at,k,v,s,p in d.power if k==key]
        if vals:
            raw = [r[0] for r in vals]
            power.append((d.schema.label(key),len(raw),min(raw),statistics.median(raw),max(raw),max(vals)[1]))
    d.summary.update(power_statistics=power,ev_names=len(d.ev),event_occurrences=len(d.events),
                     signal_occurrences=len(d.signals),telemetry_rows=d.tables.count["telemetry"],
                     dimm_temperature_rows=d.tables.count["dimm_temperatures"],
                     dimm_matches=sum(ok for readings in d.dimm_temps.values() for _,ok in readings),
                     sensor_exceptions=len(d.exceptions),
                     efuse_register_79=dict(Counter(f"0x{v[4]:04x}" for v in d.efuse)),
                     rtc_outside_event_minute=sum(r[6]!="" and not 0<=r[6]<60 for r in d.events))
    return sensors,power


def gpi_transitions(d):
    changes = []
    prev = None
    for t,at,section,pos,value,source in d.gpi:
        mask = value^prev if prev is not None else 0
        d.tables.add("gpi","utc_estimated tick section offset source previous word0 xor_mask",
                     at,t,section,pos,source,"" if prev is None else f"0x{prev:08x}",f"0x{value:08x}",f"0x{mask:08x}")
        if mask:
            changes.append((t,at,section,pos,prev,value))
        prev = value
    return changes


def incidents(d):
    add = d.tables.add
    changes = gpi_transitions(d)
    # A reset of the controller can reuse device ticks. Never merge those timelines.
    clock_offsets = [v for clock in d.clocks.values() for _,v in clock.pairs]
    if any(b<a-120 for a,b in zip(clock_offsets,clock_offsets[1:])) or (
            d.anchors and max(d.anchors)-min(d.anchors)>120):
        d.issues.append("RTC discontinuity; cross-log incident matching skipped.")
        analyze(d, [], False)
        return []
    if not d.args.correlate:
        analyze(d, [], True)
        return []
    rows = []
    signals = sorted(d.signals)
    entries = [(t,at,"signal",f"{n} ({state})",s,pos) for t,at,n,state,s,pos in signals]
    entries += [(t,at,"iLO",msg,s,pos) for t,at,wall,msg,s,pos,_ in d.events]
    entries += [(t,at,k,msg,s,pos) for t,at,k,msg,s,pos in d.notes]
    entries += d.exceptions
    entries += [(t,at,"GPI",f"0x{old:08x} -> 0x{new:08x}",s,pos) for t,at,s,pos,old,new in changes]
    entries += [(t,at,"EFUSE1_PF",f"0x79=0x{status:04x} 0x8B={v} 0x8C={a} 0x8D={temp}",s,pos)
                for t,at,s,pos,status,v,a,temp in d.efuse]
    entries += [(t,at,"0104","Server Boot Marker",s,pos) for t,at,_,s,pos in d.boot_markers]
    entries.sort(key=lambda r:(r[0],r[4],r[5]))
    ticks = [a[0] for a in entries]
    removals = sorted({(t,at,wall) for t,at,wall,msg,*_ in d.events if msg=="Server power removed."})
    times = {key:[v[0] for v in l] for key,l in d.samples.items()}
    efuse_pairs = 0
    groups = []
    matched = defaultdict(list)
    for number,(t,at,wall) in enumerate(removals,1):
        window = entries[bisect.bisect_left(ticks,t-90):bisect.bisect_right(ticks,t+180)]
        off = [(ts,stamp) for ts,stamp,k,msg,*_ in window if k=="signal" and
               msg=="HOSTPWR_TRANSITION_OFF (Pulsed)" and ts<=t+10]
        first,first_at = off[0] if off else (t,at)
        if off:
            groups.append((number, [v[0] for v in off]))
            efuse_pairs += sum(first<=ts<=first+45 and status==0x1101
                               for ts,_,_,_,status,*_ in d.efuse)==2
            for ts,stamp,s,pos,old,new in changes:
                # Exclude the OFF second itself: GPI headers only resolve seconds.
                if first-90 <= ts < int(first):
                    lead = round(first-ts,3)
                    matched[old,new].append((number,lead))
                    add("gpi_before_off","incident first_off_utc gpi_utc lead_s tick old new mask section offset",
                        number,first_at,stamp,lead,ts,f"0x{old:08x}",f"0x{new:08x}",f"0x{old^new:08x}",s,pos)

        def relative(needle):
            times = [round(ts-first,3) for ts,stamp,k,msg,*_ in window if needle in msg]
            return times[0] if times else None

        apr = relative("Automatic Power Recovery")
        button = relative("Virtual Power Button Pressed")
        vrd = relative("EXPBUS_INT_VRD_ALERT (Raised)")
        post = relative("POST_COMPLETE (Pulsed)")
        again = round(off[1][0]-first,3) if len(off)>1 else None
        for ts,stamp,k,msg,s,pos in window:
            add("outage_timeline","incident relative_s utc_estimated tick source message section offset",
                number,round(ts-first,3),stamp,ts,k,msg,s,pos)
        for (eid,sub),samples in sorted(d.samples.items()):
            index = bisect.bisect_right(times[eid,sub],first)-1
            while index>=0 and sub==6 and samples[index][4]!=1:
                index -= 1
            if index<0:
                continue
            tick,stamp,v,unit,flag,raw,raw2,s,pos = samples[index]
            add("outage_sensor_samples","incident first_off_or_fallback_utc entity_id sensor_name subtype sample_utc sample_tick age_s value unit raw1 raw2 status section offset",
                number,first_at,eid,d.unique.get(eid,(0,""))[1],sub,stamp,tick,round(first-tick,3),v,unit,raw,raw2,flag,s,pos)
        add("outages","incident ilo_wall_minute removed_utc removed_tick basis first_off_or_fallback_utc first_tick off_count vrd_s second_off_s apr_s virtual_button_s removed_s post_s",
            number,wall,at,t,"signal" if off else "fallback_removed",first_at,first,len(off),vrd,again,apr,button,round(t-first,3),post)
        rows.append((number,first_at,len(off),vrd,again,apr,button,round(t-first,3),post))
    totals = Counter((old,new) for *_,old,new in changes)
    stats = []
    for (old,new),hits in matched.items():
        leads = [v for i,v in hits]
        stats.append((f"0x{old:08x}",f"0x{new:08x}",f"0x{old^new:08x}",
                      len({i for i,v in hits}),totals[old,new],min(leads),statistics.median(leads),max(leads)))
    d.summary.update(gpi_pre_off=stats,power_removed_incidents=len(rows),with_two_off=sum(r[2]==2 for r in rows),
                     efuse_1101_twice_after_off=efuse_pairs,
                     with_apr=sum(r[5] is not None for r in rows),
                     vrd_after_first_off=sum(bool(r[2]) and r[3] is not None and r[3]>0 for r in rows),
                     virtual_button_same_tick_as_apr=sum(r[5] is not None and r[5]==r[6] for r in rows))
    analyze(d, groups, True)
    return rows


def esc(s):
    return html.escape(str(s)) if s is not None else "—"


def table(headers,rows):
    if not rows:
        return "<p>Нет данных.</p>"
    head = "".join(f"<th>{esc(k)}</th>" for k in headers.split("|"))
    body = "".join("<tr>"+"".join(f"<td>{esc(v)}</td>" for v in row)+"</tr>" for row in rows)
    return f"<div><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def power_details(s):
    parts = []
    if s.get("power_cycle_count"):
        parts.append(f"""<h3>GPI, CPLD и сигналы питания</h3>
<p>Переходы GPI 25 за всю выгрузку: ↑ {s['gpi25_rises']}, ↓ {s['gpi25_falls']}.
Циклов от OFF в группах: {s['power_cycle_count']}. Для сравнения использованы переходы
XReg 0x00: 0x0C→0x04, 0x0C: 1→0, 0x38: 0x35→0x34.
Назначение линий на плате неизвестно. Времена регистров имеют секундное разрешение.</p>
{table("Измерение|Совпадений|Мин.|Медиана|Макс.",s['power_timing'])}
<p>Знак «−» у смещения означает более раннюю запись. Для каждого OFF берётся единственный ON
в ближайшие 20 с до следующего OFF. Сигнал SBRIDGE_ACPI сам по себе не указывает инициатора выключения.
Короткие провалы между снимками могли не попасть в журнал.</p>""")
    if s.get("pmbus_status"):
        parts.append(f"""<h3>Регистры питания</h3>
{table("Канал|0x79|0x7A|Снимков",s['pmbus_status'])}
<p>Поля PMBus и пересчёт LINEAR11 — гипотеза для этих контроллеров.
Вход регулятора на плате не показывает сетевое напряжение на входе БП.
Частота появления флага не равна числу отдельных срабатываний.</p>""")
    check = s.get("fuse_temperature_check")
    if check:
        parts.append(f"""<p>LM25062: для 0x8D / 16 и ближайшего показания 37-Fuse
в пределах 60 с получено {check['pairs']} пар. Медиана абсолютного расхождения
{check['median_abs_diff_c']} °C. Датчик и регистр могут иметь общий источник.</p>""")
    if s.get("p12va_iout_pairs"):
        parts.append("<p>VR_P12VA_SHTDN и токовые каналы CPU: сопоставление сырых кодов в пределах 2 с. "
                     "Корреляция не устанавливает назначение регистра.</p>")
        parts.append(table("Регистр P12VA|Канал 0x8C|Пар|Корреляция Пирсона",s["p12va_iout_pairs"]))
    return "".join(parts)


def report(d,hardware,sensors,power,outages):
    cpus,dimms,psus,firmware = hardware
    s = d.summary
    links = " · ".join(f'<a href="{name}.csv">{name}</a>' for name in
                       ("catalog","logs","events","outages","outage_timeline","outage_sensor_samples",
                        "gpi_before_off","gpi","efuse","signal_counters","sensor_exceptions","telemetry",
                        "power_cycles","hardware_changes","hardware_bits","pmbus","rail_pairs","fuse_temperature",
                        "power","dimm_temperatures","daily_sensors","register_snapshots","i2c_summary",
                        "memory","pci","smbios","counters","schema","platform/thermal_curves","records") if (d.out/(name+".csv")).exists())
    issues = "<br>".join(map(esc,d.issues))
    title = esc(", ".join(s["systems"]) or "HPE AHS")
    minute = s["rtc_outside_event_minute"]
    ram = f'{s["memory_mib"]/1024:g} ГиБ' if s["memory_mib"] is not None else "ёмкость не определена"
    content = f"""<!doctype html><html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AHS · {title}</title><style>
body{{margin:32px auto;padding:0 20px;max-width:1180px;background:#f4f7f8;color:#142f3c;font:16px/1.5 system-ui}}
h1,h2{{line-height:1.2}}h2{{margin:32px 0 12px}}p{{max-width:100ch}}a{{color:#006d70}}
div{{overflow:auto;max-height:70vh}}table{{border-collapse:separate;border-spacing:0;background:white;width:100%;font-size:14px}}
th,td{{padding:7px 10px;text-align:left;white-space:nowrap;border-bottom:1px solid #dfe7ea}}
th{{background:#154852;color:white;position:sticky;top:0}}tr:hover{{background:#def4f0}}small{{overflow-wrap:anywhere}}
@media print{{div{{max-height:none;overflow:visible}}th{{position:static}}body{{margin:0}}}}
</style><h1>{title} · Active Health System</h1>
<p>{esc(" / ".join(s["ilo"]))}<br>{esc(s["source"])} · декодер {esc(s["decoder_version"])}</p>
<p><b>{issues}</b></p>
<p>Секций: {s["sections"]}, из них журналов: {s["dated_logs"]}. Записей: {s["records"]:,}.
Восстановлено через границы gzip: {s["crossed_members"]}. Осталось вне записей в журналах: {s["unframed_log_bytes"]} байт.
Определение границ и названий не гарантирует правильной расшифровки полей.</p>
<p>{links} · <a href="summary.json">summary.json</a></p>
<h2>Питание и перезапуски</h2>
<p>Групп по сообщению Server power removed.: <b>{len(outages)}</b>.
С двумя сигналами OFF: {s.get("with_two_off","—")}. С Automatic Power Recovery: {s.get("with_apr","—")}.
Первый VRD_ALERT в окне зарегистрирован после первого OFF в {s.get("vrd_after_first_off","—")} группах.
Эти наблюдения не устанавливают причину выключения или пропадание внешнего питания.</p>
<h3>Изменения GPI за 90 с до первого OFF</h3>
{table("Было|Стало|Маска XOR|Эпизодов|Переходов во всём логе|Мин. с до OFF|Медиана|Макс.",s.get("gpi_pre_off",[]))}
<p>Показано первое 32-битное слово GPI scan chain в порядке little-endian. Словарь не даёт распиновки.
Время относится к записи изменения, точность — порядка секунды. Повторные снимки одного состояния исключены.
Все совпадения со смещениями доступны в gpi_before_off.csv.</p>
<p>В {s.get("virtual_button_same_tick_as_apr","—")} группах метка виртуальной кнопки совпала с APR.
В {s.get("efuse_1101_twice_after_off","—")} группах за первые 45 с от OFF регистр 0x79
в EFUSE1_PF дважды имел значение 0x1101. Это снимки состояния при перезапуске.
Их смысл требует проверки по документации контроллера.</p>
<p>Время UTC оценено по счётчику. Остальные времена в секундах от первого OFF,
при отсутствии сигнала — от сообщения об отключении. APR — запрос Automatic Power Recovery,
«Кнопка» — Virtual Power Button Pressed; само сообщение не указывает, кто запустил операцию.
Точность событий с целочисленным tick ограничена секундами.</p>
{table("№|Первый OFF / замена, UTC|OFF, шт.|VRD ↑|Второй OFF|APR|Кнопка|Removed|POST",outages)}
{power_details(s)}
<h3>Дополнительные состояния датчиков</h3>
<p>Подтип 06 со статусом вне 0/1 или подтип 04 с ненулевым Error: {s["sensor_exceptions"]}.
Показаны первые 20. Значение статуса само по себе не подтверждает неисправность.
Отрицательные поля CPU оставлены в исходном виде.</p>
{table("Время UTC|Запись",[(r[1],r[3]) for r in d.exceptions[:20]])}
<h2>iLO Power Manager</h2>
<p>Значения записаны iLO напрямую. Предполагаемые единицы — Вт. Границы интервала усреднения неизвестны.</p>
{table("Показатель|Замеров|Мин.|Медиана|Макс.|Один из максимумов, UTC",power)}
<h2>Оборудование</h2>
{table("Разъём|Процессор|МГц|Ядер|Активно|Потоков",cpus)}
<p>Память: {ram}, занятых слотов: {len(dimms)} из {s["memory_slots"]}.</p>
{table("Handle|Слот|МиБ|Тип|MT/s|Задано MT/s|Производитель|Модель",[r[:8] for r in dimms])}
<p>В записях температуры DIMM совпали целая часть предполагаемого показания TSOD и соседнее поле:
{s["dimm_matches"]} из {s["dimm_temperature_rows"]}. Несовпадения сохранены в dimm_temperatures.csv.</p>
<h2>Блоки питания</h2>{table("Имя|Марка|Модель|Вт, паспорт|OEM|Ревизия?",psus)}
<h2>Прошивки</h2>{table("Компонент|Версия",firmware)}
<h2>Температура, оценка в °C</h2>
<p>Подтип 06, Raw Temperature / 100, статус 1. Учитываются неотрицательные значения без CPU.
Датчики и расчётные каналы перечислены вместе. Выборки нерегулярны; в outage_sensor_samples есть возраст каждого замера.</p>
{table("Канал|Замеров|Мин.|Медиана|Макс.",sensors)}
<h2>Проверка времени и исходных данных</h2>
<p>Метки RTC: {s["rtc_anchors"]}. Ручная поправка Unix−tick: {esc(s["tick_offset_override"])}.
За пределами текстовой минуты iLO: {minute} из {s["event_occurrences"]} событий.
Для сопоставления сохранены исходное время, tick, номер секции и смещение. Часовой пояс текстовых дат: UTC с поправкой {s["wall_offset_minutes"]} мин.</p>
<small>SHA-256: {esc(s["source_sha256"])}. Локальный экспериментальный разбор, без сертификации HPE.</small></html>"""
    (d.out/"report.html").write_text(content,encoding="utf-8")


def index_report(d):
    s = d.summary
    files = sorted(d.out.rglob("*.csv"))
    links = []
    for path in files:
        name = path.relative_to(d.out).as_posix()
        links.append(f'<tr><td><a href="{esc(name)}">{esc(name)}</a></td><td>{path.stat().st_size:,}</td></tr>')
    direct = ["log","coverage","catalog","records","events","telemetry","memory_blocks","bdat/schemas",
              "bdat/dimms","bdat/training","mrc_dimms","pci/config","pci/pcie","uefi/summary",
              "factory/elements","ev_values","smbios_records","tsod","web_labels","archive/headers",
              "archive/index","boot/order","boot/options","boot/nodes","dmi/links","dmi/devices",
              "uefi/drivers","uefi/gcd_summary","mrc/spd_links","platform/expressions","platform/sdr",
              "platform/table_layout","firmware/ocsd","firmware/nvram_pages","ilo/web_samples","ilo/feeders",
              "platform/routes","platform/register_checks","platform/derived_readings","platform/ocsd_links",
              "platform/status_fragments","platform/predicates","ilo/event_intervals","ilo/chif_totals",
              "mrc/dimm_batches","mrc/dimm_readings"]
    nav = " · ".join(f'<a href="{n}.csv">{n}</a>' for n in direct if (d.out/(n+".csv")).exists())
    warnings = "<br>".join(map(esc,d.issues))
    data = f"""<!doctype html><html lang="ru"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AHS · Каталог выгрузки</title><style>
body{{max-width:980px;margin:36px auto;padding:0 20px;font:16px/1.5 system-ui;color:#183541;background:#f5f8fa}}
table{{border-collapse:collapse;background:white;width:100%;font-size:14px}}th,td{{padding:7px 12px;text-align:left;border-bottom:1px solid #dfe7ea}}
th{{background:#154852;color:white;position:sticky;top:0}}a{{color:#006d70}}tr:hover{{background:#def4f0}}
small,p,td{{overflow-wrap:anywhere}}input{{padding:10px;width:100%;box-sizing:border-box;margin-bottom:12px}}</style>
<h1>AHS · Каталог выгрузки</h1><p>{esc(s["source"])} · декодер {esc(s["decoder_version"])}<br>
{esc(" / ".join(s["systems"]))} · {esc(" / ".join(s["ilo"]))}</p><p><b>{warnings}</b></p>
<p>Записей: {s["records"]:,} · семейств: {s["record_families"]} · журналов: {s["dated_logs"]}.
Вне записей: {s["unframed_log_bytes"]} байт.</p>
<p><b>Начните с <a href="log.csv">log.csv</a></b>: одна строка на запись в исходном порядке.
Связь с исходными байтами и таблицами — по section и offset. Время UTC расчётное.
В <a href="coverage.csv">coverage.csv</a> указан способ представления каждой группы.
Полный набор байтов хранится в records.csv. <a href="summary.json">Итоги и проверка</a>.</p>
<p>{nav}</p>
<p>Проверено заголовков ABJR по Adler-32: {s.get("abjr_checks_passed",0)} из {s.get("abjr_checks",0)}.
В archive/index перечислены также имена журналов, отсутствующих в выгрузке.
Поля с пометкой candidate или est требуют проверки. В bdat/schemas сравните declared и available:
partial означает, что в выгрузке присутствует только часть структуры. Пропущенные байты не дополняются.
Таблицы могут содержать идентификаторы и настройки оборудования.</p>
<h2>Все таблицы ({len(files)})</h2><input id="filter" type="search" aria-label="Фильтр по имени" placeholder="Фильтр по имени файла">
<table><thead><tr><th>CSV</th><th>Байт</th></tr></thead><tbody>{''.join(links)}</tbody></table>
<script>document.getElementById('filter').oninput=function(){{for(const r of document.querySelectorAll('tbody tr'))
r.hidden=!r.cells[0].textContent.toLowerCase().includes(this.value.toLowerCase())}}</script>
<small>SHA-256: {esc(s["source_sha256"])}</small></html>"""
    (d.out/"report.html").write_text(data,encoding="utf-8")


def finish(d):
    from ahs_boot import export as export_boot
    from ahs_firmware import export as export_firmware
    export_firmware(d)
    export_boot(d)
    platform(d)
    d.routes.export(d)
    hardware = inventory(d)
    export_memory(d,hardware[1])
    maps(d)
    sensors,power = statistics_tables(d)
    outages = incidents(d)
    d.summary["correlate"] = d.args.correlate
    d.summary["detail_rows"] = {name:n for name,n in d.tables.count.items()
                                if name.startswith(("pci/","uefi/","bdat/","factory/","boot/","dmi/","mrc/",
                                                    "platform/","firmware/","ilo/","archive/")) or name in
                                ("memory_blocks","mrc_dimms","microcontroller","ev_values","smbios_records",
                                 "cmos","rom_versions","cper_headers","spd_ddr4","nvram","tsod","web_labels")}
    d.tables.flush()
    if d.args.correlate:
        report(d,hardware,sensors,power,outages)
    else:
        index_report(d)
