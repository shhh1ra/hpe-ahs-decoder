"""Observed Gen9 register layouts and timing comparisons. No hardware access."""
from __future__ import annotations

import bisect
import math
import statistics
import struct
from collections import Counter, defaultdict


SCAN = {"0201": (128, 1), "0202": (8, 4), "0203": (64, 4), "0204": (128, 1)}
XREG = {0: (0x0c, 0x04), 12: (1, 0), 56: (0x35, 0x34)}
VR = {"31010000", "31010100", "31020004", "31020005", "31020104", "31020105"}
STATUS = ("NONE_OF_THE_ABOVE", "CML", "TEMPERATURE", "VIN_UV_FAULT", "IOUT_OC_FAULT",
          "VOUT_OV_FAULT", "OFF", "BUSY", "UNKNOWN", "OTHER", "FANS", "POWER_GOOD_NEGATED",
          "MFR_SPECIFIC", "INPUT", "IOUT_POUT", "VOUT")
VOUT_STATUS = ("TRACKING", "TOFF_MAX_WARNING", "TON_MAX_FAULT", "VOUT_MAX_MIN_WARNING",
               "UV_FAULT", "UV_WARNING", "OV_WARNING", "OV_FAULT")


def linear11(word):
    exponent = ((word >> 11) & 15) - ((word >> 11) & 16)
    mantissa = (word & 1023) - (word & 1024)
    return mantissa * 2.0**exponent


def flags(word, names=STATUS):
    return "|".join(name for bit, name in enumerate(names) if word & (1 << bit))


def changes(records):
    """Compare snapshots as well as deltas; the first observation is not an edge."""
    state = {}
    for key, field, b, where in records:
        size, width = SCAN[key]
        if field is None:
            if len(b) != size:
                continue
        elif len(b) != width or not 0 <= field < size // width:
            continue
        for i in range(0, len(b), width):
            idx = (field or 0) + i // width
            value = int.from_bytes(b[i:i+width], "little")
            old = state.get((key, idx))
            state[key, idx] = value
            if old is not None and value != old:
                yield key, idx, old, value, where, "snapshot" if field is None else "delta"


def register_data(key, b):
    """Validate device type, class, byte, bit and length before using fixed offsets."""
    if len(b) < 8 or b[2:5] != bytes.fromhex(key[2:]) or len(b) < 8+b[5]:
        return None
    data = b[8:8+b[5]]
    if key == "31000004" and b[1] == 1 and len(data) == 37:
        return data
    if key == "31000104" and b[1] == 2 and len(data) == 15:
        return data
    if key in VR and b[1] == 4 and len(data) == 49:
        return data
    return None


def nearest(series, t, limit):
    if not series:
        return None
    i = bisect.bisect_left(series, (t,))
    row = min(series[max(0, i-1):i+1], key=lambda v: abs(v[0]-t))
    return row if abs(row[0]-t) <= limit else None


def correlation(pairs):
    if len(pairs) < 2:
        return None
    x, y = zip(*pairs)
    mx, my = statistics.mean(x), statistics.mean(y)
    den = math.sqrt(sum((a-mx)**2 for a in x) * sum((b-my)**2 for b in y))
    if den:
        return round(sum((a-mx)*(b-my) for a, b in pairs)/den, 4)


def registers(d):
    counts = Counter()
    series = defaultdict(list)
    for key, b, where in d.power_registers:
        data = register_data(key, b)
        if data is None:
            continue
        t = where[1]
        series[key].append((t, data))
        if key == "31000104":
            continue
        vin = iin = vout_status = temp_est = ""
        if key == "31000004":
            status, out, current, temp = struct.unpack_from("<4H", data, 11)
            if data[25:34] == b"\x08LM25062\0":
                temp_est = temp / 16
        else:
            status, vout_status = struct.unpack_from("<HB", data, 14)
            vin, iin, out, current, temp = struct.unpack_from("<5H", data, 22)
        word = f"0x{status:04x}"
        sub = "" if vout_status == "" else f"0x{vout_status:02x}"
        counts[key, word, sub] += 1
        d.tables.add("pmbus", "utc_estimated tick section offset key label fault_id status79_hex "
                     "status79_standard_candidate status7a_hex status7a_standard_candidate vin88_raw iin89_raw vin_v_linear11_est "
                     "iin_a_linear11_est vout8b_raw iout8c_raw temp8d_raw fuse_c_est",
                     *where, key, d.schema.label(key), b[0], word, flags(status), sub,
                     flags(vout_status, VOUT_STATUS) if sub else "", vin, iin,
                     linear11(vin) if vin != "" else "", linear11(iin) if iin != "" else "",
                     out, current, temp, temp_est)
    d.summary["pmbus_status"] = [(d.schema.label(k) or k, w, sub, n)
                                 for (k, w, sub), n in sorted(counts.items())]
    return series


def comparisons(d, series):
    for values in series.values():
        values.sort()
    pairs = defaultdict(list)
    for t, data in series["31000104"]:
        for reg, key in [(4, "31010000"), (7, "31010100")]:
            vr = nearest(series[key], t, 2)
            if vr:
                current = int.from_bytes(vr[1][28:30], "little")
                pairs[reg, key].append((data[reg], current))
                d.tables.add("rail_pairs", "p12va_tick p12va_reg_hex p12va_raw vr_tick vr_key vr_iout8c_raw",
                             t, hex(reg), data[reg], vr[0], key, current)
    d.summary["p12va_iout_pairs"] = [(hex(i), k, len(p), correlation(p))
                                      for (i, k), p in sorted(pairs.items())]
    temperatures = sorted((row[0], row[5]/100) for (eid, sub), readings in d.samples.items()
                          if sub == 6 and d.unique.get(eid, (0, ""))[1] == "37-Fuse"
                          for row in readings if row[4] == 1)
    errors = []
    for t, data in series["31000004"]:
        match = nearest(temperatures, t, 60)
        if match and data[25:34] == b"\x08LM25062\0":
            est = int.from_bytes(data[17:19], "little") / 16
            errors.append(abs(est-match[1]))
            d.tables.add("fuse_temperature", "efuse_tick reg8d_c_est sensor_tick sensor_c_est abs_diff_c",
                         t, est, *match, round(errors[-1], 5))
    if errors:
        d.summary["fuse_temperature_check"] = dict(pairs=len(errors),
                                                  median_abs_diff_c=round(statistics.median(errors), 4))


def unique(values):
    return values[0] if len(values) == 1 else None


def span(values):
    return [len(values), min(values), statistics.median(values), max(values)] if values else [0, None, None, None]


def bit_counts(d, groups, edges):
    first = sorted(set(ticks[0] for _, ticks in groups))
    stats = defaultdict(Counter)
    for k, idx, old, new, where, source in edges:
        t = where[1]
        i = bisect.bisect_left(first, t+1)
        if i < len(first) and first[i]-90 <= t:
            window = "before"
        elif i and t <= first[i-1]+180:
            window = "cycle"
        else:
            window = "outside"
        mask = old ^ new
        while mask:
            bit = mask & -mask
            mask -= bit
            stats[k, idx, bit.bit_length()-1, int(bool(new & bit))][window] += 1
    for ids, counts in sorted(stats.items()):
        d.tables.add("hardware_bits", "key field bit new_level total before_first_off off_to_180s outside",
                     *ids, sum(counts.values()), counts["before"], counts["cycle"], counts["outside"])


def cycles(d, groups, edges):
    signals = defaultdict(list)
    for t, at, name, state, *_ in sorted(d.signals):
        signals[name, state].append(t)
    on = signals["HOSTPWR_TRANSITION_ON", "Pulsed"]
    all_off = signals["HOSTPWR_TRANSITION_OFF", "Pulsed"]
    acpi = signals["EXPBUS_INT_SBRIDGE_ACPI", "Raised"]
    vrd = signals["EXPBUS_INT_VRD_ALERT", "Raised"]
    before = sorted(where[1] for key, b, where in d.power_registers)
    rises, falls = [], []
    xreg = defaultdict(list)
    for k, idx, old, new, where, source in edges:
        t = where[1]
        if k == "0202" and idx == 0 and (old ^ new) & (1 << 25):
            (rises if new & (1 << 25) else falls).append(t)
        if k == "0204" and XREG.get(idx) == (old, new):
            xreg[idx].append(t)

    metrics = defaultdict(list)
    for incident, ticks in groups:
        first = ticks[0]
        ix = bisect.bisect_left(before, int(first))
        age = round(first-before[ix-1], 3) if ix else None
        if age is not None:
            metrics["prior_s"].append(age)
        rise = unique([t for t in rises if first-90 <= t < int(first)])
        fall = unique([t for t in falls if abs(t-ticks[1]) <= 1]) if len(ticks) == 2 else None
        duration = None
        if rise is not None and fall is not None and not any(rise < t < fall for t in rises+falls):
            duration = fall-rise
            metrics["gpi25_high_s"].append(duration)
        for phase, off in enumerate(ticks, 1):
            def relative(t):
                return round(t-off, 3) if t is not None else None

            next_index = bisect.bisect_right(all_off, off)
            end = min(off+20, all_off[next_index]) if next_index < len(all_off) else off+20
            start = unique([t for t in on if off < t < end])
            alert = unique([t for t in vrd if off < t < end])
            bridge = unique([t for t in acpi if off-1 <= t < off])
            x = [unique([t for t in xreg[i] if abs(t-off) <= 1]) for i in XREG]
            together = None not in x and len(set(x)) == 1
            power = unique([t for t, _, _, _, status, *_ in d.efuse if off < t < end and status == 0x1101])
            acpi_ms = round((off-bridge)*1000) if bridge is not None else None
            vr_ms = round((start-alert)*1000) if start is not None and alert is not None else None
            if acpi_ms is not None:
                metrics["acpi_before_off_ms"].append(acpi_ms)
            if vr_ms is not None:
                metrics["vrd_before_on_ms"].append(vr_ms)
            if together:
                metrics["xreg_off_s"].append(relative(x[0]))
                if phase == 2 and fall == x[0] and duration is not None:
                    metrics["gpi25_fall_xreg_s"].append(relative(fall))
            if power is not None:
                metrics["efuse_after_off_s"].append(relative(power))
            d.tables.add("power_cycles", "incident cycle off_tick acpi_lead_ms on_tick on_delay_s "
                         "vrd_delay_s vrd_lead_to_on_ms efuse1101_delay_s x00_tick x0c_tick x38_tick "
                         "xreg_same_tick gpi25_rise_tick gpi25_fall_tick gpi25_high_s prior31_age_at_first_off_s",
                         incident, phase, off, acpi_ms, start, relative(start), relative(alert), vr_ms,
                         relative(power), *x, together, rise, fall, duration, age)
    labels = [("gpi25_high_s", "GPI 25: длительность по записям, с"),
              ("gpi25_fall_xreg_s", "Сброс GPI 25 вместе с XReg относительно OFF №2, с"),
              ("xreg_off_s", "Три XReg в один tick относительно OFF, с"),
              ("acpi_before_off_ms", "SBRIDGE_ACPI ↑ до OFF, мс"),
              ("vrd_before_on_ms", "VRD_ALERT ↑ до ON, мс"),
              ("efuse_after_off_s", "EFUSE 0x1101 после OFF, с"),
              ("prior_s", "Возраст последней записи класса 31 перед OFF №1, с")]
    d.summary.update(power_cycle_count=d.tables.count["power_cycles"], gpi25_rises=len(rises), gpi25_falls=len(falls),
                     xreg_off_counts={hex(k): len(xreg[k]) for k in XREG},
                     power_timing=[(label, *span(metrics[k])) for k, label in labels])


def analyze(d, groups, continuous):
    series = registers(d)
    if not continuous:
        return
    if groups:
        comparisons(d, series)
    edges = list(changes(d.scan))
    for key, idx, old, new, where, source in edges:
        width = SCAN[key][1]*2
        d.tables.add("hardware_changes", "utc_estimated tick section offset key field source old new xor_mask",
                     *where, key, idx, source, *(f"0x{v:0{width}x}" for v in (old, new, old ^ new)))
    if groups:
        bit_counts(d, groups, edges)
        cycles(d, groups, edges)
