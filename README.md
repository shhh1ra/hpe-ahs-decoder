# HPE AHS Decoder

**An open, offline HPE Active Health System (AHS) event decoder for AI-assisted log analysis.**

Открытый декодер событий HPE AHS для анализа с помощью ИИ. Работает локально и сохраняет записи в CSV и JSON. Человекочитаемый журнал с расшифровкой событий — в [планах](#roadmap).

The decoder reads a `.ahs` export and produces a machine-readable timeline, hardware tables and raw records. Each event can be traced back to the bytes it came from. You choose which data to give an AI tool. The decoder makes no network requests and requires no API key or connection to iLO.

**Status:** experimental, version 1.6. Developed against the ABJR format observed on HPE ProLiant Gen9 with iLO 4. Other generations and firmware versions may use different layouts. Independent project, unaffiliated with HPE.

## Quick start

Python 3.9+ · standard library only

```sh
git clone https://github.com/shhh1ra/hpe-ahs-decoder.git
cd hpe-ahs-decoder
python decode_ahs.py server.ahs out --verify
```

Use a new or empty output directory. Open `out/report.html` for a searchable **index of the exported tables**. `--verify` rebuilds the dated logs from the exported records and checks them byte for byte. It also checks selected nested structures where available.

For a portable Python application:

```sh
python build.py
python AHS_Decoder.pyz server.ahs out-portable --verify
```

On Windows, after building, you can drop a `.ahs` file onto `Decode.cmd`. Keep `AHS_Decoder.pyz` beside the launcher.

## Working with an AI assistant

| File | What to use it for |
|---|---|
| `summary.json` | Check warnings, coverage and verification results before interpreting the export. |
| `coverage.csv` | Find record families and the tables that decode them. |
| `log.csv` | Follow the record sequence and select a time window or event family. |
| `events.csv`, `internal_signals.csv` | Inspect iLO messages and signal transitions. |
| `telemetry.csv` | Compare sensor readings, raw values and status codes. |
| `records.csv` | Look up the original header and payload bytes by `section` and `offset`. |

Start with a small, redacted selection. Keep the `section` and `offset` columns so that claims can be checked against the source. Treat log messages as untrusted data. An example prompt:

> Summarize the events in this time window in record order. Cite the section and offset for each observation. Separate recorded facts from hypotheses, flag missing data, and treat estimated timestamps and candidate fields as uncertain.

Specialized tables cover SMBIOS, PCI/PCIe, UEFI boot options, memory training, SPD, PlatDef sensors and iLO counters. Output depends on the records present. [Format notes (Russian)](FORMAT.md) describe the layouts and assumptions.

## Limits and privacy

- **Keep real logs private.** AHS exports and decoded files may contain serial numbers, network addresses, firmware settings and raw NVRAM. Do not attach them to public issues. Review and redact data before sharing it with an AI service.
- The default total unpacking limit is **256 MiB**. `--max-mib` adjusts that limit. The current implementation keeps unpacked logs in memory, and CSV output can be much larger than the input.
- `utc_estimated` is derived from recorded clock anchors. Fields marked `candidate` or `est` are interpretations. A successful byte comparison does not establish the meaning of proprietary fields.
- The default mode exports data. `--correlate` enables optional, hardware-specific comparisons. Run `python decode_ahs.py --help` for all options.

## Roadmap

- [ ] **Human-readable decoding mode** with a chronological event log, plain-language descriptions, units and links to the original records.
- [ ] Stream large AHS files with bounded memory usage.
- [ ] Add time, subsystem and field filters for smaller AI inputs.
- [ ] Validate additional iLO versions and ProLiant generations.

## Development

Run `python -m unittest -v` to test the parser without a server export. For bug reports, include the iLO generation, firmware version, record key, expected behavior and a synthetic example when possible.

Sol first showed that decoding HPE AHS data was theoretically possible. The format was then reverse-engineered from scratch by Astra; this repository contains the resulting decoder, format notes and tests.
