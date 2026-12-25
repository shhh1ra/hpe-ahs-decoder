"""Build a portable Python application without any log data or third-party packages."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parent
FILES = ["decode_ahs.py","ahs_container.py","ahs_schema.py","ahs_report.py","ahs_verify.py","ahs_power.py",
         "ahs_detail.py","ahs_memory.py","ahs_pci.py","ahs_boot.py","ahs_dmi.py","ahs_firmware.py",
         "ahs_platdef.py","ahs_archive.py","ahs_ilo.py","ahs_routes.py"]


if __name__=="__main__":
    with ZipFile(ROOT/"AHS_Decoder.pyz","w",compression=ZIP_DEFLATED) as z:
        for name in FILES:
            z.write(ROOT/name,name)
        z.writestr("__main__.py","from decode_ahs import main\nraise SystemExit(main())\n")
