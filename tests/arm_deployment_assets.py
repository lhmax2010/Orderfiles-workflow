"""Exercise stripped R5 kdbus deployment and three independent ARM gate mutations."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import argparse
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"workflow/v1"), str(ROOT/"workflow/generic")]
from deployment import deployment_sections
from elf_inventory import bound_arm_attributes
from elftools.elf.elffile import ELFFile
from provenance import read, sha


def run(base, readelf):
    row = read(base/"BASELINE_VALIDATION.json")["links"]["libglib-2.0.so.0"]
    a,b = (Path(row[k]["path"]) for k in ("elf","packaged_elf"))
    assert deployment_sections(a,b,(base/"gbs.log").read_text(), package="glib2",rpm_arch="arm",libdir="usr/lib",
           build_directories=("glib","gobject","gio","gmodule"),packaged_filename=a.name+".extension-kdbus")==row["deployment"]
    check = bound_arm_attributes
    assert check(a,b,row["elf"]["sha256"],readelf)["deployed"] == "REMOVED_BY_STRIP"
    rejects = TestCase().assertRaisesRegex
    with rejects(ValueError,"missing pre-strip"):
        check(b,b,sha(b),readelf)
    with TemporaryDirectory() as d:
        dest = Path(d)/"mutated"
        with a.open("rb") as f:
            offset = ELFFile(f).get_section_by_name(".ARM.attributes")["sh_offset"]
        data = bytearray(a.read_bytes())
        data[offset+1] ^= 1
        dest.write_bytes(data)
        with rejects(ValueError,"attributes differ"):
            check(a,dest,sha(a),readelf)
    ordinary = base/"link-evidence/glib"/a.name
    with rejects(ValueError,"observed link identity"):
        check(ordinary,b,row["elf"]["sha256"],readelf)
    print("PASS R5 kdbus libglib and three ARM mutations")


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("base",type=Path)
    p.add_argument("readelf",type=Path)
    args=p.parse_args()
    run(args.base,args.readelf)
