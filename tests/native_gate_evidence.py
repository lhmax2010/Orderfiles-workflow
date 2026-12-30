"""Replay native, capture and packaging rejections against frozen Phase 4 assets."""
import argparse
from copy import deepcopy
from pathlib import Path
import shutil
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools/package-capture"))
from native_eina import debug_inventory, deployment_sections, order_link_scope, order_members, package_metadata
from package_capture import require_workload_match, require_temporal_owner
from provenance import descriptor, need, read, sha, write
from release_validator import archive_inputs, normalized
from elftools.elf.elffile import ELFFile


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("native","capture","out"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    args.out.mkdir()
    facts=read(args.native)
    base,candidate=facts["baseline"],facts["ordered"]
    linked=Path(candidate["side"]["elf"]["path"])
    payload=Path(candidate["payload"]["path"])
    seed=Path(candidate["rpm"]["path"]).parents[1].joinpath("gbs.log").read_text()
    _,argv,members=archive_inputs(Path(candidate["side"]["closure"]["path"]))
    _,events=normalized(argv)
    order=Path(facts["order"]["path"])
    rpms=lambda row:{key:Path(value["path"]) for key,value in row["outputs"]["rpms"].items()}
    debug_inventory(rpms(candidate),args.out/"positive",payload)
    deployment_sections(linked,payload,seed)
    order_members(members,order,events)
    order_link_scope([Path(candidate["link_argv"]["path"]).read_text().strip()],True)
    package_metadata(base["rpm_info"],candidate["rpm_info"])
    cases={}
    def rejects(label, text, action):
        try:
            action()
        except ValueError as error:
            need(text in str(error),f"incorrect rejection for {label}: {error}")
            cases[label]={"status":"PASS","diagnostic":str(error)}
        else:
            raise AssertionError(f"unexpected success: {label}")
    rejects("missing_debuginfo","missing matching",lambda:debug_inventory({},args.out/"missing",payload))
    rejects("wrong_debuginfo_build_id","Build ID mismatch",lambda:debug_inventory(rpms(base),args.out/"wrong",payload))
    wrong=args.out/"wrong.order"
    wrong.write_bytes(order.read_bytes()+b"wrong_native_rank\n")
    rejects("wrong_order_sha","archive SHA mismatch",lambda:order_members(members,wrong,events))
    target=Path(candidate["link_argv"]["path"]).read_text().strip()
    rejects("order_on_other_target","non-target",lambda:order_link_scope([target,target.replace(
        "-o src/lib/eina/libeina.so.1.25.1","-o src/lib/other/libother.so.1")],True))
    for field in ("requires","provides","files"):
        changed=deepcopy(candidate["rpm_info"])
        changed[field].append("negative-fixture")
        rejects("rpm_"+field+"_changed","metadata, dependencies or file list",lambda:package_metadata(base["rpm_info"],changed))
    mutant=args.out/"changed-alloc.so"
    shutil.copyfile(payload,mutant)
    with mutant.open("rb+") as f:
        elf=ELFFile(f)
        offset=elf.get_section_by_name(".text")["sh_offset"]
        f.seek(offset)
        original=f.read(1)
        f.seek(offset)
        f.write(bytes([original[0]^1]))
    rejects("changed_alloc","changed SHF_ALLOC",lambda:deployment_sections(linked,mutant,seed))
    rejects("changed_id_no_seed","without observed target seed",lambda:deployment_sections(linked,payload,"--build-id-seed only"))
    cap=read(args.capture)["records"][0]
    raw=Path(cap["timed_raw"]["path"])
    need(sha(raw)==cap["timed_raw"]["sha256"],"frozen raw Profile changed")
    require_temporal_owner(raw,cap["build_id"],cap["pid"])
    require_workload_match(cap["oracle_sha256"],cap["oracle_sha256"])
    rejects("training_oracle_mismatch","Training output differs",
            lambda:require_workload_match(sha(raw),cap["oracle_sha256"]))
    rejects("profraw_pid_mismatch","does not bind",lambda:require_temporal_owner(raw,cap["build_id"],cap["pid"]+1))
    write(args.out/"RESULTS.json",{"status":"PASS","count":len(cases),"tests":cases,
          "native":descriptor(args.native),"capture":descriptor(args.capture),"evidence_kind":"MUTATIONS_OF_REAL_PHASE4_ASSETS"})


if __name__=="__main__":
    main()
