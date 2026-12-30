"""Real-asset negative gates. Run after Eina Entry/Temporal fixed replay succeeds."""
import argparse
from copy import deepcopy
from io import BytesIO
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"workflow/generic"))
from capture import observe_profile
from core import Inputs, published_generation
from gbs_replay import host_locks
from identity import functions, project
from package_inputs import package_inputs
from provenance import descriptor, need, read, write
from release_validator import (archive_inputs, canonical_map, compare_closures, compare_segments, loader_provider, run_oracle,
                               same_arm_states, validate)
from replay import layout
from elftools.elf.elffile import ELFFile

PARSER=argparse.ArgumentParser(description=__doc__)
for name in ("assets", "cases", "out"):
    PARSER.add_argument("--"+name, type=Path, required=True)
PARSER.add_argument("--lock", type=Path, required=True, action="append")
args=PARSER.parse_args()
assets,cases,out=(d.resolve() for d in (args.assets,args.cases,args.out))
out.mkdir()
entry=cases/"eina-entry"
native=cases/"eina-temporal"
entry_pkg=assets/"cases/eina-entry/package.json"
native_pkg=assets/"cases/eina-temporal/package.json"
target,contract=package_inputs(entry_pkg)
entry_data=Inputs(target,package=entry_pkg)
n_path,n_contract=package_inputs(native_pkg)
native_data=Inputs(n_path,package=native_pkg)
stage=entry/"release-validated"
order=entry/"generation-run/generation/release.order"
actual_archive=stage/"link-evidence/candidate-link.tar"
base_archive=entry_data.closure
base_map=entry_data.release["map"]
library=entry_data.name
candidates=order.read_text().splitlines()
original=stage/"baseline"/library
optimized=stage/"ordered"/library
found={}

def rejects(key, predicate, callback):
    try:
        callback()
    except (ValueError, subprocess.CalledProcessError) as error:
        message=str(error)
        need(predicate in message, f"wrong predicate for {key}: {message}")
        found[key]={"status":"PASS","observed":message,"expected_predicate":predicate}
        write(out/"IN_PROGRESS.json",found)
    else:
        raise AssertionError(f"unexpected acceptance: {key}")


def archive_change(path, destination, mutation):
    with tarfile.open(path) as src, tarfile.open(destination,"w") as dst:
        for element in src:
            info=deepcopy(element)
            if info.isfile():
                data=src.extractfile(element).read()
                if info.name.endswith("/response.txt"):
                    data=mutation(data.decode()).encode()
                info.size=len(data)
                dst.addfile(info,BytesIO(data))
            else:
                dst.addfile(info)
    return destination


_,_,members=archive_inputs(base_archive)
guest,=set(entry_data.release["build_roots"].values())
rogue=out/"rogue.map"
rogue.write_text(re.sub(r"(?m)( {9})src/lib/[^:]+",r"\1outside.o",base_map.read_text(),count=1))
rejects("canonical_map_outside_closure","outside frozen closure",lambda: canonical_map(rogue,guest,members))

bad=archive_change(actual_archive,out/"escape.tar",lambda s:s.replace("/eina-link/startup.order","/../eina-link/startup.order"))
rejects("archive_root_escape","escaping archive_root",
        lambda: compare_closures(base_archive,bad,order,"captured-defaults"))
for key, flag in (("icf","--icf=all"),("icf_short","-icf=all"),
                  ("cdsort","--call-graph-profile-sort=hfsort"),("bp","--bp-startup-sort")):
    changed=archive_change(base_archive,out/f"captured-{key}.tar",lambda s: s+"\n"+flag+"\n")
    rejects(f"captured_defaults_{key}","unapproved Release layout",
            lambda: compare_closures(changed,actual_archive,order,"captured-defaults"))

wrong_lld=out/"wrong.ld"
wrong_lld.write_text("0"*64+"  ld.lld\n")
rejects("wrong_lld_sha","wrong actual LLD SHA256",
        lambda: validate(entry_pkg,entry/"generation-run",entry/"gbs/rpms",out/"wrong-link",assets,
                         frozen_linker_receipt=wrong_lld))
rejects("rpm_uses_other_published_order","RPM order file differs",
        lambda: validate(entry_pkg,entry/"generation-run",native/"gbs/rpms",out/"other-rpm",assets))

# Pair an original ELF with an altered address in its real candidate Map.
views=out/"altered-layout"
for role,file in (("baseline",original),("ordered",optimized)):
    participant=views/role
    participant.mkdir(parents=True)
    (participant/library).symlink_to(file)
    text=file.with_name("link.map").read_text()
    if role=="ordered":
        name=candidates[0]
        pattern=rf"(?m)^([ \t]*)[0-9a-f]+([ \t]+[0-9a-f]+[ \t]+[0-9a-f]+[ \t]+\d+ {{17}}{re.escape(name)})$"
        text,count=re.subn(pattern,r"\g<1>1\2",text,count=1)
        need(count==1,"fixture did not mutate a real symbol row")
    (participant/"link.map").write_text(text)
rejects("actual_placement_corrupted","no Map/ELF placement",lambda: layout(views,library,candidates,entry_data.readelf))

number,offset=None,None
with optimized.open("rb") as fd:
    elf=ELFFile(fd)
    symbols=elf.get_section_by_name(".symtab")
    for i,sym in enumerate(symbols.iter_symbols()):
        if sym.name==candidates[0] and sym["st_size"] and isinstance(sym["st_shndx"],int):
            number=sym["st_value"]
            offset=symbols["sh_offset"]+i*symbols["sh_entsize"]+4
            break
    segments=list(elf.iter_segments())
    stack,=[i for i,seg in enumerate(segments) if seg["p_type"]=="PT_GNU_STACK"]
    stack_flags=segments[stack]["p_flags"]
    phflags=elf["e_phoff"]+stack*elf["e_phentsize"]+24
need(offset is not None,"cannot locate ranked physical STT_FUNC")
payload=bytearray(optimized.read_bytes())
struct.pack_into("<I",payload,offset,number^1)
thumb=out/"mutated-thumb.so"; thumb.write_bytes(payload)
rejects("thumb_changed","mapping symbols disagree",lambda: same_arm_states(original,thumb,set(candidates)))
payload=bytearray(optimized.read_bytes())
struct.pack_into("<I",payload,phflags,stack_flags^1)
segment=out/"mutated-segment.so"; segment.write_bytes(payload)
rejects("segment_changed","segment inventory changed",lambda: compare_segments(original,segment))

def copy_paths(value, folder):
    if isinstance(value,dict):
        if "sha256" in value and "path" in value:
            return {**value, "path":str((folder/value["path"]).resolve())}
        return {k:copy_paths(v,folder) for k,v in value.items()}
    if isinstance(value,list):
        return [copy_paths(v,folder) for v in value]
    return value


def observed(case, real_package, patch, expected):
    dest=out/case; dest.mkdir()
    pkg=copy_paths(read(real_package),real_package.parent)
    real_target=Path(pkg["target"]["path"])
    data=copy_paths(read(real_target),real_target.parent)
    for side in ("training","release"):
        for obj in data[side]["objects"]:
            obj["tu"]["cwd"]=str((real_target.parent/obj["tu"]["cwd"]).resolve())
        proof=f"{side}_root"
        data["identity_proofs"][proof]=str((real_target.parent/data["identity_proofs"][proof]).resolve())
    input_capture=Path(data["profile"]["capture"]["path"])
    capture=copy_paths(read(input_capture),input_capture.parent)
    patch(pkg,data,capture,dest)
    write(dest/"capture.json",capture)
    data["profile"]["capture"]=descriptor(dest/"capture.json")
    write(dest/"target.json",data)
    pkg["target"]=descriptor(dest/"target.json")
    write(dest/"package.json",pkg)
    cmd=[sys.executable,"-B",Path(__file__).resolve().parents[1]/"workflow/generic/core.py","generate",
         "--package-manifest",dest/"package.json","--out",dest/"generation"]
    run=subprocess.run(cmd,capture_output=True,text=True)
    (dest/"stdout").write_text(run.stdout+run.stderr)
    active=dest/"generation/active.json"
    need(run.returncode!=0 and expected in run.stderr and (not active.exists() or read(active)["state"]=="FAILED"),
         f"wrong CLI negative result {case}: {run.stdout+run.stderr}")
    found[case]={"status":"PASS","observed":run.stderr.strip(),"test_log":descriptor(dest/"stdout")}
    write(out/"IN_PROGRESS.json",found)


def wrong_root(pkg,data,capture,d):
    for obj in data["training"]["objects"]:
        obj["tu"]["source_root"]="/home"


observed("source_root_escaping_manifest",entry_pkg,wrong_root,"original GBS depfile differs from its projected source/object bindings")
observed("wrong_provider",entry_pkg,lambda p,d,c,o:c.update(provider="alien"),"capture provider mismatch")
observed("wrong_receipt_build_id",entry_pkg,lambda p,d,c,o:c.update(build_id="00"),"capture Build ID mismatch")
observed("none_with_marker",entry_pkg,lambda p,d,c,o:p["phase_event"].update(symbol="sentinel"),"NONE forbids")
observed("wrong_profile_factory",entry_pkg,lambda p,d,c,o:d["profile"].update(format="unknown"),"unsupported profile type")
observed("missing_acquisition",entry_pkg,lambda p,d,c,o:c["records"].pop(),"incomplete or reused capture workload")

def mark_entry(symbol):
    def change(pkg,data,capture,directory):
        flag={"kind":"MARKER","symbol":symbol}
        pkg["phase_event"]=data["profile"]["phase_event"]=capture["phase_event"]=flag
    return change

observed("undefined_entry_marker",entry_pkg,mark_entry("missing_marker_definition"),
         "marker lacks a unique training definition")
observed("entry_declares_unobserved_marker",entry_pkg,mark_entry("eina_init"),
         "Entry raw header, Build ID, completeness or phase differs")

def bad_entry(pkg,data,capture,directory):
    original=Path(capture["records"][0]["timed_raw"]["path"])
    target=directory/original.name
    target.write_text("\n".join(original.read_text().splitlines()[:-1])+"\n")
    capture["records"][0]["timed_raw"]=descriptor(target)

observed("incomplete_raw_entry",entry_pkg,bad_entry,"Entry raw header, Build ID, completeness or phase differs")

def missing_raw(pkg,data,capture,directory):
    ref=capture["records"][0]["timed_raw"]
    ref["path"]=str(directory/Path(ref["path"]).name)

def truncated_raw(pkg,data,capture,directory):
    origin=Path(capture["records"][0]["timed_raw"]["path"])
    copy=directory/origin.name
    copy.write_bytes(origin.read_bytes()[:64])
    capture["records"][0]["timed_raw"]=descriptor(copy)

observed("missing_profraw",native_pkg,missing_raw,"artifact SHA256 mismatch")
observed("truncated_profraw",native_pkg,truncated_raw,"llvm-profdata exit")

def altered_closure(pkg,data,capture,directory):
    destination=directory/"edited-closure.tar"
    _,_,members=archive_inputs(base_archive)
    key=next(name for name in members if name.endswith("/eina_main.c.o"))
    with tarfile.open(base_archive) as source, tarfile.open(destination,"w") as new:
        for entry in source:
            if entry.isfile():
                body=source.extractfile(entry).read()
                if entry.name.endswith("/"+key):
                    body=body[:-1]+bytes([body[-1]^1])
                new.addfile(entry,BytesIO(body))
            else:
                new.addfile(entry)
    data["release"]["closure"]=descriptor(destination)

observed("wrong_release_object_bytes",entry_pkg,altered_closure,"Release ET_REL differs from captured closure")
stale=out/"stale-publication"
shutil.copytree(entry/"generation-run",stale)
record=stale/"generation/generation.json"
edited=read(record)
edited["dso_name"]+=".bad"
write(record,edited)
rejects("stale_publication","receipt differs from its publication record",lambda: published_generation(stale))
actual_loader=(stage/"oracle-ordered/stderr").read_text()
rejects("wrong_loaded_dso","loader did not use",
        lambda: loader_provider(actual_loader,library,original))

def wrong_raw(pkg,data,capture,d):
    other=assets/"cases/ff-temporal/capture.json"
    real=read(other)["records"][0]["timed_raw"]
    path=d/Path(capture["records"][0]["timed_raw"]["path"]).name
    path.write_bytes((other.parent/real["path"]).read_bytes())
    capture["records"][0]["timed_raw"]=descriptor(path)

observed("wrong_actual_raw_build_id",native_pkg,wrong_raw,"Profile Build ID does not match")
runs=[observe_profile(native_data.profdata,path,native_data.training["build_id"])[1] for path,_ in native_data.profile.paths]
observed_names={name.rsplit(";",1)[-1] for run in runs for name in run}
with native_data.training["elf"].open("rb") as stream:
    symtab=ELFFile(stream).get_section_by_name(".symtab")
    available={s.name for s in symtab.iter_symbols() if s["st_size"] and s["st_info"]["type"]=="STT_FUNC"}
missing=next(name for name in sorted(available-observed_names) if len(functions(native_data.training["elf"],{name})[name])==1)

def source_marker(pkg,data,capture,d):
    marker={"kind":"MARKER","symbol":missing}
    pkg["phase_event"]=data["profile"]["phase_event"]=capture["phase_event"]=marker

observed("temporal_marker_absent_from_real_trace",native_pkg,source_marker,"missing or ambiguous actual phase marker")

rows=(entry/"generation-run/generation/identity.tsv").read_text().splitlines()[1:]
a=rows[0].split("\t")
first=a[0]
other=next(row.split("\t")[0] for row in rows if row.partition(";")[0]!=first.partition(";")[0])
wrong=other.partition(";")[0]+";"+first.partition(";")[2]
ranked,rejected,_=project([first,wrong],entry_data.training,entry_data.release)
need(len(ranked)==1 and rejected[1][2]=="IRPGO_NAMESPACE_MISMATCH", "Entry wrong TU did not fail closed")
found["entry_relpath_cross_tu"]={"status":"PASS","real_identity":first,"collision":wrong,"observed":rejected[1][2]}

# Use the real QEMU oracle, then tamper with the bytes leaving its process.
oracle=deepcopy(contract["oracle"])
oracle["argv"]=["{python}","-c",
    "import subprocess,sys; p=subprocess.run(sys.argv[1:],capture_output=True,check=True); sys.stdout.buffer.write(p.stdout+b'bad-output\\n')",
    *oracle["argv"]]
with host_locks(args.lock):
    rejects("actual_oracle_stdout_changed","oracle stdout or execution changed",
            lambda: run_oracle(oracle,optimized,out/"altered-oracle",assets,Path(__file__).resolve().parents[1]))
write(out/"RESULTS.json",{"status":"PASS","cases":found,"count":len(found)})
