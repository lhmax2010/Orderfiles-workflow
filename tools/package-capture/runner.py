"""Drive fresh single-DSO GBS experiments through the Common build/collection interfaces."""
import argparse
from copy import deepcopy
from pathlib import Path
import os
import shutil
import subprocess
import sys

REPO=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(REPO/"workflow/generic"))
from gbs_package import build, checked_resources, prepare_config, unpack
from gbs_replay import host_locks
from identity import image
from package_capture import collection, retain_runtime
from provenance import descriptor, need, read, sha, write, parse_json

from adapters import adapter_for, registry, role_files, staged_role, workloads_for
from oracle import run_workloads
from offline_gbs import inputs as validate_inputs, installed, manifest, repository

MODES={"entry":"g","temporal":"n"}


def migrate(value, owner):
    if isinstance(value,dict):
        if {"path","sha256"} <= value.keys():
            return {**value,"path":os.path.relpath(value["path"],owner)}
        return {key:migrate(item,owner) for key,item in value.items()}
    if isinstance(value,list):
        return [migrate(item,owner) for item in value]
    return value


def tool_paths(assets):
    return {label:assets/"bin"/exe for label,exe in (
        ("profdata","llvm-profdata"),("lld","ld.lld"),("objdump","llvm-objdump"),
        ("readelf","readelf"),("qemu","qemu-arm-static"))}


def target_tools(worker):
    result={k:sha(worker/"usr/bin"/k) for k in ("clang","ld.lld","llvm-objdump","llvm-profdata")}
    profile=worker/"usr/lib/clang/22/lib/linux/libclang_rt.profile-arm.a"
    result["compiler_rt_profile"]=sha(profile)
    return result


def process_role(adapter, mode, lane, worker, output, assets, tools, baseline):
    ev,target,executable=role_files(adapter,output)
    side,root,guest,evidence=adapter.source_evidence(ev,worker,mode,tools["qemu"],lane)
    need(sha(target)==side["elf"]["sha256"],"new RPM deployment ELF differs from actual link")
    current=target_tools(worker)
    result={"status":"PASS","source":side,"source_tree":str(root),"guest_source_tree":str(guest),
            "target":descriptor(target),"program":descriptor(executable),"evidence":evidence,
            "build_id":image(target,3)[0],"tools":current,"owned_worker":str(worker)}
    if mode=="baseline":
        runtime=lane/"runtime"
        extras=adapter.libraries(result)
        if not runtime.exists():
            retain_runtime(tools["qemu"],worker,executable,target.parent,runtime,extra_libraries=extras)
        workloads=workloads_for(adapter,assets)
        oracle_workloads=workloads_for(adapter,assets,evaluation=True)
        evaluated=run_workloads(adapter,result["program"],oracle_workloads,tools["qemu"],runtime,target,lane/"baseline-oracle",
                                libraries=extras)
        for item,observation in zip(workloads,evaluated):
            item["oracle_sha256"]=observation["sha256"]
        oracle_output={"scenarios":evaluated}
        write(lane/"oracle-expected.json",oracle_output)
        result.update({"workloads":workloads,"oracle_workloads":oracle_workloads,"runtime":str(runtime),"expected":descriptor(lane/"oracle-expected.json")})
    else:
        need(current==baseline["tools"],"GBS Training toolchain differs from fresh baseline")
        collector=MODES[mode]
        captured=collection(collector,tools["qemu"],worker,target,adapter.SONAME,adapter.NAME,adapter.PHASE,
             baseline["workloads"],tools["profdata"],lane/"capture",lambda item,folder:adapter.workload(executable,item,folder),
             extra_libraries=adapter.libraries(result))
        result["capture"]=descriptor(captured)
    write(lane/"ROLE.json",result)
    return result


def owned_worker(run, lane, worker):
    root=run.resolve(strict=True)/"runs"
    exact_lane=lane.resolve(strict=True)
    exact=worker.resolve(strict=True)
    expected=exact_lane/"GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
    need(exact_lane==lane.absolute() and exact_lane.is_relative_to(root) and not worker.is_symlink()
         and worker.absolute()==expected and exact==expected, "unowned or symlinked GBS worker")
    receipt=read(exact_lane/"ROLE.json")
    need(receipt["status"]=="PASS" and receipt["owned_worker"]==str(expected), "unsealed GBS worker")
    return exact


def retire(phase,worker,lane,dependencies):
    """Retire only the exact worker of the sealed stage inside the dedicated run."""
    exact=owned_worker(phase,lane,worker)
    mounts=subprocess.check_output(["findmnt","-Jln","--output","TARGET"],text=True)
    targets=[item["target"] for item in parse_json(mounts)["filesystems"]]
    need(not any(x==str(exact) or x.startswith(str(exact)+"/") for x in targets), "GBS worker still mounted")
    (lane/"installed-dependencies.txt").write_text("\n".join(dependencies)+"\n")
    cmd=["sudo","-n","/usr/sbin/chroot",exact,"/usr/bin/find","/","-xdev","-mindepth","1","-delete"]
    write(lane/"retire.argv.json",list(map(str,cmd)))
    with (lane/"retire.log").open("w") as out:
        subprocess.run(cmd,check=True,stdout=out,stderr=subprocess.STDOUT,timeout=120)
    need(not list(exact.iterdir()),"retired chroot is not empty")
    build_root=exact.parents[2]
    sources=[]
    for rpm in sorted(build_root.glob("local/repos/*/armv7l/SRPMS/*.src.rpm")):
        need(rpm.resolve()==rpm and rpm.is_file(),"unexpected source RPM path")
        sources.append({"filename":rpm.name,"sha256":sha(rpm),"retention":"DIGEST_ONLY"})
        rpm.unlink()
    write(lane/"RETIRED.json",{"worker":str(exact),"status":"PASS","installed_dependency_count":len(dependencies),
                              "source_rpm_digests":sources})


def actual_role(args, adapter, mode, baseline=None):
    phase, assets, tools = args.phase,args.inputs,tool_paths(args.inputs)
    role=phase/"runs"/f"{adapter.NAME}-{mode}"
    role.mkdir()
    stage,spec,macros,names=staged_role(adapter,mode,assets,role)
    if baseline:
        base_lane=Path(baseline["owned_worker"]).parents[3]
        for path in stage.glob("packaging/*.tar.*"):
            previous=base_lane/"source/packaging"/path.name
            if previous.is_file() and sha(previous)==sha(path):
                shared=path.with_name(path.name+".same-source")
                shared.hardlink_to(previous)
                shared.replace(path)
    group=adapter.NAME+"-source"
    approved=repository(args.dependency_lock,args.offline_repo,group)
    worker,rpms=build(stage,spec,role,assets/"approved-gbs.conf",None,macros,names,offline=approved)
    dependencies=installed(worker,group,args.dependency_lock)
    need(target_tools(worker)==args.dependency_lock["target_tools"],"GBS target tools differ from the lock")
    output=role/"extracted"
    for name in names:
        unpack(rpms[name],output)
    result=process_role(adapter,mode,role,worker,output,assets,tools,baseline)
    retire(phase,worker,role,dependencies)
    return result


def generation_inputs(assets, adapter, mode, baseline, training, out):
    tools=tool_paths(assets)
    out.mkdir()
    capture=Path(training["capture"]["path"])
    profile={"format":"entry-v1" if mode=="entry" else "temporal-capture-v1","capture":descriptor(capture),
             "phase_event":adapter.PHASE,"provider":adapter.NAME,
             "workloads":[{"scenario":item["scenario"],"repetitions":item["repetitions"]} for item in baseline["workloads"]]}
    if mode=="entry":
        profile["objdump"]=descriptor(tools["objdump"])
    train,base=deepcopy(training["source"]),deepcopy(baseline["source"])
    proofs={}
    for key, side, record in (("training",train,training),("release",base,baseline)):
        for obj in side["objects"]:
            obj["tu"]["cwd"]=os.path.relpath(obj["tu"]["cwd"],out)
        proofs[f"{key}_root"]=os.path.relpath(record["source_tree"],out)
        proofs[f"{key}_dwarf_root"]=record["guest_source_tree"]
    target=out/"target.json"
    write(target,migrate({"schema":"generic-orderfile-manifest-v2","dso_name":adapter.SONAME,
          "strategy":"google" if mode=="entry" else "llvm-bp","profile":profile,"training":train,"release":base,
          "tools":{"llvm_profdata":descriptor(tools["profdata"]),"lld":descriptor(tools["lld"]),
                   "readelf":descriptor(tools["readelf"])},"identity_proofs":proofs},out))
    conf=out/"oracle-inputs.json"
    write(conf,{"package":adapter.NAME,"program":baseline["program"],"target":baseline["target"],
                "runtime":baseline["runtime"],"qemu":descriptor(tools["qemu"]),"workloads":baseline.get("oracle_workloads",baseline["workloads"]),
                "expected":baseline["expected"]})
    receipts=baseline["evidence"]+training["evidence"]+[descriptor(conf),descriptor(tools["qemu"]),
        baseline["program"],descriptor(Path(adapter.__file__)),descriptor(REPO/"tools/package-capture/oracle.py")]
    receipts.extend(descriptor(Path(item["input"])) for item in baseline["workloads"] if "input" in item)
    stamp=read(capture)
    receipts.extend(row[k] for row in stamp["records"] for k in ("loader","argv"))
    package_file=out/"package.json"
    write(package_file,migrate({"schema":"arm-orderfile-package-v1","package":adapter.NAME,"target":descriptor(target),
         "install_path":adapter.INSTALL_PATH,"phase_event":adapter.PHASE,
         "workloads":[{"scenario":x["scenario"],"repetitions":x["repetitions"],"argv":[training["program"]["path"]]}
                      for x in baseline["workloads"]],
         "release_validation":{"link_policy":adapter.LINK_POLICY,
                               "map_paths":"archive-paths","lld_sha256":baseline["tools"]["ld.lld"],
                               "deployment":baseline["target"]},
         "oracle":{"argv":["{python}","-B","{repo}/tools/package-capture/oracle.py","--config",str(conf),
                       "--artifact","{artifact}","--evidence","{evidence}"],
                   "expected_stdout_sha256":baseline["expected"]["sha256"],"evidence":receipts}},out))
    return package_file


def execute(stage, argv, out, timeout):
    write(out/f"{stage}.argv.json",list(map(str,argv)))
    with (out/f"{stage}.log").open("w") as log:
        proc=subprocess.run(["/usr/bin/time","-v","-o",out/f"{stage}.time",*argv],
                            check=False,stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
    return proc.returncode


def rollback_check(runner, target, published, out, config, locks, baseline):
    copied=out/"retired-publication"
    shutil.copytree(published,copied)
    with (copied/"generation/release.order").open("ab") as order:
        order.write(b"orderfile_rollback_probe_symbol\n")
    invalid=out/"rollback-no-build"
    status=execute("rollback", [sys.executable,"-B",runner,"--package",target,"--generation",copied,
                    "--lane",invalid,"--gbs-config",config,*locks],out,45)
    need(status and not invalid.exists() and "Generation output changed" in (out/"rollback.log").read_text(),
         "changed Orderfile did not block GBS before candidate output")
    need(sha(Path(baseline["target"]["path"]))==baseline["target"]["sha256"],
         "fallback baseline bytes changed")
    write(out/"ROLLBACK.json",{"status":"PASS","changed_order_rejected_before_build":True,
                               "fallback":baseline["target"],"log":descriptor(out/"rollback.log")})


def replay_role(args,adapter,mode,baseline,training):
    out=args.phase/"runs"/f"{adapter.NAME}-{mode}-workflow"
    out.mkdir()
    target=generation_inputs(args.inputs,adapter,mode,baseline,training,out/"inputs")
    logs=out/"generation-run"
    root=REPO/"workflow/generic"
    status=execute("generation",[sys.executable,"-B",root/"core.py","generate",
                      "--package-manifest",target,"--out",logs],out,180)
    if status:
        write(out/"WORKFLOW.json",{"status":"BLOCKED","stage":"generation","exit":status,
              "capture":training["capture"],"generation_log":descriptor(out/"generation.log")})
        return
    published=logs/"generation"
    cfg,_=prepare_config(args.inputs/"approved-gbs.conf",out)
    group=adapter.NAME+"-replay"
    repo,dist=repository(args.dependency_lock,args.offline_repo,group)
    lane=out/"gbs"
    opts=[item for path in args.lock for item in ("--lock",path)]
    with host_locks(args.lock):
        observed=checked_resources(out)
        write(out/"replay-resources.json",observed)
    rollback_check(root/"gbs_replay.py",target,logs,out,cfg,opts,baseline)
    status=execute("replay",[sys.executable,"-B",root/"gbs_replay.py","--package",target,"--generation",logs,
                  "--lane",lane,"--gbs-config",cfg,"--offline-repo",repo,"--offline-buildconf",dist,*opts],out,580)
    if status:
        write(out/"WORKFLOW.json",{"status":"BLOCKED","stage":"replay","exit":status,"log":descriptor(out/"replay.log")})
        return
    validated=out/"validated"
    with host_locks(args.lock):
        status=execute("validation",[sys.executable,"-B",root/"release_validator.py","--package",target,
                    "--generation",logs,"--rpm-dir",lane/"rpms","--out",validated,"--assets",args.inputs],out,150)
        if status:
            write(out/"WORKFLOW.json",{"status":"BLOCKED","stage":"validation","exit":status,"log":descriptor(out/"validation.log")})
            return
        # Preserve the actual isolated RPMs, linker response closure, and validator receipt before retiring worker.
        worker=lane/"GBS-ROOT/local/BUILD-ROOTS/scratch.armv7l.0"
        dependencies=installed(worker,group,args.dependency_lock)
        write(lane/"ROLE.json",{"status":"PASS","validation":descriptor(validated/"VALIDATION.json"),
                                "owned_worker":str(worker)})
        retire(args.phase,worker,lane,dependencies)
    write(out/"WORKFLOW.json",{"status":"PASS","package":adapter.NAME,"collector":mode,
          "generation":descriptor(published/"generation.json"),"order":descriptor(published/"release.order"),
          "capture":training["capture"],"validation":descriptor(validated/"VALIDATION.json"),
          "published_order_only":True,"rollback_reference":baseline["target"]})


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package",choices=registry(),required=True)
    for name in ("phase","inputs","offline-repo"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--lock",type=Path,action="append",required=True)
    parser.add_argument("--dependency-manifest",type=Path)
    args=parser.parse_args()
    args.phase=args.phase.resolve(strict=True)
    args.inputs=args.inputs.resolve(strict=True)
    args.offline_repo=args.offline_repo.resolve(strict=True)
    args.dependency_lock=read(args.dependency_manifest) if args.dependency_manifest else manifest()
    adapter=adapter_for(args.package)
    validate_inputs(args.dependency_lock,adapter.NAME,args.inputs)
    (args.phase/"runs").mkdir()
    experiment={"status":"STARTED","package":adapter.NAME,"recovery_used":False}
    report=args.phase/"runs"/f"{adapter.NAME}-FRESH.json"
    write(report,experiment)
    stage="baseline"
    try:
        with host_locks(args.lock):
            baseline=actual_role(args,adapter,"baseline")
        experiment["baseline"]=descriptor(args.phase/"runs"/f"{adapter.NAME}-baseline/ROLE.json")
        for mode in MODES:
            stage=mode
            with host_locks(args.lock):
                training=actual_role(args,adapter,mode,baseline)
            replay_role(args,adapter,mode,baseline,training)
            proof=read(args.phase/"runs"/f"{adapter.NAME}-{mode}-workflow/WORKFLOW.json")
            experiment[mode]=proof
            need(proof["status"]=="PASS",f"{mode} {proof.get('stage','workflow')} rejected")
        experiment["status"]="PASS"
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as error:
        experiment.update(status="BLOCKED",failed_stage=stage,diagnostic=str(error))
        print(f"{adapter.NAME}/{stage}: {error}",file=sys.stderr)
    write(report,experiment)
    return int(experiment["status"]!="PASS")


if __name__=="__main__":
    raise SystemExit(main())
