"""Execute isolated, manifest-bound ARM QEMU workloads and retain process evidence."""
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess

from capture import observe_profile, process_start
from entry_profile import parse_entry
from identity import image
from provenance import descriptor, need, sha, write
from release_validator import loader_provider


def environment():
    blocked={"LD_PRELOAD","LD_LIBRARY_PATH","LD_AUDIT","LD_DEBUG","LLVM_PROFILE_FILE","ORDERFILE_ENTRY_PATH"}
    return {k:v for k,v in os.environ.items() if k not in blocked}


def qemu_args(qemu, sysroot, library_dir, extra_libraries=()):
    libraries=":".join(map(str,(library_dir,*extra_libraries)))
    return [qemu,"-cpu","cortex-a15","-L",sysroot,"-E",f"LD_LIBRARY_PATH={libraries}"]


def retain_runtime(qemu, worker, executable, library_dir, dest, *, extra_libraries=()):
    """Copy only dependency paths the new uninstrumented ARM loader actually resolved."""
    command=[*qemu_args(qemu,worker,library_dir,extra_libraries),"-E","LD_TRACE_LOADED_OBJECTS=1",executable]
    trace=subprocess.run(command, text=True,check=True,capture_output=True,env=environment(),timeout=30)
    need("not found" not in trace.stdout and not trace.stderr.strip(),"cannot seal dynamically resolved runtime")
    interpreter=subprocess.check_output(["readelf","-l",executable],text=True)
    loader,=re.findall(r"Requesting program interpreter:\s*([^\]]+)",interpreter)
    paths={Path(loader)}
    for line in trace.stdout.splitlines():
        words=line.strip().split()
        if "=>" in words:
            candidate=Path(words[words.index("=>")+1])
            if candidate.is_absolute() and not any(candidate.is_relative_to(root) for root in (library_dir,*extra_libraries)):
                paths.add(candidate)
    dest.mkdir(parents=True)
    (dest/"ld-trace.txt").write_text(trace.stdout)
    files=[]
    for guest in sorted(paths):
        source=(worker/guest.relative_to("/")).resolve(strict=True)
        need(source.is_relative_to(worker.resolve()),f"runtime provider escapes fresh worker: {guest}")
        target=dest/guest.relative_to("/")
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(source,target)
        files.append(descriptor(target))
    write(dest/"RUNTIME.json",{"argv":list(map(str,command)),"files":files,"source_worker":str(worker)})
    return files


def process(qemu, worker, target, soname, behavior, runtime_args, folder, *, extra_libraries=()):
    folder.mkdir(parents=True)
    args=[*qemu_args(qemu,worker,target.parent,extra_libraries),"-E","LD_DEBUG=libs",*runtime_args,*behavior]
    (folder/"qemu.command.sh").write_text(shlex.join(map(str,args))+"\n")
    with (folder/"stdout").open("wb") as stdout,(folder/"loader.log").open("wb") as stderr:
        proc=subprocess.Popen(args,stdout=stdout,stderr=stderr,env=environment())
        try:
            ticks=process_start(proc.pid)
            need(proc.wait(timeout=60)==0,"QEMU workload failed")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    loader_provider((folder/"loader.log").read_text(),soname,target)
    return proc.pid,ticks


def require_workload_match(actual, expected):
    need(actual==expected,"Training output differs from the fresh Baseline oracle")


def require_temporal_owner(raw, build_id, pid):
    need(raw.name==f"{build_id}-{pid}.profraw","raw Profile does not bind current process and provider")


def collection(mode, qemu, worker, target, soname, provider, phase, workloads, profdata, output, make_argv,
               *, extra_libraries=()):
    """Supply component argv and an oracle digest callback for each scenario."""
    output.mkdir(parents=True)
    bid, _=image(target,3)
    records=[]
    for workload in workloads:
        for rep in range(1,workload["repetitions"]+1):
            folder=output/f"{workload['scenario']}-{rep}"
            raw=folder/"entry.trace"
            option=f"ORDERFILE_ENTRY_PATH={raw}" if mode=="g" else f"LLVM_PROFILE_FILE={folder}/%b-%p.profraw"
            argv, check=make_argv(workload,folder)
            pid,ticks=process(qemu,worker,target,soname,argv,["-E",option],folder,extra_libraries=extra_libraries)
            observed=check()
            require_workload_match(observed,workload["oracle_sha256"])
            if mode=="g":
                _,_,events=parse_entry(raw.read_text(),pid,bid,marker_expected=phase["kind"]=="MARKER")
                count,dropped=len(events),0
            else:
                raw,=folder.glob("*.profraw")
                require_temporal_owner(raw,bid,pid)
                weight,trace=observe_profile(profdata,raw,bid)
                need(weight==1 and trace,"missing full raw Temporal trace")
                count,dropped=len(trace),"NOT_EXPOSED_BY_TEMPORAL"
                result=subprocess.check_output([profdata,"show","--all-functions","--counts","--binary-ids","--temporal-profile-traces",raw])
                (folder/"profile-show.txt").write_bytes(result)
            records.append({"scene":workload["scenario"],"repeat":rep,"pid":pid,"start_ticks":ticks,
                            "provider":provider,"build_id":bid,"elf_sha256":sha(target),"timed_raw":descriptor(raw),
                            "trace_events":count,"dropped":dropped,"oracle_sha256":observed,
                            "loader":descriptor(folder/"loader.log"),"argv":descriptor(folder/"qemu.command.sh")})
    capture=output/"CAPTURE.json"
    write(capture,{"mode":mode,"phase_event":phase,"provider":provider,"build_id":bid,"records":records})
    return capture
