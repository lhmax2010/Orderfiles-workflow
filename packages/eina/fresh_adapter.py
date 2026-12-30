"""Package-specific source, evidence and workload policy."""
from pathlib import Path
import shutil
import subprocess
import sys

from meson_tu import build_side
from provenance import descriptor, need, sha

NAME = "eina"
SONAME = "libeina.so.1"
INSTALL_PATH = "/usr/lib/" + SONAME
TARGET = "libeina.so.1.25.1"
LINK_POLICY = "captured-defaults"
PHASE = {"kind":"NONE"}
EVIDENCE = "phase1-eina"


def stage_source(mode, inputs, lane):
    stage=lane/"source"
    directory=stage/"packaging"
    stage.mkdir(parents=True)
    if mode=="baseline":
        shutil.copytree(inputs/"eina-packaging",directory)
    else:
        subprocess.run([sys.executable,"-B",Path(__file__).with_name("stage-training.py"),mode,
                        inputs/"eina-packaging",directory],check=True)
    return stage,directory/"efl.spec",[],("eina","efl-phase1-evidence")


def source_evidence(ev, worker, mode, qemu, lane):
    identity=lane/"meson-evidence"
    side,guest,tree=build_side(ev,worker,identity,mode,object_prefix="src/lib/eina/libeina.so.1.25.1.p/",
                               map_name="eina.map",closure_name="eina-link.tar",qemu=qemu)
    side["closure"]=descriptor(ev/"eina-link.tar")
    return side,tree,guest,[descriptor(identity/"build.json"),descriptor(identity/"ninja-deps.txt"),
                           descriptor(ev/"compile_commands.json"),descriptor(ev/"link.argv")]


def program(output, evidence):
    return evidence/"eina-oracle"


def libraries(baseline):
    return ()


def workload_set(assets):
    return [{"scenario":"eina-stringshare","repetitions":3}]


def workload(executable, item, folder):
    def verify():
        result=folder/"stdout"
        need(result.read_bytes()==b"EINA_PHASE1_ORACLE_PASS\n","Eina API oracle failed")
        return sha(result)
    return [executable],verify


def oracle_result(item, digest):
    return {"scenario":item["scenario"],"sha256":digest,"frames":item.get("frames")}
