"""Package-specific source, evidence and workload policy."""
from pathlib import Path
import shutil

from make_tu import build_side
from provenance import descriptor, need, sha

NAME = "ffmpeg"
SONAME = "libavcodec.so.62"
INSTALL_PATH = "/usr/lib/" + SONAME
TARGET = SONAME
LINK_POLICY = "explicit-off"
PHASE = {"kind":"MARKER","symbol":"av_orderfile_first_frame_marker"}
EVIDENCE = "ffmpeg-evidence"
REPO = Path(__file__).resolve().parents[2]


def stage_source(mode, inputs, lane):
    stage=lane/"source"
    directory=stage/"packaging"
    directory.mkdir(parents=True)
    orig=REPO/"packages/ffmpeg/packaging"
    shutil.copy2(orig/"ffmpeg.spec",directory/"ffmpeg.spec")
    shutil.copy2(inputs/"ffmpeg-8.0.1.tar.xz",directory/"ffmpeg-8.0.1.tar.xz")
    (directory/"release.order").touch()
    flags=[("of_mode","baseline" if mode=="baseline" else "training"),("of_h264","1")]
    if mode!="baseline":
        flags.append(("of_phase","1"))
        shutil.copy2(orig/"startup-phase.patch",directory/"startup-phase.patch")
    if mode=="entry":
        flags.append(("of_entry","1"))
        shutil.copy2(orig/"entry-recorder.c",directory/"entry-recorder.c")
    return stage,directory/"ffmpeg.spec",flags,("ffmpeg","ffmpeg-evidence")


def source_evidence(ev, worker, mode, qemu, lane):
    side=build_side(ev,SONAME)
    side["closure"]=descriptor(ev/"link-inputs.tar")
    return side,ev,Path((ev/"build-cwd.txt").read_text().strip()),[]


def program(output, evidence):
    return output/"usr/bin/ffmpeg"


def libraries(baseline):
    return (Path(baseline["target"]["path"]).parent,)


def workload_set(assets):
    return [{"scenario":name,"input":str(assets/"media"/f"{name}.h264"),"frames":frames,
             "width":160,"height":96,"repetitions":2} for name,frames in (("train-a",24),("train-b",18))]


def workload(executable, item, folder):
    raw=folder/"oracle.i420"
    argv=[executable,"-nostdin","-v","error","-threads","1","-f","h264","-i",item["input"],"-map","0:v:0",
          "-frames:v",str(item["frames"]),"-pix_fmt","yuv420p","-threads","1","-c:v","rawvideo","-f","rawvideo","-y",raw]
    def verify():
        need(raw.stat().st_size==item["frames"]*item["width"]*item["height"]*3//2,"unexpected I420 output length")
        return sha(raw)
    return argv,verify


def oracle_result(item, digest):
    return {"scenario":item["scenario"],"sha256":digest,"frames":item.get("frames")}
