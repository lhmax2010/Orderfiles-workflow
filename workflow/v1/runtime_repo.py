"""Complete runtime and instrumentation dependencies while freezing the ordinary GBS repositories."""
from collections import defaultdict
from configparser import ConfigParser
import gzip
from hashlib import md5
from pathlib import Path, PurePosixPath
import shutil
import subprocess
from urllib.parse import urljoin, urlparse
from urllib.request import urlopen, url2pathname
import xml.etree.ElementTree as XML

from rpm_temp import rpm_args
from provenance import descriptor, need, sha


def header(path):
    fmt = "%{NAME}\\n[%{PROVIDENAME}\\n]===\\n[%{FILENAMES}\\n]===\\n[%{REQUIRENAME}\\n]"
    data = subprocess.check_output(rpm_args("-qp","--qf",fmt,path),text=True)
    provides, files, requires = (p.splitlines() for p in data.split("===\n"))
    return provides[0], set(provides+files), set(requires)


def available(site, cache, arch):
    cfg = ConfigParser(interpolation=None)
    cfg.read(site["gbs_conf"])
    providers = defaultdict(list)
    metadata = {}
    for key in cfg[site["gbs_profile"]]["repos"].split(","):
        original = cfg[key.strip()]["url"]
        url = original.rstrip("/")+"/"
        directory = cache / md5(original.encode()).hexdigest() / "repodata"
        if not directory.is_dir():
            directory = cache / md5(url.encode()).hexdigest() / "repodata"
        if not directory.is_dir() and urlparse(url).scheme in ("", "file"):
            directory = Path(url2pathname(urlparse(url).path))/"repodata"
        index = directory/"repomd.xml"
        need(index.is_file(), "ordinary build repository metadata unavailable")
        data, = [e for e in XML.parse(index).findall("{*}data") if e.get("type")=="primary"]
        path = directory / PurePosixPath(data.find("{*}location").get("href")).name
        need(data.find("{*}checksum").get("type")=="sha256" and sha(path)==data.findtext("{*}checksum"),
             "ordinary primary metadata checksum differs")
        metadata[key.strip()] = sha(index)
        if urlparse(url).scheme == "":
            url = Path(url).resolve().as_uri()+"/"
        with gzip.open(path,"rb") as f:
            for _,p in XML.iterparse(f,events=("end",)):
                if p.tag.rsplit("}",1)[-1] != "package":
                    continue
                if p.findtext("{*}arch") in (arch,"noarch"):
                    href=p.find("{*}location").get("href")
                    need(not urlparse(href).scheme and not href.startswith("/") and ".." not in PurePosixPath(href).parts,
                         "repository location escapes ordinary snapshot")
                    checksum=p.find("{*}checksum")
                    need(checksum.get("type")=="sha256","unsupported RPM checksum")
                    item = (p.findtext("{*}name"),urljoin(url,href),checksum.text)
                    keys = {item[0], *(v.get("name") for v in p.findall("{*}format/{*}provides/{*}entry")),
                            *(v.text for v in p.findall("{*}format/{*}file"))}
                    for cap in keys:
                        providers[cap].append(item)
                p.clear()
    return providers, metadata


def supplement(site, cache, arch, targets, repo):
    providers, metadata = available(site,cache,arch)
    local = defaultdict(set)
    requires = {}
    def add(path):
        name, caps, deps = header(path)
        requires[name] = deps
        for cap in caps:
            local[cap].add(name)
        return name
    for path in sorted(repo.glob("*.rpm")):
        add(path)
    for path in sorted(next(iter(targets.values())).parent.glob("*.rpm")):
        add(path)
    extra = {}
    def fetch(item):
        name, url, expected = item
        dest = repo/PurePosixPath(urlparse(url).path).name
        need(not dest.exists(),"supplemental RPM filename conflict")
        with urlopen(url,timeout=120) as source,dest.open("xb") as output:
            shutil.copyfileobj(source,output)
        need(sha(dest)==expected and add(dest)==name,"snapshot RPM identity differs")
        extra[name]=descriptor(dest)
    runtime=site.get("compiler_rt")
    if runtime and "compiler-rt" not in requires:
        matches = {i for i in providers["compiler-rt"] if i[2]==runtime["rpm_sha256"]}
        if len(matches) == 1:
            fetch(matches.pop())
    pending=set(targets)
    if runtime and "compiler-rt" in requires:
        pending.add("compiler-rt")
    visited=set()
    while pending:
        name=pending.pop()
        visited.add(name)
        for req in requires[name]:
            if req.startswith("rpmlib("):
                continue
            if not local[req]:
                candidates=set(providers[req])
                need(len(candidates)==1,"runtime provider absent or ambiguous in stock snapshot: "+req)
                fetch(candidates.pop())
            chosen=local[req]
            if chosen & (visited | pending):
                continue
            need(len(chosen)==1,"ambiguous frozen runtime provider: "+req)
            pending.update(chosen)
    return extra, metadata
