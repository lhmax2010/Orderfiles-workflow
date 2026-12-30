"""Resume a source-verified ordinary build after an observation-only framework repair."""
from configparser import ConfigParser
from pathlib import Path
import re
import subprocess

from provenance import artifact, descriptor, need, read, sha, write


def verify_config(site, normal):
    cfg = normal/"gbs.conf"
    actual, expected = (ConfigParser(interpolation=None) for _ in range(2))
    actual.read(cfg)
    text = Path(site["gbs_conf"]).read_text()
    text = re.sub(r"(?m)^buildroot\s*=.*$", "buildroot = "+str(normal/"unused"), text)
    text = re.sub(r"(?m)^tmpdir\s*=.*$", "tmpdir = "+str(normal/"tmp"), text)
    expected.read_string(text)
    for section in ("general",site["gbs_profile"]):
        expected[section]["tmpdir"] = str(normal/"tmp")
    need(actual == expected, "ordinary GBS configuration differs")


def retained_stock_ordinary(profile, site, root):
    """Resume a stock-identical ordinary build at observation."""
    from bootstrap import check_source
    from injection import stage_spec
    from tempfile import TemporaryDirectory

    ref = site.get("stock_ordinary_checkpoint")
    if not ref:
        return None
    pin = site.get("source_date_epoch")
    evidence = artifact(root, ref).resolve(strict=True)
    prior = evidence.parent
    need(prior.parent == root.parent.resolve() and re.fullmatch(r"[0-9a-f]{64}", prior.name)
         and evidence.name == "product-build-id-ordinary.json", "ordinary checkpoint outside this package")
    status = read(prior/"state.json")
    need(status["status"] == "NO-GO" and status["counts"]["ordinary_builds"] == 1
         and status["counts"]["observation_builds"] == int(bool(pin)), "ordinary checkpoint did not stop at observation")
    rows = read(evidence)
    stock = site["device_stock"]["elf_sha256"]
    need(rows.keys() == stock.keys()
         and all(row["a"]["packaged_exact"] and row["a"]["stock_packaged_sha256"] == stock[name]
                 for name, row in rows.items()), "ordinary checkpoint lacks packaged byte proof")
    for row in rows.values():
        artifact(prior, row["ordinary"])
        artifact(prior, row["ordinary_packaged"])
    normal = Path(read(prior/"ordinary/complete.json")["attempt"]).resolve(strict=True)
    need(normal.parent == prior/"ordinary", "ordinary attempt outside checkpoint")
    command = read(normal/"build-command.json")
    source = Path(site["source"])
    checkout = normal/"source"
    def head(path):
        return subprocess.check_output(["git", "-C", path, "rev-parse", "HEAD"], text=True).strip()
    spec = Path(profile["spec"])
    changes = subprocess.check_output(["git", "-C", checkout, "status", "--porcelain"], text=True).splitlines()
    need(head(source) == head(checkout) == command["git"]
         and changes == ([" M "+str(spec)] if pin else []), "ordinary checkpoint source changed")
    check_source(profile, source if pin else checkout)
    verify_config(site, normal)
    need(artifact(normal, command["spec"]).resolve() == (checkout/spec).resolve(),
         "ordinary checkpoint spec differs")
    expected = ["gbs", "-c", str(normal/"gbs.conf"), "build", "-A", profile["architecture"],
                "-B", str(normal/"GBS-ROOT"), "--threads", "1", "--spec", spec.name,
                "--packaging-dir", str(spec.parent)]
    if pin:
        expected += ["--include-all", "--define"]
        macro = command["argv"][len(expected)]
        need(macro.startswith("orderfile_workflow_init "), "retained clock wrapper macro differs")
        expected.append(macro)
        with TemporaryDirectory() as tmp:
            staged = Path(tmp)/spec.name
            staged.write_bytes((source/spec).read_bytes())
            stage_spec(staged)
            need(staged.read_bytes() == (checkout/spec).read_bytes(), "retained clock spec differs")
    need(command["argv"] == expected + ["--style=tar"] and command.get("source_date_epoch") == pin,
         "ordinary checkpoint build command or clock differs")
    need("info: generated RPM packages can be found from local repo:" in
         (normal/"gbs.log").read_text(errors="replace").splitlines(), "ordinary GBS completion missing")
    write(root/"stock-ordinary-reused.json", {"gate": descriptor(evidence),
                                             "command": descriptor(normal/"build-command.json"),
                                             "attempt": str(normal)})
    return normal


def retained_stock_freeze(site, root, normal):
    ref = site.get("stock_ordinary_freeze_checkpoint")
    if not ref:
        return None
    frozen = artifact(root, ref).resolve(strict=True)
    prior = frozen.parent.parent
    need(prior.parent == root.parent.resolve() and re.fullmatch(r"[0-9a-f]{64}", prior.name)
         and frozen == prior/"frozen/freeze.json", "retained freeze outside this package")
    reused = read(prior/"stock-ordinary-reused.json")
    need(Path(reused["attempt"]) == normal and artifact(prior, reused["command"]) == normal/"build-command.json",
         "retained freeze belongs to a different ordinary build")
    return frozen


def ordinary_checkpoint(profile, site, root, note):
    from bootstrap import check_source, verify_freeze, worker_path
    checkpoint = root/"ordinary-checkpoint.json"
    if checkpoint.exists():
        record = read(checkpoint)
        artifact(root, record["command"])
        artifact(root, record["log"])
        for row in record["rpms"]:
            artifact(root, row)
        return Path(record["attempt"]), artifact(root, record["freeze"])
    previous = root.parent/"state.json"
    if not note or not previous.exists():
        return None
    last = read(previous)
    key = last.get("key", "")
    if key == root.name or not re.fullmatch(r"[0-9a-f]{64}", key):
        return None
    prior = root.parent/key
    comparison = prior/"equivalence.json"
    if not comparison.exists() or last["status"] != "NO-GO":
        return None
    # Scope reuse to an observed equivalence rejection and a single repair of that observation.
    need(note.is_file() and note.stat().st_size and read(comparison)["differences"], "missing observation repair evidence")
    attempts = list(root.parent.glob("*/observation/try-*/build-command.json"))
    need(len(attempts) == 1, "observation build repair limit reached")
    normal = Path(read(prior/"ordinary/complete.json")["attempt"]).resolve(strict=True)
    need(normal.parent == prior.resolve()/"ordinary", "ordinary checkpoint outside this run")
    checkout = normal/"source"
    git = ["git", "-C"]
    head = subprocess.check_output([*git, site["source"], "rev-parse", "HEAD"], text=True).strip()
    original = read(normal/"build-command.json")
    need(original["git"] == head == subprocess.check_output([*git, checkout, "rev-parse", "HEAD"], text=True).strip()
         and not subprocess.check_output([*git, checkout, "status", "--porcelain"])
         and sha(checkout/profile["spec"]) == original["spec"]["sha256"], "ordinary source checkpoint differs")
    check_source(profile, checkout)
    verify_config(site, normal)
    cfg = normal/"gbs.conf"
    arch = profile["architecture"]
    spec = Path(profile["spec"])
    args = ["gbs","-c",str(cfg),"build","-A",arch,"-B",str(normal/"GBS-ROOT"),"--threads","1",
            "--spec",spec.name,"--packaging-dir",str(spec.parent)]
    if profile.get("source_members"):
        args.append("--style=tar")
    need(original["argv"] == args, "ordinary checkpoint contains non-product options")
    for row in read(comparison)["ordinary"].values():
        artifact(normal, row)
    frozen = prior/"frozen/freeze.json"
    verify_freeze(frozen, worker_path(normal,arch))
    rpms = sorted((normal/"GBS-ROOT/local/repos").glob("*/*/RPMS/*.rpm"))
    need(rpms, "ordinary RPM checkpoint missing")
    write(checkpoint, {"attempt":str(normal),"command":descriptor(normal/"build-command.json"),
                       "log":descriptor(normal/"gbs.log"),"rpms":[descriptor(p) for p in rpms],
                       "freeze":descriptor(frozen),"from_equivalence":descriptor(comparison),"repair":descriptor(note)})
    return normal, frozen


def retained_pair(profile, site, root):
    """Locate both completed builds in this profile's private lineage; never start GBS."""
    from bootstrap import check_source
    from injection import stage_spec
    from tempfile import TemporaryDirectory

    shared = root.parent.resolve()
    marker = root/"reevaluation-source.json"
    if marker.exists():
        key = read(marker)["key"]
    else:
        key = read(shared/"state.json")["key"]
        need(re.fullmatch(r"[0-9a-f]{64}", key), "invalid retained context")
        previous_marker = shared/key/"reevaluation-source.json"
        if previous_marker.exists():
            key = read(previous_marker)["key"]
    need(re.fullmatch(r"[0-9a-f]{64}", key), "invalid retained evidence key")
    prior = shared/key
    write(marker, {"key":key})
    checkpoint = prior/"ordinary-checkpoint.json"
    if checkpoint.exists():
        previous = read(checkpoint)
        normal = Path(previous["attempt"]).resolve(strict=True)
        for record in [previous["command"], previous["log"], *previous["rpms"]]:
            artifact(prior, record)
        lock = artifact(prior, previous["freeze"])
    elif (prior/"stock-ordinary-reused.json").exists():
        normal = retained_stock_ordinary(profile, site, root)
        freeze = normal.parent.parent/"frozen/freeze.json"
        lock = retained_stock_freeze(site, root, normal) or (freeze if freeze.is_file() else prior/"frozen/freeze.json")
    else:
        normal = Path(read(prior/"ordinary/complete.json")["attempt"]).resolve(strict=True)
        lock = prior/"frozen/freeze.json"
    need(lock.is_file(), "missing retained frozen repository")
    observed = Path(read(prior/"observation/complete.json")["attempt"])
    need(normal.parent.name == "ordinary" and normal.parent.parent.parent == shared
         and observed.parent == prior/"observation"
         and observed.resolve(strict=True).parent == (prior/"observation").resolve()
         and lock.parent.parent.parent == shared and lock.name == "freeze.json" and lock.parent.name == "frozen",
         "retained builds are outside the matching profile")
    need(read(normal.parent/"complete.json")["attempt"] == str(normal), "ordinary build incomplete")
    spec = Path(profile["spec"])
    head = subprocess.check_output(["git","-C",site["source"],"rev-parse","HEAD"],text=True).strip()
    need(not subprocess.check_output(["git","-C",site["source"],"status","--porcelain"]), "dirty product source")
    pin = site.get("source_date_epoch")
    check_source(profile, Path(site["source"]))
    for attempt in (normal, observed):
        checkout = attempt/"source"
        record = read(attempt/"build-command.json")
        need(head == record["git"] == subprocess.check_output(["git","-C",checkout,"rev-parse","HEAD"],text=True).strip()
             and artifact(attempt,record["spec"]) == checkout/spec, "retained source or spec differs")
        need(record.get("source_date_epoch") == pin, "retained compiler epoch differs")
        verify_config(site, attempt)
        args = ["gbs","-c",str(attempt/"gbs.conf"),"build","-A",profile["architecture"],"-B",str(attempt/"GBS-ROOT"),
                "--threads","1","--spec",spec.name,"--packaging-dir",str(spec.parent)]
        tail = ["--style=tar"] if profile.get("source_members") else []
        changes = subprocess.check_output(["git","-C",checkout,"status","--porcelain"],text=True).splitlines()
        if attempt == normal and not pin:
            need(not changes and record["argv"] == args + tail, "retained ordinary inputs differ")
            check_source(profile, checkout)
        else:
            args += ["--include-all"]
            if attempt == observed:
                args += ["--skip-conf-repos","-R",str(lock.parent/"repo"),"-D",str(lock.parent/"build.conf")]
            args += ["--define"]
            cmd = record["argv"]
            need(cmd[:len(args)] == args and len(cmd) == len(args)+1+len(tail)
                 and cmd[len(args)].startswith("orderfile_workflow_init ") and cmd[len(args)+1:] == tail
                 and changes == [" M "+str(spec)], "retained staged inputs differ")
            with TemporaryDirectory() as tmp:
                staged = Path(tmp)/spec.name
                staged.write_bytes((Path(site["source"])/spec).read_bytes())
                stage_spec(staged, profile if attempt == observed else None)
                need(staged.read_bytes() == (checkout/spec).read_bytes(), "retained staged spec differs")
    comparison = prior/"equivalence.json"
    if comparison.is_file():
        proof = read(comparison)
        for field, attempt in (("ordinary", normal), ("observed", observed)):
            need(proof[field], "empty retained ELF inventory")
            for row in proof[field].values():
                need(artifact(attempt,row).resolve().is_relative_to(attempt.resolve()), "retained ELF outside worker")
    else:
        from cmake_deployment import UI_COMPONENTS
        status = read(prior/"state.json")
        need(profile["package"] == "dali3-ui-foundation" and status["status"] == "NO-GO"
             and status.get("reason") == "installed ELF differs from final install link: " + UI_COMPONENTS,
             "retained equivalence evidence missing")
    return normal, lock, observed
