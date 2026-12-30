"""Pin an additive stock application-cache warmup and keep the original rollback archive separate."""

from device_hooks import SHADER, restore_hooks, snapshot_hooks, verify_warm_hooks, warm_manifest
from provenance import need, sha, write


def stage_warm_hooks(session, folder, original, *, cache_hook=SHADER, cache_aliases=None, suffix=".shader"):
    sdb = session.sdb
    with session.read_window(folder, "capture stock cache warmup", expected_boot=session.training_boot):
        hooks, raw = snapshot_hooks(sdb, cache_hook=cache_hook, cache_aliases=cache_aliases)
    write(folder/"observed-hooks.json", hooks)
    manifest = warm_manifest(original, hooks, cache_hook=cache_hook, suffix=suffix)
    archive = folder/"hooks-warm.tar"
    archive.write_bytes(raw)
    checksum = sha(archive)
    device = session.base + "/hooks-warm.tar"
    write(folder/"baseline.json", {"hooks": hooks, "files": manifest, "archive_sha256": checksum})
    with sdb.elevated():
        sdb.put(archive, device)
        need(sdb.file_hash(device) == checksum, "staged warm hook archive differs")
    return {"hooks": hooks, "files": manifest, "archive": archive, "archive_sha256": checksum, "device": device,
            "cache_hook": cache_hook, "cache_aliases": cache_aliases}


def restore_warm_hooks(sdb, warm, folder, phase, boot):
    checksum = warm["archive_sha256"]
    need(sha(warm["archive"]) == checksum and sdb.file_hash(warm["device"]) == checksum,
         "pinned warm hook archive differs")
    ready = restore_hooks(sdb, warm["device"], warm["hooks"], cache_hook=warm.get("cache_hook", SHADER),
                          cache_aliases=warm.get("cache_aliases"))
    verify_warm_hooks(warm["hooks"], ready)
    write(folder/(phase + "-hooks.json"), {"status": "PASS", "boot_id": boot,
                                          "archive_sha256": checksum, "hooks": ready})


def verify_stock_hooks(stock, restored, manifest):
    need(restored == stock, "restored hooks differ from the original stock baseline")
    need(not (manifest.keys() & restored["entries"].keys()), "preheated files remain after stock restoration")
