"""ENTRYv1 parsing and exact ARM function ownership."""

import re
from collections import defaultdict
from os.path import relpath
import time

from identity import ELF, owned_functions
from provenance import command, need, sha
from alias_groups import entity, indexes, token


def parse_entry(text, expected_pid, build_id, *, marker_expected):
    lines = text.splitlines()
    need(len(lines) >= 3, "incomplete Entry capture")
    tag, pid, load_bias, count, dropped, phase, bid = lines[0].split()
    pid, bias = int(pid), int(load_bias, 16)
    need(tag == "ENTRYv1" and pid == expected_pid and pid > 0 and bid == build_id
         and bias > 0 and bias % 4096 == 0 and int(count) == len(lines) - 2 and int(count) > 0
         and dropped == "0" and phase == ("1" if marker_expected else "0") and lines[-1] == "END 0",
         "Entry raw header, Build ID, completeness or phase differs")
    events, offsets = [], set()
    previous_phase = 0
    for index, line in enumerate(lines[1:-1]):
        ordinal, event_phase, pc, offset = line.split()
        event_phase, pc, offset = int(event_phase), int(pc, 16), int(offset, 16)
        need(int(ordinal) == index and previous_phase <= event_phase <= int(marker_expected)
             and pc > 0 and offset >= 4 and (pc & ~1) - bias == offset and offset not in offsets,
             "invalid/repeated Entry ordinal, phase or offset")
        offsets.add(offset)
        events.append((event_phase, pc, offset))
        previous_phase = event_phase
    return pid, bias, events


def instrument_sites(tool, path):
    # The normalized ARM32 LR at entry must equal the address following a real BL/BLX
    # instruction to the verified instrumentation hook. Elf symbol fallback is disallowed.
    text = command([tool,"-d","--no-show-raw-insn",path]).stdout
    hook = re.compile(r"^\s*([0-9a-f]+):\s+blx?\s+[^\n]*<__cyg_profile_func_enter_bare(?:@plt)?>", re.M)
    sites = {int(v,16):int(v,16)+4 for v in hook.findall(text)}
    need(sites,"no disassembled ARM entry hook sites")
    return sites


def entry_identity(definition, name):
    cwd, source, *_ = definition
    return f"{relpath(source, cwd)};{name}"


def entry_sequences(tool, build, paths, *, marker_expected=True):
    started = time.monotonic()
    elf = ELF(build["elf"])
    sites = instrument_sites(tool,build["elf"])
    elf_functions = [sym for sym in elf.symbols() if sym.type==2 and sym.size and 0<sym.section<len(elf.sections)
                     and elf.sections[sym.section].flags&4]
    ranges = [(elf.code_address(s),elf.code_address(s)+s.size,s.name,s.value&1, s.section) for s in elf_functions]
    owned = owned_functions(build,{s.name for s in elf_functions})[1]
    names_at_range = defaultdict(set)
    for start, end, name, thumb, section in ranges:
        names_at_range[start, end, thumb, section].add(name)
    shared_names = {name for names in names_at_range.values() if len(names) > 1 for name in names}
    alias_evidence = None
    elapsed_symbols = time.monotonic()-started
    traces, info, aliases = [], [], {}
    for path, record in paths:
        parse_start = time.monotonic()
        pid, bias, parsed = parse_entry(path.read_text(), record["pid"], build.get("runtime_build_id", elf.build_id),
                                        marker_expected=marker_expected)
        parse_time = time.monotonic()-parse_start
        symbolize_start = time.monotonic()
        symbols, phases = [], []
        for j, (p, pc, offset) in enumerate(parsed):
            need(not elf.is_64 or (pc % 4 == 0 and offset % 4 == 0), "unaligned AArch64 branch site")
            call = offset - 4
            need(sites.get(call)==offset and any(start<=call<offset<=start+size for start,_,size in elf.exec_segments),
                 f"invalid/repeated verified entry call site on ordinal {j}")
            names = {(lo,hi,name,s,index) for lo,hi,name,s,index in ranges if lo<=call<offset<=hi and s==(pc&1)}
            need(names and len({(lo,hi,index) for lo,hi,_,_,index in names}) == 1,
                 f"entry instruction has ambiguous function ownership on ordinal {j}")
            members = []
            for lo, hi, name, _, index in sorted(names):
                definitions = {row for row in owned[name] if row[4:7] == (elf.sections[index].name, lo, hi-lo)}
                need(len(definitions)==1,f"entry name {name} lacks exact ET_REL and Map ownership")
                members.append(entry_identity(next(iter(definitions)), name))
            if len(members) == 1:
                symbol, = members
            else:
                symbol = token(members)
                if symbol not in aliases:
                    if alias_evidence is None:
                        alias_evidence = indexes(build, shared_names, owned=owned)
                    entity(build, alias_evidence, members)
                    aliases[symbol] = sorted(members)
            if symbol not in symbols:
                symbols.append(symbol)
                phases.append(int(p))
        traces.append((1,symbols))
        info.append({"scene":record["scene"],"repeat":record["repeat"],"raw_sha256":sha(path),
                 "entry_offsets":len(parsed),"unique_identities":len(symbols),"before_first_frame":phases.count(0),
                 "build_id":elf.build_id,"offset_origin":("AArch64 LR minus verified ELF load bias" if elf.is_64 else
                                                  "normalized Thumb LR minus verified ELF load bias"),
                 "dropped":0,"parse_seconds":parse_time,"symbolize_seconds":time.monotonic()-symbolize_start,
                 "byte_size":path.stat().st_size,
                 "load_bias":hex(bias),"process_pid":int(pid),"phase_counts":[phases.count(i) for i in (0,1)]})
    elf.data.close()
    report = {"collection":info, "disassembly_and_map_seconds":elapsed_symbols}
    if aliases:
        report["alias_groups"] = aliases
    return traces, report
