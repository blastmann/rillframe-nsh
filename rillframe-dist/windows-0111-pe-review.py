"""Inspect the PE tables independently of the Rust producer and refuse import/export drift."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

EXPORTS = (
    "nsh_desktop_embed_query_v1",
    "nsh_windows_d3d11_target_query_v1",
    "nsh_windows_d3d11_target_query_v2",
)
IMPORTS = tuple(sorted("""
advapi32.dll api-ms-win-core-synch-l1-2-0.dll api-ms-win-core-winrt-error-l1-1-0.dll
api-ms-win-core-winrt-l1-1-0.dll api-ms-win-crt-convert-l1-1-0.dll
api-ms-win-crt-heap-l1-1-0.dll api-ms-win-crt-math-l1-1-0.dll api-ms-win-crt-runtime-l1-1-0.dll
api-ms-win-crt-stdio-l1-1-0.dll api-ms-win-crt-string-l1-1-0.dll
api-ms-win-shcore-scaling-l1-1-1.dll bcrypt.dll bcryptprimitives.dll combase.dll comctl32.dll
coremessaging.dll crypt32.dll d2d1.dll d3d11.dll dcomp.dll dwmapi.dll dwrite.dll dxgi.dll gdi32.dll
imm32.dll kernel32.dll mfplat.dll mfreadwrite.dll ntdll.dll ole32.dll oleaut32.dll opengl32.dll
setupapi.dll shell32.dll shlwapi.dll uiautomationcore.dll user32.dll vcruntime140.dll
windowscodecs.dll ws2_32.dll wtsapi32.dll xaudio2_8.dll
""".split()))
MAX_PE = 128 * 1024 * 1024
SYMBOL = re.compile(rb"[A-Za-z0-9_.-]+\Z")


def import_review(imported, delayed, *, observe_imports=False):
    missing = sorted(set(IMPORTS) - set(imported))
    extra = sorted(set(imported) - set(IMPORTS))
    delayed = sorted(set(delayed))
    required = bool(missing or extra or delayed)
    if required and not observe_imports:
        raise ValueError(f"PE DLL import drift: missing={missing}, extra={extra}, delayed={delayed}")
    return {"required": required, "missingR4": missing, "extraR4": extra, "delayed": delayed}


def inspect(raw, *, expected_exports=EXPORTS, observe_imports=False, observe_runtime_symbols=False):
    if not 256 <= len(raw) <= MAX_PE or raw[:2] != b"MZ":
        raise ValueError("Invalid PE size or DOS signature")
    def read(fmt, offset):
        if not 0 <= offset <= len(raw) - struct.calcsize(fmt):
            raise ValueError("Truncated PE structure")
        return struct.unpack_from(fmt, raw, offset)
    pe, = read("<I", 0x3c)
    if raw[pe:pe+4] != b"PE\0\0":
        raise ValueError("Invalid PE signature")
    machine, sections, _, _, _, opt_size, flags = read("<HHIIIHH", pe + 4)
    opt = pe + 24
    if machine != 0x8664 or not flags & 0x2000 or not 0 < sections <= 96:
        raise ValueError("Expected Windows AMD64 DLL")
    if read("<H", opt)[0] != 0x20b or opt_size < 112 + 14 * 8 or read("<I", opt + 108)[0] < 14:
        raise ValueError("Invalid PE32+ data directories")
    parts = []
    for idx in range(sections):
        s = opt + opt_size + idx * 40
        size, rva, physical, start = read("<IIII", s + 8)
        if physical and (start == 0 or start + physical > len(raw)):
            raise ValueError("Out-of-range PE section")
        parts.append((rva, max(size, physical), physical, start))
    def mapping(rva, size):
        if not rva or size < 1:
            raise ValueError("Missing PE RVA")
        found = [(base, physical, start) for base, span, physical, start in parts
                 if base <= rva and rva + size <= base + span]
        if len(found) != 1:
            raise ValueError("Invalid or ambiguous PE RVA")
        base, physical, start = found[0]
        offset = rva - base
        if offset + size > physical:
            raise ValueError("PE RVA has no file bytes")
        return start + offset, start + physical
    def symbol(rva):
        pos, end = mapping(rva, 1)
        value = raw[pos:min(end, pos + 256)].partition(b"\0")
        if not value[1] or not SYMBOL.fullmatch(value[0]):
            raise ValueError("Invalid PE symbol")
        return value[0].decode("ascii")
    def directory(which):
        rva, size = read("<II", opt + 112 + which * 8)
        if bool(rva) != bool(size):
            raise ValueError("Partial PE directory")
        return rva, size
    runtime_symbols = []
    runtime_seen = False
    def libraries(which, width, name_index):
        nonlocal runtime_seen
        rva, size = directory(which)
        if not size:
            return set()
        if width > size or size // width > 512:
            raise ValueError("Invalid import descriptor count")
        result = set()
        for idx in range(size // width):
            descriptor, _ = mapping(rva + idx * width, width)
            fields = read("<" + "I" * (width // 4), descriptor)
            if not any(fields):
                return result
            if which == 13 and fields[0] != 1:
                raise ValueError("Expected RVA-based delayed imports")
            name = symbol(fields[name_index]).lower()
            if not name.endswith(".dll"):
                raise ValueError("Unexpected import kind")
            if observe_runtime_symbols and name == "vcruntime140_1.dll":
                if which != 1 or runtime_seen or not fields[0]:
                    raise ValueError("Ambiguous, delayed or missing runtime INT")
                runtime_seen = True
                # OriginalFirstThunk, not IAT: exact imported names, no ordinal guessing.
                for index in range(513):
                    entry, _ = mapping(fields[0] + index * 8, 8)
                    thunk, = read("<Q", entry)
                    if not thunk:
                        break
                    if index == 512 or thunk >> 32:
                        raise ValueError("Ordinal or oversized runtime INT")
                    pos, end = mapping(thunk, 3)
                    value, separator, _ = raw[pos + 2:min(end, pos + 258)].partition(b"\0")
                    if not separator or not re.fullmatch(rb"[A-Za-z0-9_?@$.-]{1,255}", value):
                        raise ValueError("Invalid runtime imported symbol")
                    runtime_symbols.append(value.decode("ascii"))
                if not runtime_symbols or len(set(runtime_symbols)) != len(runtime_symbols):
                    raise ValueError("Missing or duplicate runtime imported symbol")
            result.add(name)
        raise ValueError("Unterminated import table")
    er, ez = directory(0)
    if ez < 40:
        raise ValueError("Missing PE export directory")
    pos, _ = mapping(er, 40)
    _, _, _, _, _, _, nfunc, nnames, ptrs, names, ords = read("<IIHHIIIIIII", pos)
    if nfunc != len(expected_exports) or nnames != nfunc:
        raise ValueError("Unexpected native export count")
    namesoff, _ = mapping(names, nnames * 4)
    ptrsoff, _ = mapping(ptrs, nfunc * 4)
    ordsoff, _ = mapping(ords, nnames * 2)
    exported = set()
    ordinals = set()
    for i in range(nnames):
        o, = read("<H", ordsoff + i * 2)
        if o >= nfunc or o in ordinals:
            raise ValueError("Invalid export ordinal")
        ordinals.add(o)
        p, = read("<I", ptrsoff + o * 4)
        if er <= p < er + ez:
            raise ValueError("Forwarded export refused")
        mapping(p, 1)
        exported.add(symbol(read("<I", namesoff + 4 * i)[0]))
    if tuple(sorted(exported)) != expected_exports:
        raise ValueError("Unexpected native export table")
    imported = libraries(1, 20, 3)
    delayed = libraries(13, 32, 1)
    review = import_review(imported, delayed, observe_imports=observe_imports)
    result = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "machine": "AMD64",
              "exports": sorted(exported), "imports": sorted(imported), "delayImports": sorted(delayed)}
    if observe_imports:
        result["importObservation"] = review
    if observe_runtime_symbols:
        result["runtimeImportedSymbols"] = sorted(runtime_symbols)
    return result


def inspect_file(path):
    if not 256 <= path.stat().st_size <= MAX_PE:
        raise ValueError("PE size outside bounds")
    return inspect(path.read_bytes())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dll", type=Path)
    args = cli.parse_args()
    print(json.dumps(inspect_file(args.dll), sort_keys=True))


if __name__ == "__main__":
    main()
