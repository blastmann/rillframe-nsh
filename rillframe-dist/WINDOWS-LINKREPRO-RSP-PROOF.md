# Isolated MSVC linker input report microproof

This disconnected manual proof does not run the production DLL build, change its
arguments, or resolve any of the historical 18 unresolved argument rows.
The existing exact MSVC 14.52.37025 linker from run 51942150102
(SHA-256 5aaf9365fabd86eb2a7f3fccd85c835e1453c462a93d44270058ba583414c276)
must still match the exact size 3,592,544 bytes and digest before tool selection,
after selection and while held for invocation. The existing OS-known-folder
lookup supplies distinct Program Files roots; a finite, fixed VS family/edition
layout must contain exactly one ordinary matching tool path. No vswhere or
ambient executable discovery occurs. System32 and Windows are obtained from
OS APIs and checked against physical non-reparse identities; the child uses
only these directories and the selected tool directory, not caller values.
The actual sibling compiler and librarian identities are observed, not declared
reproducible or identical to historical tools.

Microsoft documents the [LINKREPROFULLPATHRSP option](https://learn.microsoft.com/en-us/cpp/build/reference/link-repro-full-path-rsp)
from VS 2022 17.11; it writes absolute input names rather than copying files.
The current proof must first establish the actual format and whether the
selected version reports specified direct and search-resolved archives.
The fixture contains four tiny C translation units and three archives, all
created in owned runner scratch. Three distinct function references ensure
each archive is required. The linker gets the exact direct archive path,
a bare archive found via /LIBPATH, and /DEFAULTLIB:default.lib found in that
same fixed search directory. No executable is run. Compiler options suppress
default runtime directives and security-cookie dependencies, and the DLL has
no entry point. The fixture is not an MSVC/SDK redistribution or actual app.

Only the documented one-quoted-absolute-path-per-line grammar is supported,
with ASCII or BOM-identified UTF-8/UTF-16LE. Unknown names are counted but
never opened or shown. Duplicate/missing roles and unexpected paths refuse
acceptance. Existing path and held executable identity guards are reused.
The fixed four input paths are hashed before and after. Each tool invocation
has a 60-second owned Windows Job process-tree deadline and no native output
is printed. The response and fixture DLL are bounded and private; scratch
is disposed before the single sanitized JSON is created. The workflow may
upload only that specific JSON after success. Main-ref manual requests must
match the exact workflow reference, GITHUB_ACTIONS and attempt 1.

No proof of default-equivalent behavior, library search resolution in the
production link, LTO membership, actual CRT/SDK input identity, notices,
source correspondence, redistribution rights, or release is claimed.
After a positive actual fixture, independent review can determine whether
the production opt-in witness should extend the allowed owned/verified toolchain
file roots and collect hashed input identities with the same diagnostic flag.
If the observed format differs, retain the old unresolved rows and review
the precise mismatch; never broaden arbitrary path reads or force a release.

## Failure-only fixed diagnostics

Actual run 51947369636/job 160611266029 passed the eight synthetic tests but
refused the inert fixture after about 60.67 seconds. Its generic refusal does
not establish which command or whether owned process drain actually failed.
This correction does not change the command, environment, selected tool,
deadline, resource bounds, process ownership, fixture, or output acceptance.
No timeout increase or automatic retry is introduced.

The exception boundary emits one fixed phase, owned Job phase, allowed reason,
bounded elapsed milliseconds, observed numeric root exit/active-process count
and response length/row count when available. Unknown exceptions are mapped to
a fixed class category, not their text. A root exit of zero with a drain timeout
is distinguished from a timeout before root-exit observation; any unavailable
values remain null. No source line, raw argv, paths, credentials, native output,
response content or traceback is emitted or uploaded. An actual failure still
fails the step and cannot upload a success receipt. The next separately approved
run is diagnostic, not proof of a specific root cause.

## Narrow verified compiler-helper drain

Actual diagnostic retry run 51949840157/job 160619062364 observed compile_entry,
root exit 0, one active Job process, wait_drain timeout 60000 ms. Its image was
not observed; attribution to VCTIP remains a hypothesis. Microsoft does not
document an invocation-local compiler option guaranteeing no VCTIP child
creation; this change does not alter telemetry policy or compiler arguments.

Only the exact ordinary vctip.exe sibling of the selected MSVC 14.52.37025
toolset can be considered. Its ordinary ancestor directory handles and signed
image handle stay open from prelaunch through all four compile Job drains;
held physical identities and exact image digest are rechecked before and after
helper cleanup and at context exit. Its held image bytes and Windows Authenticode trust
are observed locally (generic verify v2, cache-only, no live revocation
guarantee); the actual signer certificate must have Microsoft Corporation CN
and organization. Missing/untrusted/changed image cannot qualify. No registry
change, tool patch or arbitrary path discovery occurs. This is an explicit
hosted fixture exception, not a general compiler or redistribution policy.

Only the four inert compile commands may use the exception, after root exit
zero and five seconds of ordinary drain within the existing 60-second deadline.
The owned Job PID list must contain exactly one live process other than the
root. A held process handle must match creation time, exact sibling image name
and physical identity, same Job membership and sole PID before cleanup.
The pre-absent expected compiler output must be an ordinary bounded AMD64
COFF object, with section and symbol table shape and fixed SHA-256 before/after
cleanup. Only the same held owned Job is terminated, then helper exit and zero
active Job processes are required before success. The Job's total-process count
must remain exactly unchanged from observation through cleanup and final drain;
a late member is refused even if it has already exited. A sibling mismatch, unknown
child, multiple child, absent output or failed verification cannot qualify.
Librarian and linker retain ordinary drain only. No timeout extension or retry.
The private native image path/PID/certificate or raw output is never emitted.
Successful metadata reports per-compile normal drain or verified helper
cleanup, actual held helper digest and output digest, not full toolchain or
production link evidence. The selected linker and response acceptance gates,
no raw upload, and all release/rights flags remain unchanged.
