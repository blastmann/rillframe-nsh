# Hosted workspace source object observation (review-only)

This separate default-off manual workflow on public main, first attempt only,
checks an exact proof checkout and an independent shallow checkout of the
original pinned public engine source a8ebc845274f0780a5138e8e693568ec8ee54648.
It does not repeat registry acquisition, inspect user files, build any native
target, run the tested DLL, package, attest or release. Only the fixed bounded
metadata receipt is eligible for upload on success. Checkout uses pinned
actions/checkout, exact SHA, no persistent credentials, LFS or submodules.
Checkout itself is hosted acquisition of public data; it is not claimed to
have a hard streaming transport quota. The raw observation after checkout is
bounded separately and performs no network fallback.

The exact /usr/bin/git OS-owned executable is opened with no-follow through
held ordinary ancestor directory descriptors and observed SHA-256/size. The
image descriptor is used directly via /proc/self/fd for child launches, with
before/after image hash and ordinary metadata checks. No PATH lookup, arbitrary
caller Git executable, global config, replacement objects, lazy fetch,
promisor state or alternate object storage are permitted. Git's builtin
ls-tree and cat-file run in an explicit held source/root Git directory using
process-local minimal environment, no token, an isolated temporary HOME, no
protocol allowance, stderr discarded, one shared 180-second deadline and
bounded nonblocking pipes. On normal EOF, Linux waitid observes root exit without reaping; any residual owned process group is killed before collecting the root status. On failure/timeout the same exact unreaped root process group is killed before reaping, even if an exited root left a descendant holding stdout. No process-name search or broad termination occurs. The fresh detached HEAD and exact depth-one shallow
marker, strict fresh-checkout config key/section allowlist and complete ordinary Git storage inventory are checked
before and after; storage requires ordinary user-owned entries on one device,
no links/reparse-equivalent objects, config.worktree/worktree state, opaque/continuation config syntax, lock or alternate state, and at most
128 MiB / 12,000 entries. This is a hosted isolated read-only observation, not
a kernel-enforced protection against a malicious privileged host or a claim of
historical complete Git/toolchain identity. The source checkout is discarded
with the hosted job, and no raw source object is emitted.

A sequential fixed SHA-1 object request obtains one exact bounded commit body
and 3,906 exact blob objects. The raw Git batch parser requires exact OID,
type, size and record delimiter and rejects unexpected trailing bytes. The
existing pure projection independently reconstructs commit/tree, validates
each raw blob SHA-1/SHA-256, exact lock and selected generator inputs, rejects
modern or historical LFS pointer prefixes (including suffix/whitespace and optional BOM), and now ensures that repeated blob OIDs
yield identical SHA-256 bytes. Its source and projected USTAR size retain the
existing separate 128 MiB cap, while the reader limits aggregate pipe bytes
to that cap plus explicit listing/commit/header overhead. The resulting
companion digest is observed only; no actual archive is retained or returned.
Unknown input or deadline refuses rather than broadening the scope or retrying.

The metadata records exact hosted proof identity, actual Git executable
observation, source tree and blob inventory, deterministic USTAR projection
size/digest and all prior negative flags. Actual full corresponding source
(registry/native/generated/build tools), durable companion retention and
publication, actual linked membership, redistribution rights, notice approval,
relink and release remain separate pending gates. Actual hosted object
observation remains NOT_RUN in this patch. Synthetic tests cover batch frame
refusal, request/clean-env and workflow boundaries, repeated-SHA256 and both
LFS URIs; Linux-only inert local tests exercise actual descriptor execution and batch framing, config.worktree refusal and an exited-root/pipe-holding descendant timeout without acquiring upstream material.
