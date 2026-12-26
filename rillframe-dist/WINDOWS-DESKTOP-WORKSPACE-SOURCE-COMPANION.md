# Windows desktop full workspace source companion (disconnected)

The actual hosted ephemeral quarantine run 51942150102 at producer
760f3c4f74d01e611b9c076b923d647c9b53f922 retained only ten workspace
manifests, the reviewed lock and ABI headers in its owned scratch, not a full
workspace archive. Its sanitized receipt is not the raw tested DLL/source
payload. The 18 raw registry notice misses are already accounted for by the
existing separately verified 844-file notice corpus; two declaration-only
packages, native/CRT/SDK rights, actual link membership and source/relink
review remain open. Do not treat quarantine success as permission to upload.

This pure helper prepares a separate source-companion proof without altering
the 184 MiB quarantine budget or any existing workflow. Exact official Git
tree metadata independently observed for original source a8ebc845274f0780a5138e8e693568ec8ee54648,
tree 49ce52c51225badedced905e53923f578915b071 was nontruncated:
3,906 regular file entries (3,896 mode 100644, 10 mode 100755),
503 tracked directories excluding the root, 3,850 distinct Git blobs,
81,574,825 tracked payload bytes; no symlink or gitlink. The locally
reconstructed tree from this metadata matched that tree exactly and yielded an
84,602,880-byte deterministic uncompressed USTAR layout; this proves only the
listing/size/tree reconstruction from metadata, **not** actual blob bytes.

A future independently reviewed same-run caller must supply the bounded raw
Git commit body, literal `git ls-tree -r -l -z --full-tree <tree>` listing and
a trusted sequential raw Git blob reader (no replacement objects, checkout
filters, shell or network fallback; exact immutable local repository, bounded
command/reader deadlines and bytes). The public function fixes the source,
tree, lock SHA-256 and cardinalities. It verifies commit bytes against the
actual original Git object, reconstructs the tree from mode/path/OID, checks
exact expected file/directory/unique-object/payload counts, independently
rehashes every raw blob using Git SHA-1 and SHA-256, and checks the exact
Cargo.lock SHA-256. The entire tracked tree is included; explicit identities
also bind the ten workspace manifests, root manifests, Apache notice,
.gitattributes and LLRT source/generator/license records. Additional generated
or external inputs remain separate gates. Unresolved Git LFS pointers, links,
path traversal/collisions/Windows aliases, malformed or duplicate rows, unknown
input bytes, and caps fail closed. The largest permitted single blob is 4 MiB,
with separate 128 MiB accepted source/companion limits and bounded listing.

Exact raw Git file bytes, not checkout-transformed files or a Git archive that
might respect export-ignore/substitution rules, define deterministic USTAR
headers (canonical path order, mode, zero UID/GID/mtime, regular files only,
zero padding). The helper streams only into a hash/count sink and returns
bounded JSON metadata: commit, lock, complete tracked Git tree/inventory hash,
selected required input metadata, projected companion size and SHA-256.
It never writes or returns an archive or source body, acquires anything,
executes Git/toolchain code or uploads. Retaining the actual same-byte
companion in controlled private scratch, independent receipt binding to
the tested DLL/source recipe/toolchain and a formal upload policy are separate
future reviewed actions. Actual full source bytes, companion retention, full
corresponding source (registry/native/generated/build tools), linked/runtime
membership, notice approval, redistribution rights, relink and release all
remain NOT_RUN / false. A v1 raw metadata-only quarantine receipt cannot serve
as this raw material input.

Synthetic tests independently derive tiny Git tree/commit identities and
compare the deterministic projection to an actual standard-library USTAR
fixture, then reject tampered tree/commit/blob/lock, nonregular paths, alias,
LFS and invalid bounds. No actual source acquisition or build is involved.
