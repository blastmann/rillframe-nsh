# Ubuntu CRT complete corresponding source objects (assembly plan only)

The earlier exact Ubuntu CRT companion retained primary Ubuntu package declarations,
official binary-to-object byte correspondence, primary selected upstream source/notice
files and complete Debian source patch archives, but the two original upstream archives
were then only official URL/size/SHA references. Both exact missing public archives
have now been acquired once from those immutable official librarian URLs and fully
rehashed against the original signed .dsc checksum rows:

* gcc-13_13.3.0.orig.tar.gz, 92761021 bytes, SHA-256
  3b85d91bf38d1b858d9d01134f4046b3359731968ed4e6e912d29717a35d1a46.
* glibc_2.39.orig.tar.xz, 18520988 bytes, SHA-256
  f77bd47cf8170c57365ae7bf86696c118adb3b120d3259c64c502d3dc1e2d926.

Combined 111282009 bytes. The actual acquisition receipt digest is
7fdd15d932bf094795b2d50ace9a8617609600f32a104e48a48b5d99d39bfd8f.
Both archives were inspected by streaming, without extracting a source tree. GCC
outer archive has three entries including two nested source tarballs; the exact
nested hashes and counts are recorded. The GCC nested source scan covered 130425
entries and 695746907 regular-file bytes; glibc scan covered 20267 entries and
234925751 regular-file bytes. All 15 selected CRT source, license and recipe files
matched the previously retained exact official GNU tag bytes. The two original
archives, full Debian patch archives, and matching selected notice evidence are now
available as actual source objects, not merely source links. No patch application,
binary rebuild, new relink, or cryptographic signature validation has been performed.

## Staged source asset design

The machine plan binds nine exact raw objects totaling 112579799 bytes. Two are the
new retained original source archives; the other seven are already present as
content-addressed objects in the earlier verified source/notice ZIP. The proposed
corresponding source release companion is linux-0111-ubuntu-crt-corresponding-sources.zip,
containing exactly nine deterministic ASCII content-addressed ordinary entries, using
ZIP_STORED because most content is already compressed.

The six source and notice digests (four complete source archive components and two
official matching copyright notices) go under materials/<sha256>. The two source
.dsc files and glibc detached original signature go under metadata/<sha256> so they
do not pollute the formal gate's exact material object directory. The index contains
the original public filenames, source versions, official links, roles, exact lengths, and
SHA-256. Users can recover standard corresponding source filenames from this manifest.
The source archive components include the complete GCC outer wrapper (including its
newlib archive), complete glibc original, and both complete Debian patch archives. Do
not replace a source archive with just the subset of files inspected.

The existing formal material gate accepts exact content-addressed ordinary files and
requires the full approved graph/source/BOM/notice sets to agree. The six material
digests in this contribution are a conservative candidate part of that set, within the
gate's per-object and aggregate bounds; they do not constitute the entire release
material inventory. The four proposed source material IDs are valid bounded IDs
and map each complete archive component to the exact matching package notice. BOM
license/material review remains pending; do not populate a formal reviewed BOM or
review digest with a placeholder license decision. During future separately authorized
assembly, verify each source object's bytes from the retained original or prior object
ZIP, write each canonical member exclusively into a fresh asset, re-open and hash the
complete member set, retain actual asset SHA, and materialize only the exact approved
materials subset into the gate alongside other independently reviewed objects.
Sign/attest the actual versioned release assets only in an independently approved
release scope. No source asset ZIP has yet been assembled, uploaded or published;
no large source blobs are added to Git history.

The practical corresponding source route now exists as exact original package archive
bytes plus complete downstream patch archives, not a promise to rerun a compiler.
Preserve the existing exact open NSH source, frozen lock and actual rebuild/effective
link evidence, and the actual GCC runtime exception and glibc per-file distinctions
already documented. The complete final source/material/notice and applicable rights
review, any actual corresponding rebuild/relink disposition and final package/source
delivery remain separate policy gates. No legal election or release/default authority
is granted here.
