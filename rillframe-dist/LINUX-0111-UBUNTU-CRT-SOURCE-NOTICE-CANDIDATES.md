# Frozen Linux CLI: exact Ubuntu CRT source and notice candidates

The five actual CRT objects in Linux CLI run 52742764379 have an independent, read-only
package provenance receipt from hosted run 52752192038 (SHA-256
e00ef84bd2db014fc15a9ee3ef8b92a48ada02a839fa9ac39adcd17086f6ee25).
This companion obtains the exact official Ubuntu Noble source/binary metadata, notices and
selected upstream source. Nothing is installed, compiled, relinked, or distributed.

## Exact binary-to-package correspondence

Primary Ubuntu Launchpad source publications identify gcc-13
13.3.0-6ubuntu2~24.04.1 and glibc 2.39-0ubuntu8.12, both superseded but retained by
Launchpad. The exact amd64 official build records are 32148542 and 33922238. Primary
binary publications and both build metadata files identify the exact corresponding
libgcc-13-dev and libc6-dev package versions. Raw .deb files fetched only from their
official HTTPS librarian URLs match the exact SHA-256 and size recorded in BOTH official
.changes and .buildinfo. Read-only archive member checks independently matched all five
ordinary CRT objects by length, SHA-256 and MD5 to the original Linux material and the
hosted provenance receipt. The full official package control md5sums bytes also match
both original observed package database manifests exactly. This is stronger than a
basename or package-owner guess. The compact evidence pack retains metadata and control
files, not the downloaded .deb binary packages themselves.

The .dsc files contain clear-signed PGP messages; glibc also supplies the exact original
tarball's detached signature. The fetched .changes and .buildinfo are unsigned Debian
control records. The exact immutable public librarian and authenticated HTTPS metadata and
hash match are verified; a trusted Ubuntu/developer keyring was not available for
independent cryptographic signature verification. No key or trust store was installed, and
no PGP verification is claimed.

The official libgcc-13-dev package's documentation is a symlink to gcc-13-base.
The exact small same-build gcc-13-base package (verified against both published build
metadata files) contains the copyright file. The libc6-dev package contains its own
copyright file. Both official binary notice files are byte-identical to their exact
Ubuntu Debian source archive copyright members (69100 and 26462 bytes). This closes
the notice correspondence candidate without reading the earlier hosted writable documents.

## Source access and specific CRT material

The exact .dsc lists full corresponding package source components, including upstream
orig tarballs, Debian packaging/patch archives and glibc's detached signature. Official
librarian HEAD requests confirmed the upstream origin sizes (GCC 92761021 bytes and
glibc 18520988 bytes). The large orig tarballs were NOT downloaded or rehashed. The
actual smaller Debian patch archives (646156 and 506308 bytes) and the detached glibc
signature match the exact .dsc SHA-256 and are retained. The machine receipt gives
official immutable source URLs, sizes and hashes for every component.

The official GNU repository release tags were resolved directly:
GCC releases/gcc-13.3.0 peeled b71f1de6e9cf7181a288c0f39f9b1ef6580cf5c8;
glibc glibc-2.39 peeled ef321e23c20eebc6d6fb4044425c00e6df27b05f.
Exact selected source files were retrieved from primary GNU Git servers at those commits.
These are upstream source candidates, not an independent extraction of the unacquired
Ubuntu orig tarball or a reproduction of the Ubuntu binary from source.

* GCC crtbeginS.o and crtendS.o: upstream libgcc/Makefile.in maps both to libgcc/crtstuff.c
  using the shared variant build rules. The exact source header states GPL version 3 or
  later with GCC Runtime Library Exception version 3.1. Retain exact COPYING3 and
  COPYING.RUNTIME, the Ubuntu source notice and recipe, and all corresponding source
  access. A direct Debian patch-header search found cross-install-location.diff touching
  libgcc/Makefile.in's cross installation directory; retain that patch and complete Debian
  packaging archive. This bounded header search is not proof that no other patch or
  build flag affects the output.
* glibc crti.o and crtn.o: exact x86_64 assembly headers state LGPL version 2.1 or later
  plus a special linked-program exception. Scrt1.o is assembled by csu/Makefile from
  start.os, abi-note.o and init.o (relocatable linking). The exact x86_64 start.S and
  csu/abi-note.c each have a similar special exception, but csu/init.c has LGPL 2.1-or-
  later text WITHOUT that specific additional exception header. Do not extrapolate the
  latter's exception solely from neighboring source. Retain exact source headers,
  COPYING and COPYING.LIB, Ubuntu source notice, packaging archive and build recipes.
  The direct patch-header scan found no exact reviewed glibc CRT path matches, not a
  categorical claim that none of the Ubuntu configuration or patch stack is relevant.

## Practical corresponding source/rebuild delivery

Use the already frozen open NSH source tree and exact lock, producer recipe/toolchain,
actual root/effective-link evidence and reviewed rebuild instructions. Make exact Ubuntu
source packages accessible with their full .dsc-listed digests and exact source archive
URLs, include source/notice/exception metadata and preserve the exact Ubuntu packaging
patches. Where the independent policy requires actual corresponding source material
objects, acquire and verify the two exact orig tarball bytes once or use an independently
verified existing corresponding source archive; references alone do not satisfy a
raw-object requirement. Supply the complete source/rebuild route and any required
relinkable material or other reviewed LGPL-compliance option; no duplicate compiler
run is inherently needed merely to establish package identity, since exact official
binary members and source package identity are already observed. Whether the existing
rebuild evidence and source delivery satisfy all applicable terms (especially the
combined Scrt1.o init component), and any remaining LGPL relink/source obligations,
must be independently reviewed against the actual final distribution. This is not a
legal conclusion or an election of license. The distribution's four system NEEDED
libraries are not individually bundled in the observed CLI archive.

Keep rightsApproved, releaseAuthorized and consumerDefaultAuthorized false,
relinkStatus NOT_RUN, and sourceOrigArchivesDownloaded false. Do not replace the
actual old CLI or imply a new compiled/link result.
