# Frozen Linux CLI: source and notice supplement (no build)

This supplements the independently observed frozen Linux candidate from public
run 52742764379/job 163239870192, recipe e559ba4341f6679d77648d6ce2f0caa990175ac5,
tree 953d8782dfd2d653f448262251fdf78fedc36f54. Artifact 18238880733,
ZIP SHA256 c532aaa254697b4d8c9c7595ed2df611f3c7db066a00c283e06f2c258461f333.
Actual CLI SHA256 c32bb3de5397645459f24501efec7f60afe8ee8abcd382a204c85a691d85feb3.
Material report SHA256 87291acfa42974ec8fdfe0d7341593100fa4f8972ee619767dd51c8e2baf0609.
No compilation, package publication, legal disposition, default change or relink was performed for this supplement.

## Exact source and notice input reuse

- 636 declared normal/build rows (623 registry + 13 workspace), sourceUnresolved=0.
  Compared against the original Linux material report SHA256 3c274b2c05df8600eff0d1a4820b9ff068a0488114756b894952006786389d21:
  632 rows identical in all fields, four exact frozen lock patch replacements only.
  The four new archive IDs and actual retained nine notice rows are in the manifest.
  Current 1014 notice rows and 380 content-addressed actual notice objects, total 1,125,544 bytes.
- The 76 actual registry rows without top-level notice candidates match the previous
  exact historical ledger (SHA256 85884b7aa392deb8054edf4cc8c254014ab4a7dbac67d43f7f8c8a959b3eae4a).
  All 76 original archive bytes (7,277,706 bytes) independently rehashed, 150 archive manifest/source samples
  equal the prior pinned publisher-source digests, and 17 distinct prior root notice objects (39,406 bytes)
  plus 15 extra historical objects (53,312 bytes) independently rehashed.
  Nineteen exact archives overlap the separately retained Android supplement; the remaining 57
  archives (4,329,528 bytes) already exist in that historical ledger. No new archive download was needed.
- Seventy-three historical root-text candidates. Three explicit-grant candidates lack an actual root
  license file: async-scoped 0.9.0, typedmap 0.6.0 and mac 0.1.1. For the first two,
  the exact retained archive README and original manifest are byte-equal to the pinned publisher
  revisions (source/README digest, Git blob, and manifest included). Both READMEs explicitly
  offer Apache-2.0 or MIT; publisher primary attribution from the exact manifest/README must be
  preserved without inventing a copyright holder or year. The third has the separately retained
  Android all-12-file mac source correspondence and grant evidence, not a guessed attribution.
  The canonical Apache-2.0 terms object is retained by SHA256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
  as an available option for independent review, not a license election or blanket rights approval.
  Similarly self_cell 1.3.0 declares Apache-2.0 OR GPL-2.0-only, both actual notice objects retained;
  no legal election was made.
- All 13 exact workspace package manifests have license.workspace=true and version.workspace=true;
  their pinned upstream root grants Apache-2.0, version 0.11.1, root LICENSE-APACHE
  SHA256 ec75427ad955e3c740f22e7dc3f6db6fc5b2cc1d9135c2af91cece8dd47a2d38.
  Root manifest, root license and each package manifest are retained by exact Git blob and raw SHA.
  Embedded/generated material needs separate attribution, not assumed covered by the workspace grant.

## Actual linked material, not inferred source closure

The actual 358 observed files/450,308 occurrences are preserved as normalized identity, bytes, SHA and
member-count candidate bindings. The current map has 333 identities shared with the old map,
332 complete rows byte-equal, one changed shared row and 25 replaced identities on each side.
All changes are workspace rlibs. The old and new 14 Rust toolchain archive rows and five system CRT
object rows are identical in observed bytes, hashes and member observations.

There are 339 workspace rlibs: 308 single exact normalized package-name candidates, 25 ambiguous
multi-version name candidates, and six aliases independently resolved from exact checksum-verified
Cargo archive manifests (browserslist/oxc-browserslist, md5/md-5, utf8/utf-8, webpki/rustls-webpki,
rquickjs_core/quickjs-jit-core, rquickjs_sys/quickjs-jit-sys). A name or manifest alias is a candidate,
not proof of which compiled version supplied a member. Preserve all applicable source/notice candidates;
missing basename is not noncontribution. The actual 17 root codegen rows were held pre/post and
match all 17 root unresolved tokens, zero other unresolved tokens, but raw root objects were not retained.

The system inputs are exact gcc13 crtbeginS/crtendS and glibc Scrt1/crti/crtn objects.
GCC 13.3.0-6ubuntu2~24.04.1 is the observed driver package; do not infer exact CRT package ownership
or glibc source version from this. The four dynamic NEEDED entries are libgcc_s.so.1, libm.so.6, libc.so.6,
ld-linux-x86-64.so.2, not bundled as separate files in the CLI archive. Review distribution obligations
for actual included static/runtime bits, including GCC runtime exception, glibc start files, exact Rust
standard-library/vendor/embedded source and applicable notices. The 14 Rust pins and five CRT pins
are exact identity observations, not source rights. Existing QuickJS/WASI/submodule/RaTeX/font/OFL
extra notice candidates remain separate from root grants.

## Corresponding rebuild path (review required)

Retain the exact public source commit 9b9260cd8ce04e797729e424c6188f79715bce85/tree
e496987694122c944f96afd6172b954a14aa07db and independently resolved four-patch frozen lock
0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4 (resolver run 52722704409).
Use exact producer recipe e559ba43 and its source.py/cli.py, frozen lock verifier, root witness,
material observer and actual effective linker callback. Linux CLI itself has no upstream source overlay.
The actual hosted recipe used Ubuntu 24 image 20261129.29.1, Rust 1.99.1 commit
58cf8f9c35b355199727627d07ae34a4e2846d67, Cargo 1.99.1 commit
5f94df4789f005f9a352888e8355ffc645b7ed0e, LLVM 23.1.1, Rust toolchain manifest SHA256
48419307eb32e389a25ac360b6bccd4d196f3c4f35ce9d67a223319eff017c6c, exact explicit GCC driver,
and actual effective Rust rust-lld 9b6f51f983a8184f5d47d224e336cdb35171ad5b138981bc62a22e6d65e7b214.
Use existing exact producer Linux build dependencies (GTK4, ALSA, Wayland, pkg-config, Clang/Clang-dev);
record exact corresponding package source versions and hashes as material evidence, not assumed from APT name.
Run locked fetch from the exact source graph, then offline locked release CLI build
cargo build --locked --release -p nsh-cli --bin nsh, with exact recipe's remap prefixes,
release opt-level=2, LTO=off, codegen-units=16, explicit /usr/bin/cc and root-only observer.
No source update, solver, fallback linker or new production action is authorized by these instructions.

The historical project ledger requires actual relink/rebuild proof and complete linked/source/notice
rights review. The locked actual build and held root/effective link evidence are substantive rebuild
inputs; no project text establishes a mandatory second CLI relink solely because a permissively licensed
CLI was built. Accepting an existing rebuild route requires independent disposition of exact source,
compiled-member and runtime correspondence. This supplement does not declare that route satisfied,
or elect a legal license. No speculative duplicate Cargo run: close the concrete evidence gaps first.
If exact compiled-member correspondence cannot be established with retained material, authorize only
a new narrowly scoped same-lock producer/relink proof retaining the missing evidence before cleanup.
Do not substitute a different binary or reuse an old native acceptance for new bytes.

Remaining: exact 25 multi-version compiled-member assignments and complete linked closure; generated/
embedded content attribution, Rust/system CRT corresponding source/notice/rebuild obligations; scoped
disposition of seven map redactions (raw not exported); independent rights/election and actual relink/
rebuild disposition; then final pair/native acceptance and formal package review. All authority flags
remain false and relinkStatus NOT_RUN.

Run the bounded no-build verifier:
python3 -B rillframe-dist/android_0111_frozen_linux_source_notice_candidates.py
Optionally pass --material and --historical-material for the two exact retained public JSON reports.
The verifier validates exact manifest/object bytes and crossmatches actual graph/linked rows. It has no
build/publish authority.
