# Windows desktop candidate material planning (metadata only)

`project-windows-desktop-candidate-materials.py` is a disconnected offline
projection of three exact independently reviewed **historical** public receipts:

- inventory run 51920906662 / artifact 17901283394;
- full notice-stage run 51923951099 / artifact 17902697894;
- explicit-link run 51930837038 / artifact 17905969569.

Supply the exact inner JSON files (absolute ordinary paths) using
`--inventory`, `--stage`, `--link`, `--output`. The output is a new canonical
metadata file, not a package, policy approval, source archive, or input to the
existing approved release gate. The locked inputs are only historical review
references; a future hosted candidate must reacquire and independently verify
its own source corpus and native build/material identities.

The plan conservatively retains all 443 locked normal/build packages (418
normal, 25 build-only), including 10 workspace package manifests and 433
registry source-archive checksums. It binds original notice-candidate records
and exact staged per-package receipt digests, but does not claim to reproduce
raw staged notices or establish an actual linked BOM. In particular, 2 rows
remain reference-only; 7 specific-review material files require policy review.
The prior staging run discarded its raw review material.

The historical link receipt lists 17 direct exact archive observations and 18
unresolved archive arguments, but did not reveal the latter names. This plan
keeps the rows absent rather than inferring them. Future explicit prelink
review emits bounded unresolved role/ordinal/path-form records and only safe
bare names; path operands remain redacted, and neither MSVC search nor fat-LTO
archive membership is proven. Platform import classifications are triage, not
redistributable rights. In particular UCRT and VCRUNTIME140 require reviewed
prerequisite/distribution policy; never bundle SDK/CRT files by inference.
Embedded native, font/data, generated-code, source correspondence/relink and
notice obligations remain open.

Next separate opt-in CI candidate scope: exact first-attempt main hosted build,
verified post-regression DLL digest, immutable public engine source/tree and
locked crate material, conservative notice stage and independently reviewed
source/redistributable policy; package raw bytes only after that distribution
scope is explicitly approved. Never activate the existing `--reviewed` gate
using this plan. No workflow, publication, attestation or promotion is enabled
by this source-only change.
