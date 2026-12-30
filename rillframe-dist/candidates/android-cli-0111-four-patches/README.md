# Frozen Android/CLI NSH 0.11.1 four-patch resolver result (candidate only)

These two files are the exact byte-for-byte output of the isolated resolver-only
GitHub Actions run, not a manually edited or production lock. Existing producer
workflow, upstream lock, published binaries and consumer default remain unchanged.
The earlier AAR and Linux CLI were built against the original lock, not this one.

- Upstream source: longbridge/nsh 9b9260cd8ce04e797729e424c6188f79715bce85,
  tree e496987694122c944f96afd6172b954a14aa07db.
- Original Cargo.lock: 218725 bytes, SHA256 b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0.
- Resolver recipe: c69bcdb121adf92ed3e7c18d471b1f1db6d0ea5e,
  tree 1337bdb0d162a58d4980853965e002b50c3bee43; existing workflow 454414093,
  manual attempt 1, run 52722704409, job 163172201872 (SUCCESS, 40 seconds).
- Actual artifact 18229705153, ZIP 52819 bytes, SHA256 a00949473ce29a741e2ba52b55282093556184efcf3ca73a846c1dbce4e87c80.
- Retained generated Cargo.lock: 218725 bytes, SHA256 0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4.
- Retained sanitized resolver-receipt.json: 3509 bytes, SHA256 fdcd6edf875ba4c853f3e8a7fc25d5aa946facac0a1b23a8765b0b9ba9455ab6.
- Original API job log: 123793 bytes, SHA256 47033ad3393e2b2a8f0ea8ce5a8e0c629fa657a7be60dd1ac2e79aba4f20aa05.

Actual Cargo updated crc32c 0.6.8 -> 0.6.9, escape-simd 0.1.0 -> 0.1.1,
json-escape-simd 3.1.2 -> 3.1.3, base-encode 0.3.1 -> 0.3.2. Independent
semantic lock review found exactly eight raw changed lines; 852 package identities
before/after, 809 registry and 43 workspace, common checksums and normalized lock
edges unchanged. The hosted resolver compared actual selected normal/build edges
and features before/after each exact patch mapping: Android 463, 461, 467;
Linux CLI 636. The sanitized receipt carries canonical graph digests. Raw metadata
was not exported, so subsequent independent review must not relabel this as raw
graph replay. Four exact archives matched registry checksums; nine root notice
candidates were observed, not approved. DOM migration was not requested.

## Frozen selection boundary

The pure select_lock helper defaults to the exact original lock. It accepts the
frozen candidate only with candidate_only=True and the exact reviewed candidate
SHA, with original lock identity, immutable generated lock and actual receipt
hashes, four-pin semantic lock comparison, source/run/target/archive bindings,
and explicit false authority. The helper returns bytes and never writes, runs
Cargo or changes source state. It is intentionally not connected to the existing
producer. A future independently reviewed candidate producer must explicitly
select this lock, materialize only in an isolated checked-out upstream tree,
assert exactly Cargo.lock modified, use --locked (no solver), and separately bind
source/observer/map/relink receipts to the selected lock. Existing producer
identity gates continue to reject a substituted lock.

No native/build/relink proof, rights decision, release, workflow activation or
consumer change is implied. Existing seven native cases apply only to their
previous exact AAR/CLI pair. New binary behavior requires the appropriate four
patch regressions and next paired native verification. Remaining grants,
embedded data, linked closure and actual relink remain separate release gates.
