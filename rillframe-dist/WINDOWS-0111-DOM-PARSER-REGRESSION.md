# Exact DOM parser follow-up: distinguish intentional timing diagnostic

Source-only candidate, based on exact actual DOM lock PR62 4a4c7f56f46fe8120faf9808c3136a6256db437f. Product lock, manifest and tests unchanged. No product build/native/ABI or release.

First actual run52666014820 returned old 74 named functional passes (TextView37, RichEditor HTML25, serializer12) then Markdown discovery NON_PASS: source test inventory wrongly put three part_tests inside main tests. Exact original receipt from artifact18204274781 SHA0990d9f22ba3895463d40b48bb056e11e8c1d3163419c34667a54e50643f38eb preserved. Second actual run52667340132 correctly discovered main74 and part_tests3; old additional main74 named PASS. Part execution summary 2 passed,0 failed,1 ignored. Receipt artifact18206012984 SHA e5eeaa158b6f8d0b3d1cdc52cea698f189d19cb718be740a288bb5297d557cd1 explicitly lists sole missing expected name reading_time, zero duplicate/unexpected/unknown. Both previous terminal statuses NON_PASS preserved.

Exact unchanged Markdown source has:
    #[test]
    #[ignore = "timing: cargo test --release -- --ignored --nocapture"]
    fn reading_time()
This is a timing-only diagnostic, loops 1000/4000 sections, prints durations, no assertion. It is intentionally not a functional test, never count it as passed or run benchmark in this bounded lane. Old exact 150 functional passes: 148 directly named groups plus 2 proven from exact prior partial group discovery (all 3), exact execution count/missing solely reading_time/no duplicates/no unexpected/unknown, and summary2 passed0failed1ignored. Those two explicitly identified by set difference with origin prior-hosted-run52667340132-derived-exact-set-difference. Both receipts and exact source prefix/annotation required; prior had no candidate Rust tests.

Corrected canonical inventory SHA b95f58ff6a4757b17f99bfc0e4c5065d000a04ca4e15fa038352416eb49af0bd, all 151 names discovered separately per mode with 150 functional and one intentional timing diagnostic NOT_RUN. No old redundant compile/tests. Candidate alone runs exact groups TextView37 / RichEditor HTML25 / serializer12 / mainMarkdown74 / part2 functional plus explicit timing ignore. Every required passed name exact; only named timing ignored accepted (if printed, reason exact). Unexpected ignore, unexpected pass for timing, missing names or inconsistent summary fails closed with sanitized counts/known names. Combined pass means 150 actual old prior functional +150 current new functional, 2 timing diagnostic NOT_RUN, not 302 passed.

Same registered workflow default-false parser-only follow-up mode, exact branch, fresh Windows-2025 hosted SHA/tree, exact reviewed lock/fixture/toolchain1.99.1 (5f94df478 2026-08-27). 12GiB/25min per command/75m overall/16MiB raw cap, sparse zero retries HTTP20s; test debug0 incremental0, no product binary. Only sanitized receipt/checksum, independent old evidence origin vs new group. No raw logs/cache/binary/consumer switch/release. Actual new tests NOT_RUN at proposal time. Native/ABI/link/source/compliance proof remains separate.

## Actual final hosted evidence (existing PR #64)

The parser-only Windows-2025 hosted job **52670133562 / 162999144780 PASS** at exact recipe `62082a5e8f54180c3b683ec910dd65c474e196db` and tree `3ec7b27adbf23e9fa933314422389979f4b618f8`. Producer observation was skipped (job 162999147377). Runtime product/DLL/ABI/native/compliance/release not run or approved.

Cargo 1.99.1 (5f94df478 2026-08-27), baseline lock SHA256 `aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187`, candidate lock SHA256 `022d1d465766132263c6bbe54d7b9f107d2c9539109c4607e73964ac08874335`, inventory SHA256 `b95f58ff6a4757b17f99bfc0e4c5065d000a04ca4e15fa038352416eb49af0bd`. The same-run observed hashes equal all three expected hashes. The exact source digests, features and named functional tests are in the immutable receipt and pinned inventory.

| Group | Prior old actual | Current new actual |
| --- | ---: | ---: |
| TextView HTML | 37 | 37 |
| RichEditor HTML | 25 | 25 |
| HTML serialization | 12 | 12 |
| Markdown | 74 | 74 |
| Markdown part tests | 2 | 2 |
| **Functional total** | **150** | **150** |
| `reading_time` intentionally ignored timing diagnostic, not run | 1 | 1 |

The old 150 comprise 148 directly named passes and two exact set-difference derived from the previous actual execution summary. The current new 150 are directly named actual passes, not reused. Total 300 functional PASS; two explicitly intentional timing diagnostics NOT_RUN, not 302 PASS. Neither ignored benchmark was run. The earlier old/new/non-pass observations remain immutable; do not rewrite their conclusions.

### Durable artifact ledger

Artifact ZIP digests and exact sanitized JSON receipt digests are distinct. Only original sanitized receipts are committed here, not ZIPs, build outputs or raw logs. GitHub temporary artifacts expire on 2027-01-06; this preserves evidence without new CI or PR.

| Actual run / job | Terminal status | Artifact ID / ZIP bytes | ZIP SHA256 | Receipt SHA256 |
| --- | --- | --- | --- | --- |
| 52668922828 / 162995152008 | NON_PASS, identity, candidate 0 / NOT_RUN | 18205753558 / 769 | `a15426c357b8c1c4eca5ff69694f140cffaa33f77779cc14313136f069e0e5fd` | `0953107a8bce29c0406184386cb40dbaf4cbec150ccbb67e1796e1ae9b4f308f` |
| 52669585193 / 162997326223 | NON_PASS, identity, candidate 0 / NOT_RUN | 18207750254 / 768 | `3d1a2259dc38aa24782854aef8187e2ab110d29414a9c0a28c6847d9ea632928` | `9ce447c590863f322029cfdff778f4c847cdafad7fe92d7ac3964b20714ad9cd` |
| 52670133562 / 162999144780 | PASS, current new150 and prior old150 | 18207398583 / 4086 | `7a15348e8f62cdca89b2c3ce8d430e2b12533e5d34e53d553e7eeae4599ab1d1` | `7f0e4df306361e2e8c6536e0e9264df1a7dc2e00539c5bbf779ec904803b5586` |

Files: `dom-parser-hosted-52668922828-receipt.json`, `dom-parser-hosted-52669585193-receipt.json`, `dom-parser-hosted-52670133562-receipt.json`. The two identity failures contain no test runs. The first direct-parent gate was incompatible with the nonforced existing PR lineage; the second retained a shallow four-commit checkout that excluded the exact original baseline lock. Those are diagnosed evidence-recipe failures, not parser test regressions. The final bounded eight-depth checkout, exact parent lineage, pinned source/lock/inventory/receipt identities and actual hosted success closed these recipe gaps. No re-run of old150 was necessary.

### Remaining unified Windows producer milestone (no new intermediate PR)

Keep the existing Windows source/evidence milestones: notice/three-patch work in PR #55 (`dot/windows-0111-notice-candidate-intake`, observed head `a35d6eebc513c4d1d724928fca0d0746ed174cc5`) and DOM/parser work in PR #64 (`dot/windows-0111-dom-parser-regression-followup`, hosted-PASS head above). Both target `dot/windows-0111-runtime-observation-v2` as observed. These are evidence/source milestones, not formal release approval.

- Resolve the combined graph using an actual bounded hosted Cargo solver from the exact DOM 0.38/tendril 0.5.1 manifest and generated DOM lock; apply only the three independently resolved semver patch upgrades crc32c 0.6.9, escape-simd 0.1.1, json-escape-simd 3.1.3. No manual lock edits; lock copied byte-for-byte from a verified actual resolver artifact. Confirm the exact combined normal/build graph closure, common source/checksum unchanged, no unintended changes, and provenance/notice candidates for every added registry archive.
- Revalidate current exact source/lock dependency notices, embedded/native notices, and separately the Windows runtime producer actual graph, linked material attribution, PE/import and required relink/ABI/native fixtures. Previous isolated tests do not prove the combined producer, packaging, licensing or native execution. Keep fail-closed licensing/release gates and existing rollback baseline unchanged.
- Consolidate into surviving Windows milestone PR(s) only, retaining exact source and receipt history. Merge/publish/integrate only after independent review, exact final actual validation and the applicable release gates; no release/consumer switch from this evidence-only update.
