# NSH Windows 0.11.1 exact three-patch lock candidate

Source-only candidate, based on reviewed observation recipe 93a456d2eb2feb8f1ce54ea919a60d1b761c484f. Actual Cargo resolver workflow 470318517 ran once at reviewed recipe 5b89a808d9cc2ec984f0b273ba97b84698fb4eaa/tree 375242fe851fcee73f09f4c654f42fb27ecbec76; run 52661869989 / job 162971944834 succeeded, original producer observation job skipped. No compile or package/release occurred in that lane.

Artifact 18204556017 exactly three members Cargo.lock, resolver-evidence.json, SHA256SUMS. ZIP 52,935 bytes SHA256 a64c2bb7922584cabb5df75b3cf3b8b5fc02a36142d21eb387ce460c7b8ff870 (matched GitHub artifact digest); receipt SHA 2947d2fa49f12527fc6c2f6cd5fe632cbdd5bb4a55b66ea90051e5dbfb3cc732. Original lock SHA aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187. New committed lock is the byte-identical Cargo-generated artifact member, SHA 3b05cf7a77badf8c1294933d058dd0fa6c15aae5401b560b4190749ae5d85cc7. No handwritten lock or normalized reserialization.

Complete independent parsed TOML comparison: 852 packages before and after; exactly three old registry identities removed and corresponding three replaced; zero common package/edge/metadata changes; changed records identical excluding version and checksum. Actual complete input/output selected tree comparison and flat node sets passed 419 normal / 444 normal+build. Registry archive licenses and 8 notice hashes were independently verified in actual hosted resolver.

| Crate | Old | New exact SHA256 |
| --- | --- | --- |
| crc32c | 0.6.8 | 0.6.9 / 7f132a176423ee852e8f0a35d43088d1850966b50745be818a88b76f64b1c6cb |
| escape-simd | 0.1.0 | 0.1.1 / f0440157235aa4badd45ea073af8de2ba44ffead74bf8a7833b215533c36f08e |
| json-escape-simd | 3.1.2 | 3.1.3 / d302fe9761f19c4123edfe82b66be55a08e54012403cd7e27f8a176538737954 |

Source-only evidence reduces three missing notice texts, not automatic license/legal approval. New escape-simd MIT AND Apache-2.0 includes original MIT, Apache and NOTICE attribution of modified sonic-rs/sonic-simd sources; json facade MIT plus dependent Apache material. crc32c MIT OR Apache-2.0 now has both license files; preserved zlib derived combine attribution remains separate. mac 0.1.1 remains BLOCKED, unrelated fourteen original publisher notice candidates still require independent review, and generated/native/linked material proof remains necessary. Original observation, intake PR55 and resolver PR56 are unchanged.

These are not license-only changes. New CRC x86_64 SSE4.2 hardware functions add target_feature plus loop changes; test hardware/software paths, known CRC vectors, empty/odd/multipart/incremental and combine on exact Windows target. New escape-simd modifies SIMD dispatch/AVX/SSE/NEON/support sources, JSON facade source unchanged but backend updated; test scalar and available SIMD modes, escaping control/quotes/backslash and buffer boundary/source-map roundtrip. Required later CI: actual reviewed producer source build, ABI/PE/native runtime, linked/source/complete notice proof and native acceptance. No binary build, package/release, main/default/consumer switch or merge implied by this lock candidate.
