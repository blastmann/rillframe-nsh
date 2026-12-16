# Attributable source-map dependency pin candidate

Keep `oxc_sourcemap 9.0.0` unchanged. It accepts `json-escape-simd ^3`; the
first later patch inspected with attributable notice material is
`json-escape-simd 3.1.3`, which requires `escape-simd ^0.1.1`. Both archives
are published, not yanked, checksum-matched to the official registry and both
map to `napi-rs/escape-simd` commit
`d61523a2a4f62e83e6e52632dd2cdfce58e3f6b9`. Both published archives include
their own root MIT license, Apache 2.0 license and attributable combined
notice. Take the license evidence from these exact archives, not from an
earlier crate or neighboring version.

| Crate | Pinned archive SHA-256 |
|---|---|
| json-escape-simd 3.1.3 | `d302fe9761f19c4123edfe82b66be55a08e54012403cd7e27f8a176538737954` |
| escape-simd 0.1.1 | `f0440157235aa4badd45ea073af8de2ba44ffead74bf8a7833b215533c36f08e` |

The two packages have byte-identical root notice files:
`LICENSE` `954a942f9846ed16e113c7f8fea4a3134d245cb5c40a70dd6aae45ff3a743973`;
`LICENSE-APACHE` `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4`;
`NOTICE` `4dd596e085d863cefb558a9338e38cbf94663e1c1235fba9c05579d1536c76ac`.
Inspect the notice together with both license files; the facade's manifest
still says MIT while the shared kernel manifest declares MIT AND Apache-2.0.

The dependency update changes only the two version/checksum pairs in the
engine workspace Cargo.lock. The old and new facade Rust source files are
byte-identical; kernel Rust changes consist of line-comment/header changes
in the actual published archives. These observations are evidence against a
functional source change, not a claim of byte-identical DLLs, runtime tests
on all platforms, or complete distribution licensing. OXC API, Windows/Linux
QuickJS mappings, and dev/HMR architecture are unchanged. Windows and Linux
engine builds share the dependency and each final release must be rebuilt
and independently attested against its own source/recipe. No older candidate
artifact or paired private application package can be reclassified.
