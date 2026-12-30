# Actual isolated old/new dependency regression evidence

Hosted evidence-only workflow470318517, run52664326024/job162980098223 succeeded at exact reviewed recipe cf4753b50f40ef0dfac2aef6bb195438a54c9f78/tree751e57911d8e158e4445108bc642e06a4959eb0a (draft PR59). Original producer observation job162980100212 skipped. No product build or release occurred.

Artifact18204319731, 2,582B ZIP GitHub digest matched SHA256 b6405eecd707a94337985edfa53c12338c1fb5edc9d495198fd5d288ab802e2f. Actual exact two members regression-evidence.json and SHA256SUMS; receipt SHA256 32d0e7be68ef5857fb9807431724caeb5eeff7169804d1e891a7dbccd3c15458. Fixture source SHA256 bf96fe607815448398b1533449eb411ea8d5308e6c93e142b422563592ae9077 matches reviewed git blob.

Actual standalone fixture results:

| Mode | Product lock SHA256 | Actual fixture lock SHA256 | Results |
|---|---|---|---|
| old | aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187 | b22a1f9faa7e26907e5e29eb75420108c14874acdadb83e9f82a3911b070ee4e | 4/4 PASS, 21 lock/source archive rows |
| new | 3b05cf7a77badf8c1294933d058dd0fa6c15aae5401b560b4190749ae5d85cc7 | 2f1ad4e5bf5aa8e2dadd3b7c43c6f02126cd1f02535dee46f179a1aee7eb2cb8 | 4/4 PASS, 21 lock/source archive rows |

Four exact test names per mode: cpu_capability_report, crc_known_vector_and_boundary_combine, escape_controls_and_shifted_boundary_buffers, source_map_json_escaping_roundtrip. Both actual fixture locks checksum-identical subsets of corresponding product locks; all 21 selected registry archive hashes verified. Independent set comparison: 18 common rows identical, only crc32c 0.6.8→0.6.9, escape-simd 0.1.0→0.1.1, json-escape-simd 3.1.2→3.1.3 replaced. Actual CPU flags SSE4.2/SSE2/AVX2/AVX512BW/AVX512VL true in both. Expected public runtime dispatch CRC SSE4.2 and JSON AVX2; not instrumented code path proof. AVX512 cargo feature not enabled, other backend/scalar cases NOT_RUN. Do not claim hardware branch instrumentation or unavailable backends tested.

This is actual dependency behavior regression only. Not native NSH producer link/DLL/ABI/UI, complete source/linked notice proof or legal approval. mac 0.1.1 remains BLOCKED, fourteen publisher candidates and embedded/generated/native notices separate. No package/release or app dependency switch. Current exact actual resolver Cargo.lock in PR57 remains unmodified.
