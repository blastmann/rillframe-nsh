# NSH Windows 0.11.1 DOM 0.38 actual resolved lock candidate

Source-only candidate based on reviewed DOM manifest and fixtures PR58 exact ea54735c89dbbe0f4404c8bd05ce51a88e7ecaf0. One actual resolver-only hosted run 52664928501 / job162982093041 at reviewed 5c58430e54899a7dae0f851b513f77ae93491468/tree213495fdb4724aebd1a008fdec6d69089248079c, succeeded; old producer observation skipped.

Artifact18204288360 exactly Cargo.lock, dom-resolver-evidence.json, SHA256SUMS; ZIP 54,325 bytes SHA256 cd9e7243fd351e09c30bf178d588cad58bb8efa49adb64edffcbb669821c928e verified against actual GitHub digest; receipt SHA b9922236bb18fde861073d67455fb0b3ed7986b2164f5b1e8b643e4b5c70472e. Original lock SHA aeb71cf9a224e27cbeefed5c1c8782996916a4b5c858f0b925011596fcf95187 and new lock SHA 022d1d465766132263c6bbe54d7b9f107d2c9539109c4607e73964ac08874335. Candidate Cargo.lock is byte-for-byte original Cargo-generated ZIP member, no manual alteration.

Independent full parsed lock diff 852→854 packages, 10 prior identities removed, 12 new added, zero common package metadata/checksum/identity modifications and no workspace identity change. DOM closure and shared boundary review no unrelated changes. Actual selected Windows normal 419→418 and normal+build 444→441; mac 0.1.1 and futf 0.1.5 absent in both selected graphs. No outside-closure selected node change. This is selected graph evidence, not complete final linked BOM or target edge proof.

Added actual registry source archives:
- html5ever 0.38.0, markup5ever 0.38.0, markup5ever_rcdom 0.38.0+unofficial, xml5ever 0.38.0, tendril 0.5.1
- phf / phf_codegen / phf_generator / phf_shared 0.13.1
- string_cache 0.9.0, string_cache_codegen 0.6.1, web_atoms 0.2.6

Actual 12 selected archive checksums and 20 original root notice candidates present (five DOM×2, phf family×1, string_cache pair×2, web_atoms×2). This removes one previously blocked archive from the selected dependency graph but does not certify source obligations or legal/license approval. Existing fourteen candidate notices and all embedded/generated/native/linked data require separate review. Other lock candidate PR57 remains separate, not bundled.

Rust parser compilation and old/new TextView/RichEditor regression NOT_RUN; actual Windows linked product/native runtime/ABI proof and functional acceptance NOT_RUN. Preserve existing features/parser behavior, no broad dependency update. No packaging, release, merge, or consumer/default switch.
