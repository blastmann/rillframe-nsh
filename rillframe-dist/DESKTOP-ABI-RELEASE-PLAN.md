# Split plan: independent desktop NSH candidate, then production adoption

1. Prepare the source review independently of the package workflow. The Windows
   source starts at the reviewed clean public engine source, contains only the
   cross-platform C desktop table, Win32 adapter and opt-in D3D11 extension
   tables, and includes only synthetic tests. The Linux source is a peer GTK
   adapter based on its own reviewed clean provenance. Both use the exact
   common header bytes and query/result/ownership contract. Windows-specific
   borrowed texture and counted-device headers are a separate optional family;
   do not put Win32 fields in the common table. No private app package,
   credentials, app-code adapters, actual media or navigation logic as inputs.
2. Prepare a separate recipe PR on the public packaging branch. Pin exact source
   revision/tree, lock, Rust version, target, enabled features, both shared and
   platform header hashes, and the trusted synthetic fixture compiler. Manual,
   read-only Actions produce candidate artifacts and prove ABI negotiation,
   packaged bytecode roundtrip, lifecycle/retirement, and the real native hidden
   D3D11 regression before upload. Compare the separate GTK test matrix where
   supported. Each archive may contain only its declared engine binary, Apache
   notice and public headers, plus provenance. Keep `publishEligible: false`;
   candidate builds are not releases. Package receipt is exact GitHub run,
   attempt, recipe/source, asset digests, origin/event and runner environment.
3. A separate production promotion review can then make a pinned, stable
   independent release: freeze common and extension names and feature matrix;
   reconcile Linux stricter bytecode path requirements vs Windows policy;
   document borrowed/owned device semantics, caller authentication and stage
   permissions for the whole view lifetime. Verify complete member and header
   closure, compatibility and refused stale/forged device retirement with the
   exact produced binaries. Audit host compatibility, third-party licensing
   and runtime dependencies; package any required notices, distinguish engine
   startup from full product behavior. Prove no-change dry run on the exact
   hosted artifacts and obtain separate approval before tag/Release. Do not
   rewrite a candidate manifest to manufacture production eligibility.
4. Integrate released assets privately in a separate app PR with pinned hashes
   and compatible prior-state behavior. The app owns real MPV, platform media
   controls, accounts, persistence and call routing. Verify actual app build,
   UI and player paths, owner-thread cleanup, device reset/loss, and rollback
   before replacing defaults. Hardware parity and full app integration are not
   prerequisites for the read-only engine **candidate**; neither synthetic
   draw tests nor successful candidate packing establish those later gates.
