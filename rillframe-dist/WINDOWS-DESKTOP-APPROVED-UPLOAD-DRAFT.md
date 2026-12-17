# Inactive Windows exact-artifact attestation/upload proposal

The YAML is an inert template in this directory. GitHub does not execute
it. This proposal creates no policy, materials directory, protected
environment, upload credential, tag, or release.

1. Independently review and freeze the exact source, lock, native byte
   disclosure check, notices and BOM. Register the immutable policy and
   notice closure only after real review; never invent a policy to test CI.
2. An authorized owner must independently verify the existing narrow
   windows-desktop-artifact-approval environment: independent reviewers,
   main only, self-review forbidden, administrator bypass disabled. The
   read preflight verifies the first three visible controls before GitHub
   schedules the protected job, then rechecks them after approval and
   before egress. Nothing changes settings or certifies hidden admin
   controls. If read/protected configuration is unavailable, no write.
3. Manually dispatch one approved main recipe with three SHA-256 pins:
   exact reviewed policy, exact known clean DLL, and canonical approval()
   commitment (recipe, engine source/tree/lock, environment, workflow,
   repo and sole artifact name). This is egress authorization only,
   never a Release/tag. Fresh run/attempt is bound by the exact receipt
   and official GitHub certificate. Verify same-recipe history and
   refuse replays or any previous partial egress.
4. Build and verify in a single protected job without any intermediate
   upload. Reject previously approved DLL hash drift, verify matching
   external/internal BOM, static notice closure, PE and no private paths.
   Validate only the four exact output files. Emit the ZIP and receipt
   hashes as the two official SLSA attestation subjects; recheck those
   same two digests after attestation. Upload only those four files.
   Prior partial failure requires investigation, not automatic retry.
5. The separate promoter may later review precise artifact, official
   producer provenance, exact ZIP/receipt digests and tag/draft
   collision proof before separately authorized publication. Stage alone
   does not allow app dependency update. No PAT or settings workaround.

Observe the approved DLL SHA from a clean hosted dry run using the
normalized path recipe first. Reproducibility is a release requirement,
not an assumption. The ZIP embeds actual run identity; human approval
of an official Release targets the exact later approved producer run
and ZIP digest verified by the separate promoter.

Local: python -B rillframe-dist/test-windows-desktop-upload-scope.py checks
scope/replay, environment and exact files using a nonfunctional synthetic
fixture and no GitHub writes. Actual protected upload operation remains
unverified and inactive.
