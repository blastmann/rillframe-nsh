# Review-only Windows Cargo notice metadata CI template

The current stable producer already makes cargo-review.json inside its
isolated build work directory. It deliberately uploads nothing when the
review policy is absent. Do not change that producer or its approved-upload
gate. The existing local reviewer can stage 837 candidate notice texts and
seven supplemental declaration/derivative texts separately; those raw
texts are not this inventory and retain their own review requirements.

The new inactive template runs the exact existing locked, target-filtered
Cargo metadata warm-up and offline graph/archive scanner without compiling
the engine or running a fixture. It records the exact source a8ebc845,
tree and Cargo.lock pin, 418 normal and 25 additional build-edge packages.
The projection refuses incomplete source/archive identity but preserves
explicit missing notice evidence instead of treating it as approval.
The only allowed artifact is a bounded JSON projection of package-relative
paths, digests, license declarations, scope and status; no binary, raw
notice text, Cargo cache, raw metadata paths, private/link-map material,
release receipt or attestation is included. The original audit digest is
observational; this is not a full provenance statement. It intentionally
does not fetch the separate upstream text and declaration corpus, so review
still needs the existing exact reference and native-evidence machinery.

The template is inactive (.yml.in), guarded by a single public proof branch,
first push attempt, read-only repository permission and hosted Windows
runner. Offline projection fixtures execute before any Cargo metadata query.
After separate authorization and review, it could be activated only
on that proof branch. It does not activate the protected release workflow,
create a policy, bypass approval, publish a release or authorize app adoption.
Review of native/linked actual dependencies, notice obligations and official
policy/approval remain mandatory. The source audit must be refreshed if the
producer source/target/feature/lock changes.

Offline synthetic regression: python -B rillframe-dist/test-project-windows-desktop-notice-inventory.py.
No actual hosted run or target build has been performed for this template.
