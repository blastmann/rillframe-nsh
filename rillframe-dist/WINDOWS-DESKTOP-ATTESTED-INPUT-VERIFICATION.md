# Read-only desktop ABI input verification (not a release workflow)

This is the consumer-side check for the existing *inactive* approved-upload
template. The active Windows desktop job still produces only a verification
log. The earlier successful dry run (49846876301) has no reviewed policy,
approved protected upload, binary artifact or attestation. Do not publish
or relabel that run. The generic ABI candidate remains nonpublishable.

After actual independent notice/BOM review, protected environment approval,
and an authorized exact producer run upload of its four files, the maintainer
or future read-only CI gate can supply the **original Actions transport ZIP**
obtained from the exact artifact, not an independently re-zipped directory.
Use exact authorized source/recipe/run/asset/approval pins (not latest):

```
python -B rillframe-dist/verify-windows-desktop-attested-input.py \
  --gh-executable ABSOLUTE_TRUSTED_GH_EXE --gh-sha256 REVIEWED_OFFICIAL_GH_SHA256 \
  --artifact-file EXACT_ACTIONS_TRANSPORT.zip --artifact-id ID --run RUN \
  --recipe FULL_COMMIT --policy-sha REVIEWED_POLICY_SHA256 \
  --dll-sha REVIEWED_DLL_SHA256 --approval-sha REVIEWED_EGRESS_COMMITMENT
```

The validator performs GET-only GitHub metadata queries and calls the trusted
GitHub CLI's actual `gh attestation verify` separately for the exact engine ZIP
and authenticated receipt. It enforces the exact workflow certificate SAN,
signer and source recipe SHA, main ref, hosted runner, source repository id,
workflow_dispatch run invocation/attempt, verified timestamps and two exact
subject/name/digest pairs. It rejects absent/unverified attestation, not
accepting caller JSON, an alternate bundle or trust root. The exact active
workflow file must byte-match the currently reviewed inactive template when
activated; changing the workflow needs another review/pin. Current visible
protected-environment branch/reviewer controls, separate historical independent
approval and successful protected job steps are required. No claim about
administrator bypass or hidden settings is made.

The exact hosted artifact id/name/size/transport digest, Git tree, committed
review policy and 443-entry audited BOM/notice closure, archive/receipt,
outer+inner exact members, ABI 1 feature set and reviewed DLL hash are
checked. The preexisting exact-byte and PE/path-disclosure verifier is reused
on a bounded isolated four-file scratch copy. No arbitrary paths are extracted
and no executable runs. The JSON outcome always leaves publishEligible,
releaseAuthorized, appAdoptionAuthorized and nativeProductAcceptance false:
an independent promotion decision and actual private application integration
remain separate. A verified input is not a stable Release.

The read-only executable path currently supports Windows only. Supply the
explicit absolute installed gh.exe path and independently operator-reviewed
official executable SHA-256, on a trusted fixed local drive with no short
aliases, links or junctions. The install directory and its neighboring DLLs,
Windows OS and local operator account remain trusted; this is not a sandbox
against a malicious administrator or a deliberately operator-pinned fake CLI.
The verifier holds each path ancestor and the ordinary single-link executable
against writes/deletes, and verifies the exact executable's bounded SHA and
file identity before and after each invocation. No PATH or calling-directory
lookup occurs. It uses the OS system directory as working directory, a fresh
temporary gh config and only the explicitly supplied read-only GH_TOKEN (or
GITHUB_TOKEN), not inherited PATH, GH_HOST, proxy/debug, other credentials or
Git configuration. Obtain the token through the authorized operator channel;
never provide it as a command-line argument. Tests never run a synthetic exe.
Authenticated GET access and official attestation service are required; no
upload, tag, release creation,
policy generation, settings edit, or workflow activation is implemented.
Failure is fail-closed, with no fallback or automatic retry. Tests use clearly
non-executable synthetic bytes and mocked GitHub/attestation results only:
`python -B rillframe-dist/test-verify-windows-desktop-attested-input.py`.
