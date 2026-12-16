# Versioned NSH package promotion (0.9.0)

First complete the standalone builder on the services branch. Review its
hosted run ID, attempt, recipe commit, independent NSH source commit and Git
tree. The promoter verifies these inputs, payload digests, runtime ABI and
the Ubuntu CLI smoke before touching any release. Existing Releases are
not overwritten; a conflicting draft/tag fails rather than being replaced.

Use the manual workflow with publish disabled first. Once reviewed, dispatch
again with publish
enabled on the protected main ref. The read-only verification job always runs; only the subsequent
publish job receives contents:write. No pushes or tags trigger publishing.

Enable the manual workflow by landing this isolated promotion change on main.
The standalone producer remains independently verified on its services
branch; main is only the promotion entrypoint. Do not overwrite versioned
GitHub Releases. For local read-only verification use promote.py with all
required inputs and --archive-dir if verified copies exist.