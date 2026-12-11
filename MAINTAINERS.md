# Maintainers

mal-check is maintained by the Omni Line team.

## Current maintainers

| Name | GitHub | Role |
| --- | --- | --- |
| Omni Line | [@omni-line](https://github.com/omni-line) | Project owner |
| Jessé Cruz | [@ojessecruz](https://github.com/ojessecruz) | Maintainer |

## Responsibilities

- Review and merge pull requests
- Triage issues and security reports
- Review and merge the weekly `data:` snapshot PRs. Merging one releases the next patch version on its own (see Data refresh)
- Cut SemVer releases via tagged GitHub Releases (GoReleaser)
- Keep CI green and dependency surface minimal

## Data refresh

`.github/workflows/update-data.yml` rebuilds `pkg/maldb/` from
[ossf/malicious-packages](https://github.com/ossf/malicious-packages) every Monday and
opens a PR when the snapshot changed. The workflow runs the test suite against the new
snapshot before opening it, but PRs opened with `GITHUB_TOKEN` do not trigger the `ci`
workflow: close and reopen the PR (or push an empty commit) to run CI before merging.
Manual refresh: `make data`.

Merging a snapshot PR starts `.github/workflows/release-data.yml`. When the snapshot is
the only shipped change since the last tag, it tags the next patch version (`v0.2.0` →
`v0.2.1`) and runs the release workflow. Workflows and Markdown don't count as shipped
changes. If code changed too, the job stops with a warning: write the changelog and
release by hand. `workflow_dispatch` reruns it.

## Review expectations

- Aim to respond to PRs within **5 business days**
- At least one maintainer approval is required before merge to `main`
- Release tags (`vX.Y.Z`) may only be created by maintainers, except the data-only patch tags `release-data.yml` creates

## Becoming a maintainer

Active, trusted contributors may be invited by existing maintainers. Ask in a
GitHub Discussion or by emailing the maintainers listed above via the org.
