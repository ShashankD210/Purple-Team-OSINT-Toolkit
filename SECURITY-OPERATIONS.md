# Repository security operations

The repository workflows now provide:

- Python dependency vulnerability auditing with a pinned `pip-audit` release.
- Gitleaks scanning of the full Git history on pull requests, pushes to protected development branches, and weekly.
- GitHub-managed CodeQL default setup for Python. The repository intentionally does not define a competing advanced CodeQL workflow; enabling both configurations causes SARIF upload failures.
- A disposable-runner integration test that applies, inspects, and removes the Docker `DOCKER-USER` egress policy.
- Python 3.11–3.13 offline test coverage and a restricted Docker image build.

## One-time GitHub settings (maintainer action)

The connected repository integration can read GitHub settings but cannot change repository administration settings. A maintainer with repository administration access should review these settings in **Settings → Code security and analysis**:

1. Enable secret scanning, if available for the repository's plan.
2. Enable secret scanning push protection.
3. Enable Dependabot alerts and the dependency graph.
4. Enable private vulnerability reporting.

Then review **Settings → Rules → Rulesets** for `main`:

1. Require pull requests before merging, with at least one approval where practical.
2. Require successful checks: `Offline tests`, `CodeQL / Analyze Python` (verify the exact GitHub-managed check name), `Python dependency vulnerability audit`, `Scan repository history for secrets`, and `firewall-policy`.
3. Require the branch to be up to date before merging.
4. Require conversation resolution and prevent force pushes/deletions.
5. Consider requiring signed commits if the team's signing workflow is established.
6. Avoid allowing bypass actors unless there is a documented break-glass process.

Do not make a required check name mandatory until it has reported successfully at least once on the target branch; GitHub may otherwise leave the branch permanently blocked. Review existing rulesets for overlapping or contradictory requirements.

## Operational notes

- The egress integration job modifies firewall rules only on its disposable GitHub-hosted runner and removes them in an exit trap. It does not touch a developer workstation or assessment host.
- Gitleaks may flag historical test fixtures or examples. Review findings carefully; do not simply whitelist real credentials. Rotate any credential that was ever committed, even if it has since been removed.
- Dependency audit failures should be triaged by checking whether the vulnerable package is reachable and whether a patched compatible release is available. Do not suppress advisories without a documented reason.
- Review Dependabot PRs and update action pins deliberately; immutable pins reduce mutable-tag risk but still need periodic updates.
- Generated reconnaissance reports and Python bytecode caches must remain untracked; use the existing `.gitignore` rules.
