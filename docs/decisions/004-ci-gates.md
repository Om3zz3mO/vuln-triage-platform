# 004: CI gates

Status: accepted. Enforced for lint since 2026-12-21 and for scans since 2026-12-22.

## Decision

Lint, image, configuration and secret checks run on every push to main and every pull request. The Images workflow also runs weekly. `ENFORCE: "true"` in `lint.yml` and `images.yml` makes findings fail the build. Checks were report-only first, so the first findings could be read before anything could block work.

| Check | Fails on |
|---|---|
| golangci-lint, ruff | any finding |
| Trivy image scan | HIGH or CRITICAL with a fix available |
| Trivy configuration scan | HIGH or CRITICAL |
| Trivy secret scan | any finding |
| Checkov (Dockerfiles) | any failed check not skipped below |

## Baseline at enforcement

The triage-api image had 0 findings. The scorer image had 223, counted per package (HIGH 51, MEDIUM 82, LOW 70, UNKNOWN 20, no CRITICAL). None of the HIGH findings had a fix available. Checkov passed 97 checks with none failed.

## Skips

- Checkov `CKV_DOCKER_2` (HEALTHCHECK): distroless images have no curl or shell; Kubernetes probes are used (decision 003).
- golangci-lint: unchecked errors from `Close()` and `fmt.Fprint*` (`std-error-handling` preset).
- gosec G304 in `services/ingestor/main.go`: suppressed inline; the path is the operator's own command-line argument.
- ruff: the rule set is in `ruff.toml`; E402 is ignored under `ml/` because scripts import after path setup.

## Consequences

- A new fixable finding can appear without any commit, so the weekly run can go red for reasons we cannot fix at once (for example, a Debian fix that the upstream base image does not include yet).
- There is no accepted-risk file yet. When a finding has to be accepted, it gets a reason and an expiry date in a reviewed ignore file.
- golangci-lint and ruff are pinned. Checkov is not, and actions and base images are not pinned by digest (backlog).