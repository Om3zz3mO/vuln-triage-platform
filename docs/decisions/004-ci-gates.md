# 004: CI gates

Status: accepted (first stage).

## Decision

Every check (golangci-lint, ruff, Trivy on images and configuration, Trivy secret scan, Checkov on the Dockerfiles) runs on every push, pull request and a weekly schedule, and uploads its reports. The environment variable `ENFORCE` at the top of `lint.yml` and `images.yml` decides whether findings fail the build. It starts as `"false"`.

The first run is report-only so the first findings can be read and triaged before any check can block work. Enforcement follows in a later commit with this gate:

- Image vulnerabilities: fail on CRITICAL and HIGH that have a fix available (`ignore-unfixed`). Unfixable findings are tracked, not blocking.
- Misconfigurations and secrets: fail on any finding not in a documented skip list. Each skip names its reason.
- Accepted risks live in one reviewed list with a reason and an expiry date.
Lint (golangci-lint and ruff, both version-pinned) has been enforced since 2026-12-21. Image, configuration and secret scans are still report-only.

## Why not enforce from the start

A permanently red pipeline caused by an unpatched base image trains people to ignore it. Why not stay report-only: a check that cannot fail is not a control.

## Skips

- Checkov `CKV_DOCKER_2` (HEALTHCHECK): distroless images have no curl or shell; Kubernetes probes are used (decision 003).
- golangci-lint errcheck: unchecked errors from `Close()` and from `fmt.Fprint*` to a writer are excluded with the `std-error-handling` preset. Nothing useful can be done when closing a response body or writing to a terminal fails.
- ruff: the rule set is committed in `ruff.toml`, so CI and a local run agree. E402 is ignored under `ml/` because the scripts import after path setup and `matplotlib.use("Agg")`.
- gosec G304 in `services/ingestor/main.go` (`os.Open(path)`): suppressed inline with a reason. The path is the operator's own command-line argument, and reading that file is the command's purpose.

## Consequences

- While `ENFORCE` is false, a green pipeline says the checks ran, not that they found nothing.
- Tools are unpinned in this stage (ruff, checkov, golangci-lint); pinning is in the backlog.