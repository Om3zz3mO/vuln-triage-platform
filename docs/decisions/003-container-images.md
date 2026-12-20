# 003: Container images

Status: accepted.

## Decision

- Go services (triage-api, ingestor, reviewer) are built as static binaries in a multi-stage build and run in `gcr.io/distroless/static-debian13:nonroot` as uid 65532, with no shell or package manager.
- The scorer runs on `python:3.12-slim` with its dependencies in a virtualenv, as uid 65532. Distroless Python was not used because scikit-learn depends on native libraries.
- No image contains the model, third-party data, or credentials. The scorer loads the model from `SCORER_MODEL_PATH` (a mounted volume) and reports not-ready (503 on `/readyz`) until it is loaded.
- No `HEALTHCHECK`: distroless has no curl. Kubernetes probes on `/healthz` and `/readyz` are used instead.
- triage-api stores its SQLite file in `/data`. A read-only root filesystem requires a volume there.

## Consequences

- Base images are pinned by tag, not digest (backlog).
- triage-api listens on all interfaces inside the container and has no authentication yet. It must not be exposed beyond the cluster until that is added.
- The scorer image installs the full `requirements.txt`, which includes test libraries (backlog: a runtime-only list).
- CI builds every image and smoke-tests the two that run as services. Scanning with Trivy and Checkov is the next step.