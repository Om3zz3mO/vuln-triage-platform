# Builds one Go service: docker build --build-arg GO_VERSION=<from go.mod> --build-arg SERVICE=triage-api -f deploy/docker/go.Dockerfile .
ARG GO_VERSION
FROM golang:${GO_VERSION} AS build
ARG SERVICE
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY services ./services
RUN go build -trimpath -ldflags="-s -w" -o /out/app ./services/${SERVICE} \
 && mkdir /data

# hadolint ignore=DL3057
FROM gcr.io/distroless/static-debian13:nonroot
LABEL org.opencontainers.image.source="https://github.com/Om3zz3mO/vuln-triage-platform"
COPY --from=build /out/app /app
COPY --from=build --chown=65532:65532 /data /data
# Inside a container the service must listen on all interfaces. Exposure is controlled by the platform.
ENV ADDR=0.0.0.0:8080 DB_PATH=/data/triage.db
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/app"]