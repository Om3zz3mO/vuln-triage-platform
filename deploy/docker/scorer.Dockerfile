FROM python:3.12-slim AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY services/scorer/requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# hadolint ignore=DL3057
FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/Om3zz3mO/vuln-triage-platform"
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    SCORER_MODEL_PATH=/models/scorer.joblib
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY services/scorer/app.py services/scorer/features.py ./
# The model is mounted at /models at run time, never baked into the image.
USER 65532:65532
EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]