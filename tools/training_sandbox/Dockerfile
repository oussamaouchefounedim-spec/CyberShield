FROM python:3.12-slim-bookworm@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7 AS dependencies

ARG TRAINING_ENVIRONMENT
ARG TRAINING_LOCK

LABEL org.opencontainers.image.title="CyberShield isolated training worker" \
      org.cybershield.training-environment="${TRAINING_ENVIRONMENT}" \
      org.cybershield.python-base="python:3.12-slim-bookworm@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7"

RUN python -m venv /opt/venv
COPY ${TRAINING_LOCK} /tmp/training.lock
RUN /opt/venv/bin/python -m pip install \
      --disable-pip-version-check \
      --no-input \
      --no-cache-dir \
      --only-binary=:all: \
      --require-hashes \
      --index-url https://pypi.org/simple \
      -r /tmp/training.lock \
    && /opt/venv/bin/python -m pip check

FROM python:3.12-slim-bookworm@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7 AS worker

ARG TRAINING_ENVIRONMENT
LABEL org.opencontainers.image.title="CyberShield isolated training worker" \
      org.cybershield.training-environment="${TRAINING_ENVIRONMENT}" \
      org.cybershield.python-base="python:3.12-slim-bookworm@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7"

COPY --from=dependencies /opt/venv /opt/venv
COPY worker.py /opt/cybershield/worker.py
RUN apt-get update \
    && apt-get install --yes --no-install-recommends libgomp1=12.2.0-14+deb12u1 \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" \
    PYTHONNOUSERSITE=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

USER 65532:65532
WORKDIR /workspace/project
ENTRYPOINT ["/opt/venv/bin/python", "-I", "/opt/cybershield/worker.py"]
