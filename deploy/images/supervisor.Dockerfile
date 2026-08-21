# ILIP detonation supervisor (SUP-1) — the courier.
#
# Holds what the sandbox must not: queue credentials, artifact-store
# credentials, DB write access. SPEC.md §6.4 calls it "the highest-value target
# after the sandbox", which is why the interesting content of this file is what
# it does *not* install.
#
# SR-SUP-10 asks for a minimal dependency inventory: no HTML parser, no image
# decoder, no JS engine. `tests/security/test_sr_sup_09_10_deserialisation.py`
# enforces that at the source level; this file is the other half — the image
# gets the control plane's hash-pinned requirements and the Docker CLI, and
# nothing else.
#
# **The Docker CLI and socket are the deliberate cost of Stage 1.** SR-DET-11
# forbids the socket in the *detonation* container, and it is absent there. The
# supervisor needs it because in Compose there is no other way to launch a
# sibling container; in Stage 2 it becomes a Kubernetes API client with a
# namespaced role instead. The socket is root-equivalent on the host, so the
# supervisor is a control-plane component holding a host-level credential —
# stated plainly in MILESTONES.md as a known limitation rather than left for a
# reader to discover in a Compose file.
#
# KNOWN GAP (M1, unchanged): base images are pinned to exact version tags, not
# digests. See SR-SC-02.

FROM python:3.12.7-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

COPY requirements/base.txt ./requirements/base.txt
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements/base.txt

COPY pyproject.toml ./
COPY src ./src
RUN /opt/venv/bin/pip install --no-cache-dir --no-deps .


FROM python:3.12.7-slim-bookworm AS runtime

ARG ILIP_BUILD_SHA=unknown
ARG ILIP_BUILD_TIME=unknown

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ILIP_BUILD_SHA=${ILIP_BUILD_SHA} \
    ILIP_BUILD_TIME=${ILIP_BUILD_TIME}

# The Docker CLI only — not the daemon, not compose, not buildx. The CLI is
# invoked with a fixed argv that no result content ever reaches; see
# `ilip.supervisor.runner.DockerCliRunner` for why the CLI rather than the SDK
# (the SDK would bring a requests/urllib3 stack into the component that must
# never be talked into making an HTTP request).
RUN apt-get update \
 && apt-get install --no-install-recommends -y docker.io \
 && rm -rf /var/lib/apt/lists/*

COPY --from=builder --chown=root:root /opt/venv /opt/venv

WORKDIR /srv

# Runs as root, and this is the one place in the platform where that is the
# honest answer rather than a shortcut. The supervisor must talk to the Docker
# socket, which is root-owned; it must chown per-job directories to the sandbox
# uid so the bind mount is writable by uid 10001; and it holds the credentials
# that make it a control-plane component already. Dropping to a non-root user
# that is then added to the `docker` group is the same privilege wearing a
# different name — group `docker` is root-equivalent — and would trade a clear
# statement for a misleading one.
CMD ["python", "-m", "ilip.supervisor"]
