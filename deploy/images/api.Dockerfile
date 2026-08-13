# ILIP Control API image.
#
# Supply chain (SR-SC-01..03):
#   * dependencies installed only from the hash-pinned lockfile, with
#     --require-hashes, so a compromised index cannot substitute a package;
#   * no build toolchain in the runtime layer;
#   * runs as a non-root user with no writable application directory.
#
# KNOWN GAP (M1): base images are pinned to exact version tags, not digests.
# SR-SC-02 requires digests. Tags are mutable, so this is a real, if narrow,
# gap. Run `make pin-images` on a host with registry access to resolve every tag
# to a digest and rewrite this file; `make check-images` then enforces it.

FROM python:3.12.7-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

COPY requirements/base.txt ./requirements/base.txt

# --require-hashes makes pip refuse anything whose artifact hash is not listed.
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

# Fixed high UID/GID: stable across rebuilds and outside any host user range.
RUN groupadd --gid 10001 ilip \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin ilip

COPY --from=builder --chown=root:root /opt/venv /opt/venv

# A valid dictConfig that installs nothing. See the CMD comment below.
#
# The directory is created explicitly because COPY applies --chmod to the
# directories it creates as well as to the file, and 0444 on a directory omits
# the traverse bit — which presents as the file not existing rather than as a
# permission error, since the path cannot be walked.
RUN mkdir -p /etc/ilip && chmod 0555 /etc/ilip

# --chmod is explicit rather than inherited: COPY otherwise preserves the mode
# from the build context, and a checkout whose umask produced 0660 yields a file
# the unprivileged runtime user cannot read. Root-owned and world-readable is
# right here — it is configuration, it is not secret, and nothing in the
# container should be able to rewrite it.
COPY --chown=root:root --chmod=0444 \
     deploy/images/uvicorn-logging.json /etc/ilip/uvicorn-logging.json

USER 10001:10001
WORKDIR /srv

EXPOSE 8000

# --factory: create_app() reads settings and installs the logging pipeline
# before the first request is served.
# --proxy-headers is deliberately NOT set: nothing terminates TLS in front of
# this yet, so trusting X-Forwarded-* would let a caller forge its own source IP
# in the audit trail. It is enabled with the real ingress in M14.
#
# --log-config points at a dictConfig that declares no handlers, so uvicorn does
# not install its own. Everything is then routed by `_route_stdlib_logging` in
# ilip.core.logging, which puts uvicorn's loggers through the same scrubber as
# ours — without that, a DSN in an asyncpg connection error would reach the log
# stream unredacted (SR-OBS-05).
#
# This was `/dev/null` and the container did not start: uvicorn dispatches on the
# file extension and hands the path to `logging.config.fileConfig`, which rejects
# an empty file with `RuntimeError: /dev/null is an empty file`. An empty file is
# not the same thing as an empty configuration, which is what was wanted.
CMD ["uvicorn", "ilip.api.app:create_app", \
     "--factory", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--no-server-header", \
     "--log-config", "/etc/ilip/uvicorn-logging.json"]
