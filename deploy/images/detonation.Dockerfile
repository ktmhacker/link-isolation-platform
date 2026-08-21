# ILIP detonation sandbox (DET-1) — the assume-breach container.
#
# Everything about this image is chosen on the assumption that whatever runs in
# it will be compromised on its first page load. What follows from that is not
# "add more hardening" — the hardening is on the *launch*, in
# `ilip.supervisor.runner.SandboxSpec` — but "put less in the image": every
# binary here is a binary available to whatever gets in.
#
# The Playwright base image is used rather than installing Chromium ourselves.
# It is the vendor's own build with the browser and its system libraries at
# matched versions, which is the difference between a browser that is patched
# when Playwright says it is and one that is patched when we remember. The pip
# package version must match the image tag or Playwright refuses to start.
#
# KNOWN GAP (M1, unchanged): base images are pinned to exact version tags, not
# digests. `make pin-images` resolves them on a host with registry access. This
# one matters more than most — it is a 3.5 GB image from a third-party registry
# running attacker-controlled content — and it is the same open SR-SC-02.

FROM mcr.microsoft.com/playwright/python:v1.62.0-noble AS runtime

ARG ILIP_BUILD_SHA=unknown
ARG ILIP_BUILD_TIME=unknown

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ILIP_BUILD_SHA=${ILIP_BUILD_SHA} \
    ILIP_BUILD_TIME=${ILIP_BUILD_TIME} \
    # Playwright's browsers live here in the base image. Stated explicitly so a
    # base-image change that moves them fails loudly at launch rather than
    # silently downloading a fresh copy at run time — which, on a network with
    # no default route, would hang instead.
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# The agent's own dependency, and only it. `--no-deps` on the ILIP install keeps
# the API's stack — FastAPI, SQLAlchemy, asyncpg, redis — out of the container
# that must not be able to talk to any of those things even if it wanted to.
#
# Not hash-pinned like requirements/base.txt, and that is a real inconsistency
# with SR-SC-01 rather than an oversight: the pinned set is the *control plane's*
# and Playwright is deliberately absent from it. The version is exact and must
# match the base image tag above. Closing this properly means a second
# hash-pinned requirements file for the sandbox; it is recorded as a known gap.
RUN python -m pip install --no-cache-dir --disable-pip-version-check \
        "playwright==1.62.0"

WORKDIR /srv
COPY pyproject.toml ./
COPY src ./src
RUN python -m pip install --no-cache-dir --disable-pip-version-check --no-deps . \
 && rm -rf /srv/src /srv/pyproject.toml

# uid 10001 to match `SandboxSpec.user`. Created here so the image has a real
# passwd entry for it: Chromium reads the current user's home directory at
# startup and a uid with no entry produces a confusing failure rather than a
# clear one. The launch flags are what actually enforce non-root — an image
# USER directive is overridden by `docker run --user` and is not the control.
RUN groupadd --gid 10001 ilip \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin ilip

USER 10001:10001

# No ENTRYPOINT script. The gateway needs one because it writes firewall rules
# as root and then drops privilege; this container is never root and has nothing
# privileged to do, so there is nothing for an entrypoint to arrange.
CMD ["python", "-m", "ilip.detonation"]
