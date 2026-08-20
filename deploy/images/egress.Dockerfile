# ILIP egress gateway (EGW-1).
#
# A separate image from the API by requirement rather than by preference. The
# gateway sits on the detonation network; the API sits on the control network;
# and SPEC.md §3.2 makes the absence of a path between those two the platform's
# central structural claim. One image on both networks would be that path.
#
# Same supply-chain rules as api.Dockerfile: hash-pinned dependencies only, no
# build toolchain in the runtime layer, non-root at runtime.
#
# KNOWN GAP (M1, unchanged): base images are pinned to exact version tags, not
# digests. `make pin-images` resolves them on a host with registry access.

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

# iptables writes the kernel-level half of SR-EGW-02; util-linux provides
# setpriv, which is how the process drops root immediately afterwards. Nothing
# else is added: this container talks to attacker-controlled servers, and every
# binary in it is a binary available to whatever gets in.
RUN apt-get update \
 && apt-get install --no-install-recommends -y iptables util-linux \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 ilip \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin ilip

COPY --from=builder --chown=root:root /opt/venv /opt/venv

# --chmod is explicit rather than inherited: COPY otherwise preserves the mode
# from the build context, and a checkout whose umask produced 0660 yields a
# script the entrypoint cannot execute. Root-owned and not writable by the
# runtime user — SR-EGW-09 requires the policy configuration to be read-only at
# runtime, and these scripts are part of it.
COPY --chown=root:root --chmod=0555 \
     deploy/images/egress-firewall.sh /usr/local/bin/egress-firewall.sh
COPY --chown=root:root --chmod=0555 \
     deploy/images/egress-entrypoint.sh /usr/local/bin/egress-entrypoint.sh

WORKDIR /srv

EXPOSE 8888

# The entrypoint runs as root for exactly as long as it takes to write the
# rules, then execs the gateway as 10001 with no way back.
ENTRYPOINT ["/usr/local/bin/egress-entrypoint.sh"]
CMD ["python", "-m", "ilip.egress"]
