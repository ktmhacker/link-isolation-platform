# Test-only fixture services: `fixture-site` and `echo-server` (SPEC.md §12.1).
#
# One image, two entry points. They exist so the SSRF, redirect, decompression
# and fingerprint tests never depend on a live site — a test whose fixture is
# somebody else's server is a test that fails on their maintenance window and
# passes when they quietly change behaviour.
#
# Neither service is ever part of a real deployment. Both live on the `egress`
# network only, exactly like any other host on the internet as far as the
# gateway is concerned, and neither can reach the control plane.
#
# No dependencies at all: the standard library, and none of the ILIP package. A
# target that imported the code under test could fail for reasons that have
# nothing to do with what is being tested.

FROM python:3.12.7-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10002 fixture \
 && useradd --uid 10002 --gid 10002 --no-create-home --shell /usr/sbin/nologin fixture

# --chmod is explicit: COPY otherwise preserves the host's mode, and a checkout
# whose umask produced 0660 gives a file the unprivileged runtime user cannot
# read. This is the same failure that stopped Postgres starting in M3.
COPY --chown=root:root --chmod=0555 deploy/fixtures/ /opt/fixtures/

USER 10002:10002
WORKDIR /opt/fixtures

EXPOSE 8080

CMD ["python", "fixture_site.py"]
