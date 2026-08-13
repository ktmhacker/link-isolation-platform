"""Durable device identity and enrollment — SR-ID-05, SR-ATTR-02.

SPEC.md §8.3: *machine identity is durable; the user↔machine mapping is the
changing part.* This module owns the durable half. The changing half — who was
logged on to which machine when — is :mod:`ilip.identity.device_sessions`.

**Hostname is not identity.** It is the single most tempting field to key on and
the single most wrong one: hostnames are renamed by helpdesks, recycled across
hardware refreshes, and duplicated between a VPN suffix and a bare form. A system
that identifies devices by hostname reports a rename as a new machine, which
breaks exactly the attribution question an incident needs answered — "has this
box done anything like this before?" So :class:`DeviceIdentifiers` carries the
hostname for display, and :func:`resolve_device` never consults it.

**Resolution is ordered, not best-effort.** enrollment ID → machine SID →
hardware UUID, first match wins (SR-ATTR-02). The order is by forgeability, not
convenience. The enrollment ID is issued by us at enrollment and is the only one
an attacker cannot pick; the machine SID is assigned by the OS at install and
survives a rename but not a re-image; the hardware UUID is read from firmware and
survives a re-image but is reported by the endpoint and can be spoofed by
anything running as SYSTEM. Consulting the weakest one first would mean a
spoofable value could shadow an authoritative one.

**Enrollment is the trust boundary (SR-ID-05).** A device may not enrol itself.
Enrollment consumes an admin-issued or MDM-derived credential, single-use and
expiring, and issues the device a client certificate whose fingerprint is what
the device authenticates with afterwards. TLS termination and the actual
certificate issuance are deployment concerns (M4); what lives here is the part
that has to be right regardless of where the handshake happens — which
fingerprints are bound to which device, and what makes one stop counting.
"""

from __future__ import annotations

import datetime as dt
import enum
import hashlib
import hmac
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Final

__all__ = [
    "MAX_ENROLLMENT_CREDENTIAL_LIFETIME",
    "Device",
    "DeviceAuthError",
    "DeviceIdentifiers",
    "DeviceStatus",
    "EnrollmentCredential",
    "EnrollmentCredentialKind",
    "EnrollmentError",
    "authenticate_by_fingerprint",
    "authenticate_device",
    "enroll_device",
    "issue_enrollment_credential",
    "resolve_device",
    "retire_device",
]

#: An enrollment credential is a bearer grant to become a trusted device. It is
#: deliberately short-lived: the window between an admin issuing one and a
#: technician using it is minutes, and anything longer is an unattended key to
#: the estate sitting in a ticket system.
MAX_ENROLLMENT_CREDENTIAL_LIFETIME: Final[dt.timedelta] = dt.timedelta(hours=24)

_CREDENTIAL_BYTES = 32


class DeviceStatus(enum.StrEnum):
    """Lifecycle. Only :attr:`enrolled` may authenticate."""

    enrolled = "enrolled"
    #: Temporarily refused — suspected compromise, or an investigation in flight.
    suspended = "suspended"
    #: Permanently refused. Retained rather than deleted: past events reference it.
    retired = "retired"


class EnrollmentCredentialKind(enum.StrEnum):
    """Where the authority to enrol came from (SR-ID-05).

    Both are administrative in origin. There is deliberately no self-service
    kind — "the device asked nicely" is not a credential.
    """

    admin_issued = "admin_issued"
    mdm_derived = "mdm_derived"


class EnrollmentError(Exception):
    """Enrollment was refused. The reason is for the audit log, not the client."""


class DeviceAuthError(Exception):
    """A device failed to authenticate.

    One exception for unknown, suspended, retired and wrong-fingerprint, for the
    same reason machine tokens have one: distinguishing them tells a caller
    whether a device was ever enrolled and whether it still is.
    """


@dataclass(frozen=True, slots=True)
class DeviceIdentifiers:
    """What an endpoint reports about itself.

    Every field here is *claimed* by the endpoint. None of it is trusted for
    authentication — that is the client certificate's job. These exist to
    correlate a claim to a device record that already exists.
    """

    #: Issued by us at enrollment, or derived from the MDM's own device object.
    enrollment_id: str | None = None
    #: Windows machine SID. Survives a rename; does not survive a re-image.
    machine_sid: str | None = None
    #: Firmware-reported. Survives a re-image; is trivially spoofed by SYSTEM.
    hardware_uuid: str | None = None
    serial: str | None = None
    asset_tag: str | None = None
    #: Display only. Never consulted by :func:`resolve_device` — see module docs.
    hostname: str | None = None
    os_build: str | None = None

    def resolution_keys(self) -> tuple[tuple[str, str], ...]:
        """The identity-bearing fields, strongest first (SR-ATTR-02).

        Returned as (field_name, value) pairs so the audit trail can record
        *which* identifier matched — "resolved by hardware UUID" and "resolved by
        enrollment ID" are very different levels of confidence in an incident.
        """
        ordered = (
            ("enrollment_id", self.enrollment_id),
            ("machine_sid", self.machine_sid),
            ("hardware_uuid", self.hardware_uuid),
        )
        return tuple((name, value) for name, value in ordered if value)


@dataclass(frozen=True, slots=True)
class Device:
    """The durable device record."""

    device_id: str
    tenant_id: str
    identifiers: DeviceIdentifiers
    #: SHA-256 of the DER-encoded client certificate issued at enrollment.
    pubkey_fingerprint: str
    enrolled_at: dt.datetime
    status: DeviceStatus = DeviceStatus.enrolled
    retired_at: dt.datetime | None = None

    @property
    def hostname(self) -> str | None:
        """Display name. Deliberately a separate accessor from identity."""
        return self.identifiers.hostname

    def rename(self, hostname: str) -> Device:
        """Record a new hostname. Identity is untouched, which is the point."""
        return replace(self, identifiers=replace(self.identifiers, hostname=hostname))

    @property
    def may_authenticate(self) -> bool:
        return self.status is DeviceStatus.enrolled


@dataclass(frozen=True, slots=True)
class EnrollmentCredential:
    """A single-use, expiring grant to enrol one device (SR-ID-05)."""

    credential_id: str
    kind: EnrollmentCredentialKind
    tenant_id: str
    issued_by: str
    issued_at: dt.datetime
    expires_at: dt.datetime
    #: Set when the credential is spent. Single-use is enforced by the caller
    #: persisting this; the value is here so "when was it used" is answerable.
    consumed_at: dt.datetime | None = None
    #: Hash of the one-time secret. Storing the secret itself would make this
    #: table a set of live grants to enrol devices into the estate.
    secret_hash: str = field(default="", repr=False)

    @property
    def is_consumed(self) -> bool:
        return self.consumed_at is not None

    def is_expired(self, *, now: dt.datetime) -> bool:
        return now >= self.expires_at


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def issue_enrollment_credential(
    *,
    kind: EnrollmentCredentialKind,
    tenant_id: str,
    issued_by: str,
    now: dt.datetime,
    lifetime: dt.timedelta = dt.timedelta(hours=1),
    credential_id: str | None = None,
) -> tuple[str, EnrollmentCredential]:
    """Mint an enrollment credential. Returns (secret to hand out, record).

    The secret is returned once. What is stored is a hash, so a leaked
    enrollment-credential table does not let an attacker enrol anything.
    """
    if now.tzinfo is None:
        raise ValueError("enrollment timestamps must be timezone-aware")
    if lifetime <= dt.timedelta(0):
        raise ValueError("enrollment credential lifetime must be positive")
    if lifetime > MAX_ENROLLMENT_CREDENTIAL_LIFETIME:
        raise ValueError(
            "enrollment credential lifetime exceeds the "
            f"{MAX_ENROLLMENT_CREDENTIAL_LIFETIME}-maximum"
        )

    secret = secrets.token_urlsafe(_CREDENTIAL_BYTES)
    record = EnrollmentCredential(
        credential_id=credential_id or secrets.token_hex(16),
        kind=kind,
        tenant_id=tenant_id,
        issued_by=issued_by,
        issued_at=now,
        expires_at=now + lifetime,
        secret_hash=_hash_secret(secret),
    )
    return secret, record


def enroll_device(
    *,
    presented_secret: str,
    credential: EnrollmentCredential,
    identifiers: DeviceIdentifiers,
    pubkey_fingerprint: str,
    now: dt.datetime,
    device_id: str | None = None,
) -> tuple[Device, EnrollmentCredential]:
    """Enrol a device against an admin-issued or MDM-derived credential.

    Returns the new device and the *consumed* credential to persist. Raises
    :class:`EnrollmentError` for a credential that is wrong, expired or already
    spent, and for identifiers that carry nothing durable.
    """
    if now.tzinfo is None:
        raise ValueError("enrollment timestamps must be timezone-aware")

    if not hmac.compare_digest(_hash_secret(presented_secret), credential.secret_hash):
        raise EnrollmentError("enrollment credential not recognised")
    if credential.is_consumed:
        raise EnrollmentError("enrollment credential not recognised")
    if credential.is_expired(now=now):
        raise EnrollmentError("enrollment credential not recognised")

    if not identifiers.resolution_keys():
        # A device with only a hostname cannot be re-recognised after a rename,
        # which makes it useless for attribution the first time it matters.
        raise EnrollmentError(
            "a device must present at least one durable identifier "
            "(enrollment_id, machine_sid or hardware_uuid); hostname is not identity"
        )
    if not pubkey_fingerprint:
        raise EnrollmentError("a device must present a certificate fingerprint to enrol")

    device = Device(
        device_id=device_id or secrets.token_hex(16),
        tenant_id=credential.tenant_id,
        identifiers=identifiers,
        pubkey_fingerprint=pubkey_fingerprint,
        enrolled_at=now,
    )
    return device, replace(credential, consumed_at=now)


def retire_device(device: Device, *, now: dt.datetime) -> Device:
    """Retire a device. The record survives — past events point at it."""
    if device.status is DeviceStatus.retired:
        return device
    return replace(device, status=DeviceStatus.retired, retired_at=now)


def resolve_device(
    identifiers: DeviceIdentifiers,
    known: Iterable[Device],
    *,
    tenant_id: str,
) -> tuple[Device, str] | None:
    """Find the device a set of claimed identifiers refers to (SR-ATTR-02).

    Returns (device, the field name that matched) or ``None``. Resolution is
    strictly ordered — enrollment ID, then machine SID, then hardware UUID — and
    **hostname is never consulted**, so renaming a host resolves to the same
    device it did before.

    Matching is scoped to a tenant. A hardware UUID colliding across tenants
    would otherwise let one tenant's endpoint resolve to another's device record.
    """
    candidates = [d for d in known if d.tenant_id == tenant_id]
    for field_name, value in identifiers.resolution_keys():
        for device in candidates:
            if getattr(device.identifiers, field_name) == value:
                return device, field_name
    return None


def authenticate_device(
    *,
    presented_fingerprint: str,
    device: Device,
    now: dt.datetime,
) -> Device:
    """Authenticate a device by its client-certificate fingerprint (SR-ID-05).

    ``device`` is the record the fingerprint was looked up against. Raises
    :class:`DeviceAuthError` — always with the same message — if the fingerprint
    does not match or the device is not in a state that may authenticate.
    """
    if now.tzinfo is None:
        raise ValueError("device timestamps must be timezone-aware")
    if not presented_fingerprint:
        raise DeviceAuthError("device not recognised")
    if not hmac.compare_digest(presented_fingerprint, device.pubkey_fingerprint):
        raise DeviceAuthError("device not recognised")
    if not device.may_authenticate:
        raise DeviceAuthError("device not recognised")
    return device


def authenticate_by_fingerprint(
    *,
    presented_fingerprint: str,
    devices: Mapping[str, Device],
    now: dt.datetime,
) -> Device:
    """Look a fingerprint up and authenticate it in one step.

    An unenrolled device — one whose fingerprint is in no record at all — fails
    identically to an enrolled one presenting the wrong fingerprint.
    """
    device = devices.get(presented_fingerprint)
    if device is None:
        raise DeviceAuthError("device not recognised")
    return authenticate_device(
        presented_fingerprint=presented_fingerprint, device=device, now=now
    )
