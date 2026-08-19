"""Device enrollment and durable identity — SR-ID-05, SR-ATTR-02.

The two properties worth the most here are the negative ones: an unenrolled
device is refused, and a renamed host is still the same device. The first is
what stops an attacker's laptop joining the estate; the second is what stops an
investigation losing the thread the moment a helpdesk ticket renames a machine.
"""

from __future__ import annotations

import datetime as dt

import pytest

from ilip.identity.devices import (
    MAX_ENROLLMENT_CREDENTIAL_LIFETIME,
    Device,
    DeviceAuthError,
    DeviceIdentifiers,
    DeviceStatus,
    EnrollmentCredential,
    EnrollmentCredentialKind,
    EnrollmentError,
    authenticate_by_fingerprint,
    authenticate_device,
    enroll_device,
    issue_enrollment_credential,
    resolve_device,
    retire_device,
)

pytestmark = pytest.mark.security

NOW = dt.datetime(2026, 8, 13, 9, 0, tzinfo=dt.UTC)
TENANT = "tenant-1"
FINGERPRINT = "a" * 64


def credential(**overrides: object) -> tuple[str, EnrollmentCredential]:
    kwargs: dict[str, object] = {
        "kind": EnrollmentCredentialKind.admin_issued,
        "tenant_id": TENANT,
        "issued_by": "admin-1",
        "now": NOW,
    }
    kwargs.update(overrides)
    return issue_enrollment_credential(**kwargs)  # type: ignore[arg-type]


def identifiers(**overrides: object) -> DeviceIdentifiers:
    base: dict[str, object] = {
        "enrollment_id": "enr-1",
        "machine_sid": "S-1-5-21-1",
        "hardware_uuid": "hw-1",
        "hostname": "LAPTOP-01",
    }
    base.update(overrides)
    return DeviceIdentifiers(**base)  # type: ignore[arg-type]


def enrolled(**overrides: object) -> Device:
    secret, record = credential()
    device, _ = enroll_device(
        presented_secret=secret,
        credential=record,
        identifiers=overrides.get("identifiers", identifiers()),  # type: ignore[arg-type]
        pubkey_fingerprint=str(overrides.get("pubkey_fingerprint", FINGERPRINT)),
        now=NOW,
    )
    return device


class TestEnrollmentRequiresAdministrativeAuthority:
    """SR-ID-05: enrollment requires an admin-issued or MDM-derived credential."""

    def test_a_valid_credential_enrols(self) -> None:
        secret, record = credential()
        device, consumed = enroll_device(
            presented_secret=secret,
            credential=record,
            identifiers=identifiers(),
            pubkey_fingerprint=FINGERPRINT,
            now=NOW,
        )
        assert device.status is DeviceStatus.enrolled
        assert device.tenant_id == TENANT
        assert consumed.consumed_at == NOW

    @pytest.mark.parametrize("kind", list(EnrollmentCredentialKind))
    def test_both_administrative_kinds_are_accepted(
        self, kind: EnrollmentCredentialKind
    ) -> None:
        secret, record = credential(kind=kind)
        device, _ = enroll_device(
            presented_secret=secret,
            credential=record,
            identifiers=identifiers(),
            pubkey_fingerprint=FINGERPRINT,
            now=NOW,
        )
        assert device.device_id

    def test_a_wrong_secret_is_refused(self) -> None:
        _, record = credential()
        with pytest.raises(EnrollmentError):
            enroll_device(
                presented_secret="not-the-secret",  # pragma: allowlist secret
                credential=record,
                identifiers=identifiers(),
                pubkey_fingerprint=FINGERPRINT,
                now=NOW,
            )

    def test_a_credential_is_single_use(self) -> None:
        """The second enrollment with the same credential must fail.

        Otherwise one leaked enrollment token enrols an unbounded number of
        attacker-controlled devices, each of which then looks legitimate.
        """
        secret, record = credential()
        _, consumed = enroll_device(
            presented_secret=secret,
            credential=record,
            identifiers=identifiers(),
            pubkey_fingerprint=FINGERPRINT,
            now=NOW,
        )
        with pytest.raises(EnrollmentError):
            enroll_device(
                presented_secret=secret,
                credential=consumed,
                identifiers=identifiers(enrollment_id="enr-2"),
                pubkey_fingerprint="b" * 64,
                now=NOW + dt.timedelta(seconds=1),
            )

    def test_an_expired_credential_is_refused(self) -> None:
        secret, record = credential(lifetime=dt.timedelta(minutes=10))
        with pytest.raises(EnrollmentError):
            enroll_device(
                presented_secret=secret,
                credential=record,
                identifiers=identifiers(),
                pubkey_fingerprint=FINGERPRINT,
                now=NOW + dt.timedelta(minutes=11),
            )

    def test_credential_lifetime_has_a_ceiling(self) -> None:
        with pytest.raises(ValueError, match="maximum"):
            credential(lifetime=MAX_ENROLLMENT_CREDENTIAL_LIFETIME + dt.timedelta(seconds=1))

    def test_the_secret_is_not_recoverable_from_the_record(self) -> None:
        secret, record = credential()
        assert secret not in repr(record)
        assert record.secret_hash != secret

    def test_a_device_with_no_durable_identifier_is_refused(self) -> None:
        """Hostname alone is not enough to enrol — it is not identity."""
        secret, record = credential()
        with pytest.raises(EnrollmentError, match="hostname is not identity"):
            enroll_device(
                presented_secret=secret,
                credential=record,
                identifiers=DeviceIdentifiers(hostname="LAPTOP-01"),
                pubkey_fingerprint=FINGERPRINT,
                now=NOW,
            )

    def test_a_device_without_a_certificate_fingerprint_is_refused(self) -> None:
        secret, record = credential()
        with pytest.raises(EnrollmentError):
            enroll_device(
                presented_secret=secret,
                credential=record,
                identifiers=identifiers(),
                pubkey_fingerprint="",
                now=NOW,
            )


class TestUnenrolledDevicesAreRejected:
    """The SR-ID-05 verification method, stated directly."""

    def test_an_unknown_fingerprint_is_refused(self) -> None:
        device = enrolled()
        with pytest.raises(DeviceAuthError):
            authenticate_by_fingerprint(
                presented_fingerprint="z" * 64,
                devices={device.pubkey_fingerprint: device},
                now=NOW,
            )

    def test_an_enrolled_device_authenticates(self) -> None:
        device = enrolled()
        assert (
            authenticate_by_fingerprint(
                presented_fingerprint=FINGERPRINT,
                devices={device.pubkey_fingerprint: device},
                now=NOW,
            )
            is device
        )

    def test_an_empty_fingerprint_fails_closed(self) -> None:
        device = enrolled()
        with pytest.raises(DeviceAuthError):
            authenticate_device(presented_fingerprint="", device=device, now=NOW)

    @pytest.mark.parametrize("status", [DeviceStatus.suspended, DeviceStatus.retired])
    def test_a_device_not_in_good_standing_cannot_authenticate(
        self, status: DeviceStatus
    ) -> None:
        from dataclasses import replace

        device = replace(enrolled(), status=status)
        with pytest.raises(DeviceAuthError):
            authenticate_device(presented_fingerprint=FINGERPRINT, device=device, now=NOW)

    def test_retiring_keeps_the_record(self) -> None:
        """Past events point at the device; deleting it would orphan them."""
        device = enrolled()
        gone = retire_device(device, now=NOW)
        assert gone.status is DeviceStatus.retired
        assert gone.device_id == device.device_id
        assert gone.retired_at == NOW

    def test_failure_modes_are_indistinguishable(self) -> None:
        """Unknown, wrong-fingerprint and suspended must read identically."""
        from dataclasses import replace

        device = enrolled()
        suspended = replace(device, status=DeviceStatus.suspended)

        messages = set()
        for fingerprint, record in (
            ("z" * 64, device),
            (FINGERPRINT, suspended),
            ("", device),
        ):
            with pytest.raises(DeviceAuthError) as caught:
                authenticate_device(presented_fingerprint=fingerprint, device=record, now=NOW)
            messages.add(str(caught.value))
        assert len(messages) == 1, f"device failure modes are distinguishable: {messages}"


class TestIdentityResolutionOrder:
    """SR-ATTR-02: enrollment ID → machine SID → hardware UUID; never hostname."""

    def test_resolution_prefers_enrollment_id(self) -> None:
        by_enrollment = enrolled()
        result = resolve_device(
            DeviceIdentifiers(enrollment_id="enr-1", machine_sid="S-1-5-21-999"),
            [by_enrollment],
            tenant_id=TENANT,
        )
        assert result is not None
        assert result[1] == "enrollment_id"

    def test_machine_sid_is_used_when_enrollment_id_is_absent(self) -> None:
        device = enrolled()
        result = resolve_device(
            DeviceIdentifiers(machine_sid="S-1-5-21-1"), [device], tenant_id=TENANT
        )
        assert result is not None
        assert result[1] == "machine_sid"

    def test_hardware_uuid_is_the_last_resort(self) -> None:
        device = enrolled()
        result = resolve_device(
            DeviceIdentifiers(hardware_uuid="hw-1"), [device], tenant_id=TENANT
        )
        assert result is not None
        assert result[1] == "hardware_uuid"

    def test_a_stronger_identifier_wins_over_a_weaker_one(self) -> None:
        """Two devices, each matching on a different strength of identifier.

        The one matching on enrollment ID must win. If the weaker identifier
        could shadow the stronger, an endpoint able to report a hardware UUID
        (spoofable by anything running as SYSTEM) could impersonate a device
        whose enrollment ID it does not have.
        """
        strong = enrolled()
        weak_ids = DeviceIdentifiers(enrollment_id="enr-other", hardware_uuid="hw-1")
        weak = Device(
            device_id="dev-weak",
            tenant_id=TENANT,
            identifiers=weak_ids,
            pubkey_fingerprint="c" * 64,
            enrolled_at=NOW,
        )
        claim = DeviceIdentifiers(enrollment_id="enr-1", hardware_uuid="hw-1")
        result = resolve_device(claim, [weak, strong], tenant_id=TENANT)
        assert result is not None
        assert result[0].device_id == strong.device_id
        assert result[1] == "enrollment_id"

    def test_hostname_never_resolves_a_device(self) -> None:
        device = enrolled()
        assert (
            resolve_device(DeviceIdentifiers(hostname="LAPTOP-01"), [device], tenant_id=TENANT)
            is None
        )

    def test_resolution_is_scoped_to_a_tenant(self) -> None:
        """A hardware UUID colliding across tenants must not cross the boundary."""
        device = enrolled()
        assert resolve_device(identifiers(), [device], tenant_id="tenant-2") is None

    def test_unknown_identifiers_resolve_to_nothing(self) -> None:
        device = enrolled()
        assert (
            resolve_device(DeviceIdentifiers(enrollment_id="nope"), [device], tenant_id=TENANT)
            is None
        )


class TestRenamingAHostDoesNotChangeIdentity:
    """The SR-ATTR-02 verification method: the rename-the-host test."""

    def test_identity_survives_a_rename(self) -> None:
        before = enrolled()
        after = before.rename("LAPTOP-01-RENAMED")

        assert after.device_id == before.device_id
        assert after.hostname == "LAPTOP-01-RENAMED"

        result = resolve_device(
            DeviceIdentifiers(enrollment_id="enr-1"), [after], tenant_id=TENANT
        )
        assert result is not None
        assert result[0].device_id == before.device_id

    def test_a_rename_does_not_mutate_the_original_record(self) -> None:
        before = enrolled()
        before.rename("SOMETHING-ELSE")
        assert before.hostname == "LAPTOP-01"

    def test_two_devices_sharing_a_hostname_stay_distinct(self) -> None:
        """Hostname recycling across a hardware refresh is normal, and must not
        merge two devices into one."""
        first = enrolled()
        second = Device(
            device_id="dev-2",
            tenant_id=TENANT,
            identifiers=identifiers(enrollment_id="enr-2", machine_sid="S-1-5-21-2"),
            pubkey_fingerprint="d" * 64,
            enrolled_at=NOW,
        )
        assert first.hostname == second.hostname
        assert first.device_id != second.device_id

        result = resolve_device(
            DeviceIdentifiers(enrollment_id="enr-2"), [first, second], tenant_id=TENANT
        )
        assert result is not None
        assert result[0].device_id == "dev-2"
