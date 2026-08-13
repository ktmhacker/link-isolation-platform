"""The hash-chained audit log — SR-AUD-01 (coverage) and SR-AUD-02 (tamper).

SR-AUD-02's verification method is a tamper-detection test, so the bulk of this
file is tampering: editing a field, rewriting a link, reordering, deleting from
the middle, deleting from the head, and forging a replacement entry. Each is a
different move an attacker who has reached the database would actually make, and
the chain has to fail each one — or, in the case of head truncation, be honest
that it cannot without an anchor.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import itertools
from typing import ClassVar

import pytest

from ilip.audit.chain import (
    DEFAULT_AUDIT_RETENTION,
    GENESIS_HASH,
    ActorType,
    AuditAction,
    AuditEvent,
    AuditOutcome,
    ChainIntegrityError,
    append_event,
    expired_before,
    head_checkpoint,
    rehash,
    verify_chain,
)

pytestmark = pytest.mark.security

NOW = dt.datetime(2026, 8, 13, 10, 0, tzinfo=dt.UTC)


def chain(length: int = 5) -> list[AuditEvent]:
    events: list[AuditEvent] = []
    for index in range(length):
        events.append(
            append_event(
                previous=events[-1] if events else None,
                tenant_id="tenant-1",
                actor_type=ActorType.user,
                actor_id=f"user-{index}",
                action=AuditAction.submission_created,
                target_type="submission",
                target_id=f"sub-{index}",
                trace_id=f"trace-{index}",
                at=NOW + dt.timedelta(minutes=index),
            )
        )
    return events


class TestTheChainIsWellFormed:
    def test_a_fresh_chain_verifies(self) -> None:
        verify_chain(chain())

    def test_an_empty_chain_verifies(self) -> None:
        verify_chain([])

    def test_the_first_entry_links_to_genesis(self) -> None:
        """Genesis is a fixed sentinel rather than an empty string, so 'first
        entry' and 'entry whose predecessor was deleted' cannot be confused."""
        assert chain(1)[0].prev_hash == GENESIS_HASH

    def test_each_entry_links_to_the_one_before(self) -> None:
        events = chain()
        for previous, current in itertools.pairwise(events):
            assert current.prev_hash == previous.entry_hash

    def test_sequence_numbers_are_assigned_not_supplied(self) -> None:
        assert [e.seq for e in chain(4)] == [0, 1, 2, 3]

    def test_naive_timestamps_are_refused(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            append_event(
                previous=None,
                tenant_id="t",
                actor_type=ActorType.user,
                actor_id="u",
                action=AuditAction.logout,
                target_type="session",
                target_id="s",
                trace_id="tr",
                at=dt.datetime(2026, 8, 13, 10, 0),
            )

    def test_the_same_instant_in_two_offsets_hashes_identically(self) -> None:
        """A replica writing +00:00 and one writing Z must not disagree about a
        chain neither has touched."""
        utc = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.logout,
            target_type="session",
            target_id="s",
            trace_id="tr",
            at=dt.datetime(2026, 8, 13, 10, 0, tzinfo=dt.UTC),
        )
        offset = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.logout,
            target_type="session",
            target_id="s",
            trace_id="tr",
            at=dt.datetime(
                2026, 8, 13, 15, 30, tzinfo=dt.timezone(dt.timedelta(hours=5, minutes=30))
            ),
        )
        assert utc.entry_hash == offset.entry_hash


class TestTamperDetection:
    """SR-AUD-02. Every one of these is a move against the stored rows."""

    def test_editing_a_field_is_detected(self) -> None:
        events = chain()
        events[2] = dataclasses.replace(events[2], actor_id="someone-else")
        with pytest.raises(ChainIntegrityError) as caught:
            verify_chain(events)
        assert caught.value.index == 2

    def test_editing_the_action_is_detected(self) -> None:
        """The specific denial an audit log exists to defeat: 'I never approved
        that indicator'."""
        events = chain()
        events[3] = dataclasses.replace(events[3], action=AuditAction.ioc_promoted)
        with pytest.raises(ChainIntegrityError):
            verify_chain(events)

    def test_editing_the_timestamp_is_detected(self) -> None:
        events = chain()
        events[1] = dataclasses.replace(events[1], at=NOW - dt.timedelta(days=30))
        with pytest.raises(ChainIntegrityError):
            verify_chain(events)

    def test_recomputing_the_hash_after_an_edit_is_still_detected(self) -> None:
        """A more careful attacker fixes the entry's own hash. The link to the
        *next* entry is what catches them — which is the point of chaining."""
        events = chain()
        edited = dataclasses.replace(events[2], actor_id="someone-else")
        events[2] = dataclasses.replace(edited, entry_hash=rehash(edited))

        with pytest.raises(ChainIntegrityError) as caught:
            verify_chain(events)
        # Entry 2 now hashes correctly; entry 3's prev_hash is the break.
        assert caught.value.index == 3

    def test_deleting_from_the_middle_is_detected(self) -> None:
        events = chain()
        del events[2]
        with pytest.raises(ChainIntegrityError) as caught:
            verify_chain(events)
        assert caught.value.index == 2

    def test_reordering_is_detected(self) -> None:
        events = chain()
        events[1], events[2] = events[2], events[1]
        with pytest.raises(ChainIntegrityError):
            verify_chain(events)

    def test_inserting_a_forged_entry_is_detected(self) -> None:
        events = chain()
        forged = append_event(
            previous=events[1],
            tenant_id="tenant-1",
            actor_type=ActorType.user,
            actor_id="attacker",
            action=AuditAction.role_assigned,
            target_type="role",
            target_id="admin",
            trace_id="trace-x",
            at=NOW,
        )
        events.insert(2, forged)
        with pytest.raises(ChainIntegrityError):
            verify_chain(events)

    def test_deleting_from_the_tail_is_detected(self) -> None:
        """Removing the oldest entries leaves the chain not starting at zero."""
        events = chain()
        with pytest.raises(ChainIntegrityError, match="removed from the tail"):
            verify_chain(events[2:])

    def test_truncating_the_head_is_invisible_without_an_anchor(self) -> None:
        """The honest limitation, asserted so it cannot be forgotten.

        Deleting the newest entries leaves a chain that verifies perfectly,
        because the evidence they existed went with them. This is why
        `head_checkpoint` exists and why SR-AUD-03 revokes DELETE.
        """
        events = chain()
        verify_chain(events[:3])  # no exception — the gap is real

    def test_truncating_the_head_is_detected_with_an_anchor(self) -> None:
        events = chain()
        anchor = head_checkpoint(events)
        with pytest.raises(ChainIntegrityError, match="anchored checkpoint"):
            verify_chain(events[:3], expected_head=anchor)

    def test_deleting_everything_is_detected_with_an_anchor(self) -> None:
        anchor = head_checkpoint(chain())
        with pytest.raises(ChainIntegrityError):
            verify_chain([], expected_head=anchor)

    def test_an_intact_chain_matches_its_anchor(self) -> None:
        events = chain()
        verify_chain(events, expected_head=head_checkpoint(events))

    def test_metadata_is_covered_by_the_hash(self) -> None:
        base = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.config_changed,
            target_type="config",
            target_id="c",
            trace_id="tr",
            at=NOW,
            metadata={"from": "false", "to": "true"},
        )
        tampered = dataclasses.replace(base, metadata={"from": "true", "to": "true"})
        with pytest.raises(ChainIntegrityError):
            verify_chain([tampered])

    def test_field_boundaries_cannot_be_shifted(self) -> None:
        """Length-prefixed encoding: moving content across a field boundary must
        change the hash. With a naive separator-joined encoding these two would
        hash identically, letting an attacker who controls one field forge an
        entry that claims something different."""
        left = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            action=AuditAction.artifact_accessed,
            trace_id="tr",
            at=NOW,
            actor_id="alice",
            target_type="artifact",
            target_id="x",
        )
        right = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            action=AuditAction.artifact_accessed,
            trace_id="tr",
            at=NOW,
            # The same characters, one boundary to the right.
            actor_id="alicearte",
            target_type="fact",
            target_id="x",
        )
        assert left.entry_hash != right.entry_hash


class TestActionCoverage:
    """SR-AUD-01 names the actions that must be auditable. A coverage test."""

    REQUIRED: ClassVar[dict[str, set[AuditAction]]] = {
        "auth": {AuditAction.auth_succeeded, AuditAction.auth_failed, AuditAction.logout},
        "submission": {AuditAction.submission_created},
        "verdict": {AuditAction.verdict_issued},
        "ioc promotion/revocation": {AuditAction.ioc_promoted, AuditAction.ioc_revoked},
        "allowlist change": {AuditAction.allowlist_changed, AuditAction.allowlist_proposed},
        "token issue/revoke": {AuditAction.token_issued, AuditAction.token_revoked},
        "artifact access": {AuditAction.artifact_accessed},
        "config change": {AuditAction.config_changed},
    }

    @pytest.mark.parametrize("category", sorted(REQUIRED))
    def test_every_sr_aud_01_category_has_an_action(self, category: str) -> None:
        for action in self.REQUIRED[category]:
            assert action in set(AuditAction), f"{category} is not representable"

    def test_failure_outcomes_are_recordable(self) -> None:
        """A denied attempt is often the more interesting record; if only
        successes could be written the log would be silent about probing."""
        event = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.auth_failed,
            outcome=AuditOutcome.failure,
            target_type="session",
            target_id="s",
            trace_id="tr",
            at=NOW,
        )
        assert event.outcome is AuditOutcome.failure
        verify_chain([event])

    def test_attribution_fields_are_carried_and_hashed(self) -> None:
        """SR-ATTR-01 on the audit entry itself."""
        event = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.submission_created,
            target_type="submission",
            target_id="s",
            trace_id="tr",
            at=NOW,
            device_id="dev-1",
            logon_session_id="logon-1",
        )
        assert (event.device_id, event.logon_session_id) == ("dev-1", "logon-1")
        tampered = dataclasses.replace(event, device_id="dev-2")
        with pytest.raises(ChainIntegrityError):
            verify_chain([tampered])


class TestRetention:
    """SR-AUD-04: configurable, with a documented default of 365 days."""

    def test_the_documented_default_is_365_days(self) -> None:
        assert dt.timedelta(days=365) == DEFAULT_AUDIT_RETENTION

    def test_entries_past_the_window_are_identified(self) -> None:
        old = append_event(
            previous=None,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.logout,
            target_type="session",
            target_id="s",
            trace_id="tr",
            at=NOW - dt.timedelta(days=400),
        )
        recent = append_event(
            previous=old,
            tenant_id="t",
            actor_type=ActorType.user,
            actor_id="u",
            action=AuditAction.logout,
            target_type="session",
            target_id="s2",
            trace_id="tr",
            at=NOW - dt.timedelta(days=10),
        )
        expired = expired_before([old, recent], now=NOW)
        assert expired == [old]

    def test_retention_is_a_query_not_a_delete(self) -> None:
        """Pruning breaks verification from sequence 0, so the decision stays at
        the call site where a new anchor can be written first."""
        events = chain()
        expired_before(events, now=NOW + dt.timedelta(days=1000))
        verify_chain(events)  # nothing was removed

    def test_a_shorter_window_can_be_configured(self) -> None:
        events = chain()
        assert len(
            expired_before(
                events, now=NOW + dt.timedelta(days=2), retention=dt.timedelta(days=1)
            )
        ) == len(events)
