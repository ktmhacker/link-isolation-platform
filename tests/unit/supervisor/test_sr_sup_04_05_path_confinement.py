"""SR-SUP-04 and SR-SUP-05: names, symlinks, and staying inside the job root.

    SR-SUP-04 — File names in the result MUST match `^[A-Za-z0-9._-]{1,128}$`;
    symlinks MUST be refused; every resolved path MUST remain inside the job root.
    SR-SUP-05 — SUP-1 MUST never open a path derived from result content outside
    the job root, and MUST never follow a symlink.

The two halves are tested differently on purpose.

The *name* half is a pure function and is tested as one: a corpus of traversals,
absolute paths, NUL bytes, and Unicode lookalikes, each asserting the specific
rejection.

The *filesystem* half cannot be tested that way, because the property is about
what the kernel does when the supervisor opens something — so these tests build
real symlinks in a real temporary directory and assert on what comes back. A
test that only checked the string would pass against an implementation that
validated the name and then called ``open()`` on it, which is exactly the bug
the requirement exists to prevent.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ilip.detonation.caps import STANDARD
from ilip.detonation.contract import (
    ArtifactClaim,
    ResultRejected,
    ResultRejection,
    ValidatedResult,
    validate_result,
)
from ilip.supervisor.collector import DirectoryBudget, collect_artifacts, read_result_json
from tests.unit.supervisor.test_sr_sup_03_result_schema import valid_payload

pytestmark = pytest.mark.security

BUDGET = DirectoryBudget.for_caps(STANDARD)


def artifact(name: str) -> dict[str, object]:
    return {"name": name, "kind": "screenshot", "sha256": "0" * 64, "bytes": 1}


class TestTheNameCorpus:
    """Every way of writing a path that is not a single, ordinary file name."""

    @pytest.mark.parametrize(
        "name",
        [
            "../escape.png",
            "../../etc/passwd",
            "..",
            ".",
            "sub/dir.png",
            "/etc/passwd",
            "/tmp/absolute.png",
            "\\windows\\path.png",
            "with space.png",
            "semi;colon.png",
            "pipe|.png",
            "dollar$.png",
            "back`tick`.png",
            "new\nline.png",
            "tab\t.png",
            "nul\x00.png",
            "",
            "a" * 129,
            "café.png",  # non-ASCII
            # The lookalikes are the point: a filter that normalises Unicode
            # before comparing, or a human reviewing a diff, sees `../passwd`.
            "\u2024\u2024/passwd",  # ONE DOT LEADER
            "\uff0e\uff0e/passwd",  # FULLWIDTH FULL STOP
        ],
    )
    def test_a_name_that_is_not_a_plain_filename(self, name: str) -> None:
        """Refused at the schema, before anything reaches the filesystem."""
        with pytest.raises(ResultRejected) as caught:
            validate_result(valid_payload(artifacts=[artifact(name)]), caps=STANDARD)
        assert caught.value.rejection in {
            ResultRejection.bad_artifact_name,
            ResultRejection.embedded_nul,
        }

    def test_a_lone_dash_is_legal(self) -> None:
        """The charset admits it and it names a perfectly ordinary file. Pinned
        so that a future tightening is a deliberate decision rather than a
        silently narrowed corpus."""
        result = validate_result(valid_payload(artifacts=[artifact("-")]), caps=STANDARD)
        assert result.artifacts[0].name == "-"

    @pytest.mark.parametrize(
        "name", ["shot.png", "dom-snapshot.html", "a.b.c", "_x", "A1-2_3.bin"]
    )
    def test_ordinary_names_are_accepted(self, name: str) -> None:
        result = validate_result(valid_payload(artifacts=[artifact(name)]), caps=STANDARD)
        assert result.artifacts[0].name == name

    def test_two_claims_cannot_share_a_name(self) -> None:
        """One of them describes a file that is not there, and the collector
        would otherwise hash the same bytes under two artifact keys."""
        payload = valid_payload(artifacts=[artifact("a.png"), artifact("a.png")])
        with pytest.raises(ResultRejected) as caught:
            validate_result(payload, caps=STANDARD)
        assert caught.value.rejection is ResultRejection.duplicate_artifact_name


def _result_with(*names: str) -> ValidatedResult:
    return ValidatedResult(
        status="complete",
        final_url="http://x/",
        artifacts=tuple(
            ArtifactClaim(name=name, kind="screenshot", sha256="0" * 64, bytes_declared=1)
            for name in names
        ),
    )


class TestTheFilesystemRefusesSymlinks:
    """SR-SUP-05, asserted against real links rather than against strings."""

    def test_a_symlink_to_a_file_outside_the_root_is_not_followed(self, tmp_path: Path) -> None:
        secret = tmp_path / "secret.txt"
        secret.write_bytes(b"control-plane credential")
        root = tmp_path / "out"
        root.mkdir()
        (root / "shot.png").symlink_to(secret)

        collected = collect_artifacts(root, _result_with("shot.png"), BUDGET)

        assert collected.artifacts == ()
        assert collected.missing_claims == ("shot.png",)

    def test_a_symlink_to_a_directory_is_not_followed(self, tmp_path: Path) -> None:
        root = tmp_path / "out"
        root.mkdir()
        (root / "escape").symlink_to(tmp_path)
        collected = collect_artifacts(root, _result_with("escape"), BUDGET)
        assert collected.missing_claims == ("escape",)

    def test_a_relative_symlink_that_climbs_out(self, tmp_path: Path) -> None:
        (tmp_path / "passwd").write_bytes(b"root:x:0:0")
        root = tmp_path / "out"
        root.mkdir()
        (root / "dom-snapshot.html").symlink_to("../passwd")
        collected = collect_artifacts(root, _result_with("dom-snapshot.html"), BUDGET)
        assert collected.missing_claims == ("dom-snapshot.html",)

    def test_a_dangling_symlink_is_refused_not_created(self, tmp_path: Path) -> None:
        root = tmp_path / "out"
        root.mkdir()
        (root / "shot.png").symlink_to(tmp_path / "does-not-exist")
        collected = collect_artifacts(root, _result_with("shot.png"), BUDGET)
        assert collected.missing_claims == ("shot.png",)
        assert not (tmp_path / "does-not-exist").exists()

    def test_a_real_file_beside_the_links_is_still_collected(self, tmp_path: Path) -> None:
        """The refusal must be surgical. A sandbox that plants one symlink
        should not thereby suppress the evidence it did write."""
        root = tmp_path / "out"
        root.mkdir()
        (root / "real.png").write_bytes(b"PNG")
        (root / "fake.png").symlink_to(tmp_path / "elsewhere")

        collected = collect_artifacts(root, _result_with("real.png", "fake.png"), BUDGET)

        assert [a.declared_name for a in collected.artifacts] == ["real.png"]
        assert collected.missing_claims == ("fake.png",)

    def test_result_json_itself_may_not_be_a_symlink(self, tmp_path: Path) -> None:
        """The one file read by name gets the same treatment as the ones read by
        claim — otherwise the entry point is the hole."""
        target = tmp_path / "elsewhere.json"
        target.write_text('{"schema_version": 1}')
        root = tmp_path / "out"
        root.mkdir()
        (root / "result.json").symlink_to(target)
        with pytest.raises(OSError, match=r"Too many levels|symbolic|ELOOP") as caught:
            read_result_json(root)
        assert caught.value.errno is not None


class TestNonRegularFilesAreRefused:
    def test_a_directory_named_as_an_artifact(self, tmp_path: Path) -> None:
        root = tmp_path / "out"
        root.mkdir()
        (root / "shot.png").mkdir()
        collected = collect_artifacts(root, _result_with("shot.png"), BUDGET)
        assert collected.missing_claims == ("shot.png",)

    def test_a_fifo_would_block_forever_so_it_is_refused(self, tmp_path: Path) -> None:
        """A named pipe with no writer blocks `read` indefinitely, which would
        hang the supervisor on a job it can never finish."""
        root = tmp_path / "out"
        root.mkdir()
        os.mkfifo(root / "shot.png")
        collected = collect_artifacts(root, _result_with("shot.png"), BUDGET)
        assert collected.missing_claims == ("shot.png",)


class TestNothingOutsideTheRootIsEverOpened:
    def test_a_claim_cannot_reach_a_sibling_job(self, tmp_path: Path) -> None:
        """The realistic multi-tenant case: two jobs under one root, and one
        result naming the other's file."""
        other = tmp_path / "job-b" / "out"
        other.mkdir(parents=True)
        (other / "shot.png").write_bytes(b"another tenant's evidence")

        mine = tmp_path / "job-a" / "out"
        mine.mkdir(parents=True)
        (mine / "shot.png").symlink_to(other / "shot.png")

        collected = collect_artifacts(mine, _result_with("shot.png"), BUDGET)
        assert collected.artifacts == ()
        assert collected.missing_claims == ("shot.png",)

    def test_the_digest_is_recomputed_not_believed(self, tmp_path: Path) -> None:
        """A claim's sha256 is a claim. The stored digest is over the bytes read,
        and a mismatch is recorded rather than trusted or discarded."""
        root = tmp_path / "out"
        root.mkdir()
        (root / "shot.png").write_bytes(b"actual bytes")
        collected = collect_artifacts(root, _result_with("shot.png"), BUDGET)
        artifact_read = collected.artifacts[0]
        assert artifact_read.digest_matched_claim is False
        assert artifact_read.sha256 != "0" * 64
        assert artifact_read.size_bytes == len(b"actual bytes")
