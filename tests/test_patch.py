"""Unit tests for the patch rule engine.

Structural, per-platform coverage lives in ``test_crossplatform.py``; this file
covers the rules themselves and the invariants that guard them.
"""

import pytest

from undetected_firefox import binfmt, patch

MARIONETTE = patch.MARIONETTE_CID
AGENT = patch.REMOTE_AGENT_CID


def make_image(*, adjacent_literals: bool = True) -> bytes:
    """A synthetic library containing both copies of each contract ID.

    ``binfmt`` reports "unknown" for this buffer, which is deliberate: it
    isolates the universal registry-marker rule from the Mach-O-only section
    type rule.
    """
    registry = (
        b"\x00m-devtools\x00@mozilla.org/devtools/startup-clh;1\x00"
        b"m-marionette\x00" + MARIONETTE + b"\x00"
        b"m-remote\x00" + AGENT + b"\x00m-sps\x00"
    )
    if adjacent_literals:
        literals = (
            b"\x00@mozilla.org/addon-web-api/manager;1\x00" + MARIONETTE + b"\x00" + AGENT + b"\x00"
        )
    else:
        literals = (
            b"\x00@mozilla.org/addon-web-api/manager;1\x00"
            + MARIONETTE
            + b"\x00somethingelse\x00"
            + AGENT
            + b"\x00"
        )
    return b"HEADER" + registry + b"\x00" * 64 + literals + b"TRAILER"


def test_registry_copies_are_never_patched():
    data = make_image()
    report, hits = patch.plan(data)

    assert report.ok
    assert len(hits) == 2

    registry_offset = data.index(b"m-marionette\x00") + len(b"m-marionette\x00")
    assert all(h.offset != registry_offset for h in hits)
    assert len(report.rejections) == 2
    assert all("registry marker" in r.reason for r in report.rejections)


def test_patch_preserves_length_and_registry():
    data = make_image()
    _, hits = patch.plan(data)
    patched = patch.apply(data, hits)

    assert len(patched) == len(data)
    # The registry entries must survive verbatim, or Marionette never registers.
    assert b"m-marionette\x00" + MARIONETTE in patched
    assert b"m-remote\x00" + AGENT in patched

    checks = patch.verify(patched)
    assert checks["healthy"] is True
    assert checks["probe_literals_remaining"] == 0
    assert checks["neutered_literals"] == 2


def test_unpatched_image_is_not_healthy():
    checks = patch.verify(make_image())
    assert checks["healthy"] is False
    # One live marionette literal and one live agent literal.
    assert checks["probe_literals_remaining"] == 2
    assert checks["neutered_literals"] == 0


def test_adjacency_is_irrelevant_to_the_outcome():
    """The literals are adjacent on Mach-O and 3.6 MB apart on Linux."""
    for adjacent in (True, False):
        image = make_image(adjacent_literals=adjacent)
        report, hits = patch.plan(image)
        assert report.ok
        assert {h.target for h in hits} == {
            "webdriver.probe.marionette",
            "webdriver.probe.agent",
        }
        assert patch.verify(patch.apply(image, hits))["healthy"] is True


def test_missing_target_is_reported_not_silently_ignored():
    report, hits = patch.plan(b"nothing interesting here" * 100)
    assert not report.ok
    assert not hits
    assert set(report.missing) == {
        "webdriver.probe.marionette",
        "webdriver.probe.agent",
    }


def test_substring_matches_are_rejected():
    """A contract ID that is not NUL-delimited belongs to a longer string."""
    data = b"\x00prefix" + MARIONETTE + b"suffix\x00" + b"m-marionette\x00" + MARIONETTE + b"\x00"
    report, hits = patch.plan(data)
    assert not hits
    assert any("NUL-delimited" in r.reason for r in report.rejections)


def test_apply_refuses_to_write_a_moved_site():
    data = make_image()
    _, hits = patch.plan(data)
    corrupted = bytearray(data)
    corrupted[hits[0].offset] = ord("X")
    with pytest.raises(RuntimeError, match="changed underneath us"):
        patch.apply(bytes(corrupted), hits)


def test_every_target_replacement_is_length_preserving():
    for target in patch.default_targets():
        assert len(target.find) == len(target.replace)


def test_neutered_contract_ids_are_unregistered_and_same_length():
    for cid in (MARIONETTE, AGENT):
        neutered = patch.neuter(cid)
        assert neutered != cid
        assert neutered.endswith(b";0")
        assert len(neutered) == len(cid)
    assert patch.NEUTERED_MARIONETTE_CID == patch.neuter(MARIONETTE)
    assert patch.NEUTERED_REMOTE_AGENT_CID == patch.neuter(AGENT)


def test_neuter_rejects_an_unexpected_contract_id_shape():
    with pytest.raises(ValueError, match="unexpected contract ID shape"):
        patch.neuter(b"@mozilla.org/something")


class TestContainerParsing:
    def test_unknown_container_is_tolerated(self):
        parsed = binfmt.parse(b"\x00" * 128)
        assert parsed.format == "unknown"
        assert parsed.section_at(0) is None

    def test_truncated_input_does_not_raise(self):
        assert binfmt.parse(b"MZ").format == "unknown"
        assert binfmt.parse(b"\x7fELF").format == "unknown"

    def test_real_firefox_library_if_available(self):
        from undetected_firefox.install import find_firefox

        try:
            layout = find_firefox()
        except FileNotFoundError:
            pytest.skip("no Firefox installation available")

        data = layout.xul.read_bytes()
        parsed = binfmt.parse(data)
        assert parsed.format in ("macho", "elf", "pe")
        assert parsed.sections

        report, hits = patch.plan(data)
        assert report.ok, report.summary()
        # Two contract IDs per architecture image.
        assert len(hits) == 2 * len(parsed.slices)
        assert report.rejections, "registry copies should have been rejected"
        assert patch.verify(patch.apply(data, hits))["healthy"] is True
