"""Cross-platform patch planning, against containers that reproduce the real
Firefox 153 layouts on macOS, Linux and Windows.

The discriminator that works differs by platform, and getting it wrong is not a
cosmetic failure: patching the static component registry copy unregisters
Marionette, so the browser cannot be driven at all, while patching nothing at
all leaves ``navigator.webdriver === true``.
"""

import pytest

from undetected_firefox import binfmt, patch

from . import fixtures


class TestMachO:
    """macOS universal binary: __TEXT,__cstring vs __TEXT,__const."""

    @staticmethod
    @pytest.fixture(scope="class")
    def image():
        return fixtures.build_macho_fat()

    def test_parses_both_slices(self, image):
        parsed = binfmt.parse(image)
        assert parsed.format == "macho"
        assert [s.arch for s in parsed.slices] == ["x86_64", "arm64"]

    def test_literal_pool_and_registry_are_different_sections(self, image):
        parsed = binfmt.parse(image)
        kinds = {s.name: s.kind for s in parsed.sections}
        assert kinds["__TEXT,__cstring"] == "cstring"
        assert kinds["__TEXT,__const"] == "rodata"
        assert kinds["__TEXT,__text"] == "code"

    def test_one_probe_site_per_contract_id_per_slice(self, image):
        report, hits = patch.plan(image)
        assert report.ok
        # 2 contract IDs x 2 architecture slices.
        assert len(hits) == 4
        assert all(h.section == "__TEXT,__cstring" for h in hits)
        assert {h.arch for h in hits} == {"x86_64", "arm64"}

    def test_registry_copies_are_protected(self, image):
        report, _ = patch.plan(image)
        assert len(report.rejections) == 4
        assert all("registry marker" in r.reason for r in report.rejections)

    def test_patch_is_healthy_and_length_preserving(self, image):
        _, hits = patch.plan(image)
        patched = patch.apply(image, hits)
        assert len(patched) == len(image)
        assert patch.verify(patched)["healthy"] is True


class TestElf:
    """Linux: the string pool is merged into .rodata, which also holds the
    registry blob, so section type carries no signal and the literals are not
    adjacent."""

    @staticmethod
    @pytest.fixture(scope="class")
    def image():
        return fixtures.build_elf(split_literals=True)

    def test_rodata_carries_shf_strings_and_holds_both_copies(self, image):
        parsed = binfmt.parse(image)
        rodata = next(s for s in parsed.sections if s.name == ".rodata")
        assert rodata.kind == "cstring", "SHF_STRINGS should classify as a literal pool"
        registry = image.index(b"m-marionette\x00")
        literal = image.index(patch.MARIONETTE_CID)
        assert rodata.contains(registry) and rodata.contains(literal)

    def test_planner_finds_both_probes_and_protects_the_registry(self, image):
        report, hits = patch.plan(image)
        assert report.ok
        assert {h.target for h in hits} == {
            "webdriver.probe.marionette",
            "webdriver.probe.agent",
        }
        assert len(hits) == 2
        assert len(report.rejections) == 2
        assert all("registry marker" in r.reason for r in report.rejections)

    def test_non_adjacent_literals_are_still_found(self, image):
        _, hits = patch.plan(image)
        offsets = sorted(h.offset for h in hits)
        assert offsets[1] - offsets[0] > 256, "fixture should keep the literals apart"

    def test_patch_changes_exactly_two_bytes(self, image):
        _, hits = patch.plan(image)
        patched = patch.apply(image, hits)
        changed = [i for i in range(len(image)) if image[i] != patched[i]]
        assert len(changed) == 2
        assert patch.verify(patched)["healthy"] is True

    def test_executable_sections_are_never_touched(self, image):
        parsed = binfmt.parse(image)
        text = next(s for s in parsed.sections if s.name == ".text")
        _, hits = patch.plan(image)
        assert not any(text.contains(h.offset) for h in hits)


class TestPe:
    """Windows: both copies live in .rdata."""

    @staticmethod
    @pytest.fixture(scope="class")
    def image():
        return fixtures.build_pe(split_literals=True)

    def test_parses_sections(self, image):
        parsed = binfmt.parse(image)
        assert parsed.format == "pe"
        names = {s.name: s.kind for s in parsed.sections}
        assert names[".rdata"] == "rodata"
        assert names[".text"] == "code"

    def test_planner_finds_both_probes_and_protects_the_registry(self, image):
        report, hits = patch.plan(image)
        assert report.ok
        assert len(hits) == 2
        assert all(h.section == ".rdata" for h in hits)
        assert len(report.rejections) == 2

    def test_patch_is_healthy(self, image):
        _, hits = patch.plan(image)
        patched = patch.apply(image, hits)
        assert len(patched) == len(image)
        assert patch.verify(patched)["healthy"] is True


class TestRuleIndependence:
    """Neither discriminator may be relied on alone."""

    def test_adjacency_is_not_required(self):
        """It holds on Mach-O and fails on Linux by 3.6 MB in the real builds."""
        report, hits = patch.plan(fixtures.build_elf(split_literals=True))
        assert report.ok and len(hits) == 2

    def test_section_type_is_not_required(self):
        """It separates the copies on Mach-O and cannot on ELF."""
        image = fixtures.build_elf(split_literals=False)
        report, hits = patch.plan(image)
        assert report.ok
        assert patch.verify(patch.apply(image, hits))["healthy"] is True

    def test_registry_marker_alone_is_sufficient(self):
        for image in (
            fixtures.build_elf(split_literals=True),
            fixtures.build_pe(split_literals=True),
            fixtures.build_macho_fat(),
        ):
            report, hits = patch.plan(image)
            patched = patch.apply(image, hits)
            assert b"m-marionette\x00" + patch.MARIONETTE_CID in patched
            assert b"m-remote\x00" + patch.REMOTE_AGENT_CID in patched

    def test_a_slice_without_a_probe_fails_the_plan(self):
        """Every architecture image must be patched, or that slice still reports
        navigator.webdriver === true."""
        image = bytearray(fixtures.build_macho_fat())
        first = image.index(patch.MARIONETTE_CID)
        image[first : first + len(patch.MARIONETTE_CID)] = b"x" * len(patch.MARIONETTE_CID)
        report, _ = patch.plan(bytes(image))
        assert not report.ok
        assert "webdriver.probe.marionette" in report.missing


@pytest.mark.parametrize(
    "path_env",
    ["UFX_TEST_XUL_MACOS", "UFX_TEST_XUL_LINUX", "UFX_TEST_XUL_WINDOWS"],
)
def test_real_library_if_provided(path_env):
    """Opt-in check against a real, full-size library.

    Point the environment variable at a real XUL / libxul.so / xul.dll to
    exercise the planner on the genuine article, for example::

        UFX_TEST_XUL_LINUX=/path/to/firefox/libxul.so uv run pytest
    """
    import os
    from pathlib import Path

    location = os.environ.get(path_env)
    if not location:
        pytest.skip(f"{path_env} not set")

    data = Path(location).read_bytes()
    report, hits = patch.plan(data)
    assert report.ok, report.summary()
    assert report.rejections, "the registry copies should have been rejected"
    patched = patch.apply(data, hits)
    assert len(patched) == len(data)
    assert patch.verify(patched)["healthy"] is True
