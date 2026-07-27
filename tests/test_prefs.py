"""Tests for the preference policy and the profile it produces."""

import json

import pytest

from undetected_firefox import prefs


def test_recommended_preferences_are_disabled():
    """The single most important preference in the whole project.

    remote/shared/RecommendedPreferences.sys.mjs applies ~130 preferences at
    runtime unless this is false, several of which are directly observable from
    web content (the popup blocker, the focus manager test mode, navigation
    rate limiting, user-activation gating).
    """
    built = prefs.build(marionette_port=2828)
    assert built["remote.prefs.recommended"] is False


def test_marionette_port_is_pinned():
    built = prefs.build(marionette_port=45678)
    assert built["marionette.port"] == 45678


def test_resist_fingerprinting_is_explicitly_off():
    built = prefs.build(marionette_port=2828)
    assert built["privacy.resistFingerprinting"] is False


def test_no_geckodriver_markers_are_written():
    built = prefs.build(marionette_port=2828, headless=True, quiet_telemetry=True)
    assert prefs.audit(built) == []


def test_forbidden_preferences_are_detected():
    built = prefs.build(marionette_port=2828, extra={"focusmanager.testmode": True})
    findings = dict(prefs.audit(built))
    assert "focusmanager.testmode" in findings
    assert "hasFocus" in findings["focusmanager.testmode"]


def test_resist_fingerprinting_only_flagged_when_enabled():
    off = prefs.build(marionette_port=2828)
    assert "privacy.resistFingerprinting" not in dict(prefs.audit(off))

    on = prefs.build(marionette_port=2828, extra={"privacy.resistFingerprinting": True})
    assert "privacy.resistFingerprinting" in dict(prefs.audit(on))


def test_headless_repairs_pointer_capabilities():
    """LookAndFeel::IntID::{Primary,All}PointerCapabilities, 6 == Fine | Hover.

    Without this, headless Firefox reports PointerCapabilities::None, making
    matchMedia('(pointer: none)') match, which no desktop browser does.
    """
    headful = prefs.build(marionette_port=2828, headless=False)
    assert "ui.primaryPointerCapabilities" not in headful

    headless = prefs.build(marionette_port=2828, headless=True)
    assert headless["ui.primaryPointerCapabilities"] == 6
    assert headless["ui.allPointerCapabilities"] == 6


def test_render_produces_valid_user_js():
    built = prefs.build(marionette_port=2828, headless=True)
    text = prefs.render(built)
    lines = [ln for ln in text.splitlines() if ln.startswith("user_pref(")]
    assert len(lines) == len(built)
    for line in lines:
        assert line.endswith(");")
        inner = line[len("user_pref(") : -len(");")]
        key, _, value = inner.partition(", ")
        assert json.loads(key) in built
        assert json.loads(value) == built[json.loads(key)]


def test_extra_preferences_win():
    built = prefs.build(marionette_port=2828, extra={"browser.warnOnQuit": True})
    assert built["browser.warnOnQuit"] is True


@pytest.mark.parametrize("name", sorted(prefs.FORBIDDEN))
def test_no_forbidden_preference_is_in_the_default_set(name):
    default = prefs.build(marionette_port=2828, headless=True)
    if name == "privacy.resistFingerprinting":
        assert default[name] is False
    else:
        assert name not in default
