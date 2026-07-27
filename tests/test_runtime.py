"""Tests for the AutoConfig runtime agent generation."""

import urllib.parse

from undetected_firefox import runtime
from undetected_firefox.install import Layout


def test_agent_url_is_self_contained():
    """A file:// URL would be simpler but content processes run under an OS
    sandbox that may refuse arbitrary filesystem reads."""
    url = runtime.agent_data_url()
    assert url.startswith("data:text/javascript;charset=utf-8,")
    body = urllib.parse.unquote(url.split(",", 1)[1])
    assert "se_exportedFunctionSymbol" in body
    assert "atom.sys.mjs" in body


def test_agent_shields_the_selenium_atom_export():
    body = urllib.parse.unquote(runtime.agent_data_url().split(",", 1)[1])
    # The shield must install an own *data* property, because only that shadows
    # an inherited accessor for an ordinary [[Set]].
    assert "Object.defineProperty" in body
    assert "writable: true" in body
    assert "Cu.waiveXrays" in body


def test_agent_repoints_injected_script_filename():
    body = urllib.parse.unquote(runtime.agent_data_url().split(",", 1)[1])
    assert "dummy file" in body
    assert "evaluate.sys.mjs" in body


def test_install_writes_both_halves(tmp_path):
    root = tmp_path / "firefox"
    (root / "defaults" / "pref").mkdir(parents=True)
    layout = Layout(root)

    pref_path, cfg_path = runtime.install(layout)

    assert pref_path.name == "autoconfig.js"
    assert cfg_path.name == "ufx.cfg"
    assert runtime.is_installed(layout)

    pref_text = pref_path.read_text()
    assert 'pref("general.config.filename", "ufx.cfg");' in pref_text
    assert 'pref("general.config.sandbox_enabled", false);' in pref_text

    cfg_text = cfg_path.read_text()
    # The AutoConfig parser discards the first line unconditionally.
    assert cfg_text.splitlines()[0].startswith("//")
    assert "loadProcessScript" in cfg_text
    assert "__UFX_AGENT_URL__" not in cfg_text


def test_macos_bundle_layout_targets_resources(tmp_path):
    bundle = tmp_path / "Firefox.app"
    (bundle / "Contents" / "MacOS").mkdir(parents=True)
    (bundle / "Contents" / "Resources").mkdir(parents=True)
    layout = Layout(bundle)

    assert layout.is_macos_bundle
    assert layout.binary == bundle / "Contents" / "MacOS" / "firefox"
    assert layout.xul == bundle / "Contents" / "MacOS" / "XUL"
    assert layout.autoconfig_cfg == bundle / "Contents" / "Resources" / "ufx.cfg"
    assert (
        layout.autoconfig_pref
        == bundle / "Contents" / "Resources" / "defaults" / "pref" / "autoconfig.js"
    )
