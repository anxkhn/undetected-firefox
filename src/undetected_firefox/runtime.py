"""Installs the AutoConfig hook into a patched build.

AutoConfig is Mozilla's supported enterprise mechanism for running privileged
JavaScript at browser startup.  It gives us a stable, version-resilient place to
repair Marionette's own leaks without unpacking and repacking ``omni.ja``.
"""

import urllib.parse
from importlib import resources
from pathlib import Path

from . import patch
from .install import Layout

AUTOCONFIG_PREF = """// -*- mode: js; -*-
// Installed by undetected_firefox.
pref("general.config.filename", "ufx.cfg");
pref("general.config.obscure_value", 0);
pref("general.config.sandbox_enabled", false);
"""


def _asset(name: str) -> str:
    return resources.files(__package__).joinpath("assets", name).read_text(encoding="utf-8")


def agent_data_url() -> str:
    """The content-process agent, encoded as a self-contained data: URL.

    A ``file://`` URL would be simpler, but content processes run under an OS
    sandbox that may deny arbitrary filesystem reads.  A data: URL is always
    loadable and keeps the agent atomic with the config that references it.
    """
    source = _asset("agent.js")
    return "data:text/javascript;charset=utf-8," + urllib.parse.quote(source, safe="")


#: Fixed class ID for the parent-process certificate probe shim.  Generated
#: once; it must stay stable so a rebuilt profile keeps working.
SHIM_CLASS_ID = "{6f3a1d2c-8b4e-4f77-9a10-2c5be0d7a411}"


def render_config() -> str:
    """The AutoConfig script, with every placeholder substituted."""
    cfg = _asset("autoconfig.cfg.js")
    cfg = cfg.replace("__UFX_AGENT_URL__", agent_data_url())
    cfg = cfg.replace("__UFX_MARIONETTE_CONTRACT__", patch.NEUTERED_MARIONETTE_CID.decode("ascii"))
    cfg = cfg.replace("__UFX_SHIM_CLASS_ID__", SHIM_CLASS_ID)
    if "__UFX_" in cfg:
        leftover = [tok for tok in cfg.split() if "__UFX_" in tok]
        raise RuntimeError(f"unsubstituted AutoConfig placeholder: {leftover}")
    # The AutoConfig parser discards the first line of the .cfg unconditionally.
    return "// undetected_firefox\n" + cfg


def install(layout: Layout) -> tuple[Path, Path]:
    """Write the AutoConfig pair into a Firefox installation."""
    cfg = render_config()
    pref_path = layout.autoconfig_pref
    pref_path.parent.mkdir(parents=True, exist_ok=True)
    pref_path.write_text(AUTOCONFIG_PREF, encoding="utf-8")

    cfg_path = layout.autoconfig_cfg
    cfg_path.write_text(cfg, encoding="utf-8")
    return pref_path, cfg_path


def is_installed(layout: Layout) -> bool:
    return layout.autoconfig_pref.is_file() and layout.autoconfig_cfg.is_file()
