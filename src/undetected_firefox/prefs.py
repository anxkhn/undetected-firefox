"""Preference policy.

Two rules govern everything in this file:

1. **Do not set what geckodriver would set.**  Because the driver attaches with
   ``--connect-existing``, geckodriver never touches the profile, so none of
   ``testing/geckodriver/src/prefs.rs`` is applied.  Re-adding those values by
   hand would throw the advantage away.

2. **Do not "harden".**  Popular privacy pref lists are a fingerprint.  In
   particular ``privacy.resistFingerprinting`` does not hide the browser, it
   sorts it into a small, sharply-defined cohort with a UTC clock, two CPU
   cores, a window size rounded to 200x100 and ``screen.width ==
   window.innerWidth``.  Touching ``network.http.http2.*`` likewise produces an
   HTTP/2 SETTINGS frame that no stock Firefox emits.

What is left is the minimum needed to keep an automated profile stable and
quiet, plus a small number of corrections for genuine automation artefacts.
"""

from typing import Any

#: Applied to every profile.  None of these are observable from web content.
BASE: dict[str, Any] = {
    # The single most valuable preference in the file.  It disables the ~130
    # preferences that remote/shared/RecommendedPreferences.sys.mjs otherwise
    # applies at runtime, several of which *are* web-observable: the popup
    # blocker (dom.disable_open_during_load=false), the focus manager test mode
    # (document.hasFocus() always true), navigation rate limiting, user
    # activation tick requirements and successive dialog throttling.
    "remote.prefs.recommended": False,
    # Keep the patched copy from updating itself back to a stock binary.
    "app.update.auto": False,
    "app.update.background.scheduling.enabled": False,
    "app.update.checkInstallTime": False,
    # First-run and shutdown noise.  Chrome-level only.
    "browser.shell.checkDefaultBrowser": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": False,
    "browser.warnOnQuit": False,
    "browser.tabs.warnOnClose": False,
    "browser.sessionstore.resume_from_crash": False,
    "datareporting.policy.dataSubmissionPolicyBypassNotification": True,
    "toolkit.telemetry.reportingpolicy.firstRun": False,
    "browser.uitour.enabled": False,
    "browser.contentblocking.report.hide_vpn_banner": True,
    "browser.newtabpage.activity-stream.showSponsoredTopSites": False,
    # Explicitly *off*.  RFP is a detection signal, not a defence.
    "privacy.resistFingerprinting": False,
    "privacy.fingerprintingProtection": False,
    # navigator.pdfViewerEnabled must stay true and navigator.plugins must keep
    # its five synthetic PDF entries; a Firefox without them is anomalous.
    "pdfjs.disabled": False,
}

#: Sending telemetry from an automated profile is usually undesirable, but the
#: absence of Firefox's background chatter is itself observable to anyone with
#: network-level visibility.  Opt-in, and deliberately narrow: Remote Settings,
#: Safe Browsing and captive-portal probes are left alone so the traffic profile
#: still looks like a browser.
QUIET_TELEMETRY: dict[str, Any] = {
    "datareporting.healthreport.uploadEnabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.unified": False,
    "toolkit.telemetry.archive.enabled": False,
}

#: Headless Firefox routes LookAndFeel through the headless backend, which
#: reports PointerCapabilities::None.  That makes
#: ``matchMedia('(pointer: none)')`` match, which no desktop browser does, and
#: is a one-line headless detector.  These are the pref overrides for
#: LookAndFeel::IntID::PrimaryPointerCapabilities / AllPointerCapabilities;
#: 6 == Fine | Hover.
HEADLESS_REPAIR: dict[str, Any] = {
    "ui.primaryPointerCapabilities": 6,
    "ui.allPointerCapabilities": 6,
}

#: Preferences that must never be written, with the reason.  Used by `ufx audit`
#: to flag a profile that some other layer has contaminated.
FORBIDDEN: dict[str, str] = {
    "focusmanager.testmode": "document.hasFocus() becomes unconditionally true",
    "dom.disable_open_during_load": "disables the popup blocker; trivially probed",
    "dom.permissions.testing.enabled": "bypasses OS-level permission state",
    "dom.navigation.navigationRateLimit.count": "removes navigation rate limiting",
    "dom.input_events.security.minNumTicks": "removes user-activation gating",
    "dom.input_events.security.minTimeElapsedInMS": "removes user-activation gating",
    "dom.successive_dialog_time_limit": "removes the repeated-dialog throttle",
    "dom.screenorientation.allow-lock": "allows orientation lock outside fullscreen",
    "privacy.resistFingerprinting": "RFP is a cohort marker, not camouflage",
    "general.useragent.override": "desynchronises the UA from the HTTP header stack",
    "browser.dom.window.dump.enabled": "geckodriver marker",
    "devtools.console.stdout.chrome": "geckodriver marker",
    "geo.provider.testing": "geckodriver marker",
    "media.gmp-manager.updateEnabled": "geckodriver marker; also breaks Widevine",
    "network.http.prompt-temp-redirect": "geckodriver marker",
    "services.settings.server": "geckodriver marker; kills Remote Settings traffic",
    "network.sntp.pools": "geckodriver marker",
    "app.normandy.api_url": "geckodriver marker",
    "hangmonitor.timeout": "geckodriver marker",
    "dom.ipc.reportProcessHangs": "geckodriver marker",
}


def build(
    *,
    marionette_port: int,
    headless: bool = False,
    quiet_telemetry: bool = True,
    accept_insecure_certs: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    prefs: dict[str, Any] = dict(BASE)
    if quiet_telemetry:
        prefs.update(QUIET_TELEMETRY)
    if headless:
        prefs.update(HEADLESS_REPAIR)
    if accept_insecure_certs:
        # Read by the AutoConfig hook, which then registers a parent-process
        # nsIMarionette shim under the patched contract ID so that
        # nsCertOverrideService's IsDebugger() gate can be satisfied for exactly
        # the duration of the certificate service call. See assets/autoconfig.cfg.js.
        prefs["ufx.certificates.allow_insecure"] = True
    prefs["marionette.port"] = marionette_port
    if extra:
        prefs.update(extra)
    return prefs


def render(prefs: dict[str, Any]) -> str:
    import json

    lines = ["// Generated by undetected_firefox. Do not edit."]
    for key in sorted(prefs):
        lines.append(f"user_pref({json.dumps(key)}, {json.dumps(prefs[key])});")
    return "\n".join(lines) + "\n"


RFP = "privacy.resistFingerprinting"


def audit(prefs: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (pref, reason) for every forbidden preference present.

    ``privacy.resistFingerprinting`` is special-cased: the default set contains
    it with the value ``False``, which is the desired state, so only an enabled
    value is a finding.
    """
    findings = [(k, FORBIDDEN[k]) for k in prefs if k in FORBIDDEN and k != RFP]
    if prefs.get(RFP):
        findings.append((RFP, FORBIDDEN[RFP]))
    return findings
