/* undetected_firefox parent-process AutoConfig hook.
 *
 * Runs with full chrome privileges during preference initialisation, before any
 * profile code. Placeholders are substituted by runtime.py.
 */
"use strict";

(() => {
  const AGENT_URL = "__UFX_AGENT_URL__";
  const MARIONETTE_CONTRACT = "__UFX_MARIONETTE_CONTRACT__";
  const SHIM_CLASS_ID = "__UFX_SHIM_CLASS_ID__";

  /* Load the content-process agent into the parent and every content process,
   * including ones spawned later. */
  try {
    Services.ppmm.loadProcessScript(AGENT_URL, true);
  } catch (e) {
    Services.prefs.setCharPref("ufx.agent.error", String(e));
  }

  /* ------------------------------------------------------------------ *
   * Certificate override support.
   *
   * Navigator::Webdriver() is not the only consumer of the Marionette and
   * Remote Agent contract IDs. nsCertOverrideService.cpp contains a
   * byte-for-byte identical helper:
   *
   *     static bool IsDebugger() {
   *       nsCOMPtr<nsIMarionette> marionette = do_GetService(NS_MARIONETTE_CONTRACTID);
   *       ...
   *     }
   *
   *     SetDisableAllSecurityChecksAndLetAttackersInterceptMyData(bool aDisable) {
   *       if (!(PR_GetEnv("XPCSHELL_TEST_PROFILE_DIR") || IsDebugger())) {
   *         return NS_ERROR_NOT_AVAILABLE;
   *       }
   *
   * The compiler emits one deduplicated literal for the contract ID, so the
   * binary patch that silences navigator.webdriver also disarms this gate, and
   * acceptInsecureCerts stops working.
   *
   * Setting XPCSHELL_TEST_PROFILE_DIR would satisfy the other half of the
   * condition, but that variable is read in several other places, some of them
   * web observable: it selects an alternative third-party-root code path in
   * Http3Session::Authenticated, enables a "mock_auth" HTTP authentication
   * scheme in nsHttpTransaction, and changes hardware video decoder
   * configuration in gfxPlatform::InitHardwareVideoConfig on macOS. Trading a
   * known signal for three unknown ones is a bad deal for this project.
   *
   * Instead, register a service under the *patched* contract ID that satisfies
   * nsIMarionette, and report running === true only for the duration of the
   * certificate service call. Three properties keep this safe:
   *
   *   1. It is registered in the parent process only. Web content runs in
   *      content processes, where the lookup still misses and
   *      navigator.webdriver is unconditionally false.
   *   2. The flag is armed synchronously around a single call and cleared in a
   *      finally block, so no other code can observe it armed.
   *   3. It is only installed when the caller explicitly asked for
   *      acceptInsecureCerts.
   * ------------------------------------------------------------------ */
  const wantInsecureCerts = (() => {
    try {
      return Services.prefs.getBoolPref("ufx.certificates.allow_insecure", false);
    } catch (e) {
      return false;
    }
  })();

  if (wantInsecureCerts) {
    try {
      let armed = false;

      const probe = {
        QueryInterface: ChromeUtils.generateQI(["nsIMarionette"]),
        get running() {
          return armed;
        },
      };

      const factory = {
        QueryInterface: ChromeUtils.generateQI(["nsIFactory"]),
        createInstance(a, b) {
          // The outer-object parameter was dropped in Firefox 89; accept both.
          return probe.QueryInterface(b === undefined ? a : b);
        },
      };

      Components.manager
        .QueryInterface(Ci.nsIComponentRegistrar)
        .registerFactory(
          Components.ID(SHIM_CLASS_ID),
          "undetected_firefox certificate probe shim",
          MARIONETTE_CONTRACT,
          factory
        );

      const module = ChromeUtils.importESModule(
        "chrome://remote/content/shared/webdriver/Certificates.sys.mjs"
      );
      const certificates = module.Certificates;
      for (const name of [
        "disableSecurityChecks",
        "enableSecurityChecks",
        "resetSecurityChecksForUserContext",
      ]) {
        const original = certificates[name];
        if (typeof original !== "function" || original.__ufxWrapped) {
          continue;
        }
        const wrapper = function (...args) {
          armed = true;
          try {
            return original.apply(this, args);
          } finally {
            armed = false;
          }
        };
        wrapper.__ufxWrapped = true;
        certificates[name] = wrapper;
      }
      Services.prefs.getDefaultBranch("").setBoolPref("ufx.certificates.shim", true);
    } catch (e) {
      Services.prefs.setCharPref("ufx.certificates.error", String(e));
    }
  }

  /* Drop the chrome-level "under remote control" cue. It is not reachable from
   * web content, but it shifts the URL bar layout, which is visible in
   * full-window screenshots and to anything doing OCR on them. */
  try {
    const stripCue = win => {
      try {
        win.document.documentElement.removeAttribute("remotecontrol");
      } catch (e) {}
    };
    Services.obs.addObserver({
      observe(subject, topic) {
        if (topic === "browser-delayed-startup-finished") {
          stripCue(subject);
          try {
            subject.setTimeout(() => stripCue(subject), 1000);
          } catch (e) {}
        }
      },
    }, "browser-delayed-startup-finished");
  } catch (e) {}

  /* Never let the patched copy update itself back to a stock binary. */
  try {
    lockPref("app.update.auto", false);
    lockPref("app.update.background.scheduling.enabled", false);
  } catch (e) {}

  Services.prefs.getDefaultBranch("").setBoolPref("ufx.agent.loaded", true);
})();
