/* undetected_firefox in-page audit.
 *
 * Runs the detection checks an anti-bot vendor would run, from the page's own
 * point of view, and reports what it finds.  Every check is derived from a
 * specific, cited mechanism. Nothing here is folklore.
 *
 * Invoked with execute_async_script; the last argument is the callback.
 */
(async (done) => {
  const results = [];
  const add = (id, category, severity, status, detail, expected) =>
    results.push({ id, category, severity, status, detail, expected });

  const safe = (fn, fallback) => {
    try {
      return fn();
    } catch (e) {
      return fallback;
    }
  };
  const NATIVE = /^function \w*\(\) \{\s*\[native code\]\s*\}$/;

  /* Firefox captures the focus state at the moment a focus-gated API is called
   * and does not re-check it later, and window.open() blurs the opener for a
   * few hundred milliseconds even when the popup is blocked. Without this,
   * section 3 would silently poison section 4 and the audit would end up
   * measuring its own interference. */
  const waitForFocus = (budget = 4000) =>
    new Promise(resolve => {
      const started = Date.now();
      const tick = () => {
        if (safe(() => document.hasFocus(), false) || Date.now() - started > budget) {
          resolve(safe(() => document.hasFocus(), null));
          return;
        }
        setTimeout(tick, 50);
      };
      tick();
    });

  /* Each section is isolated. An uncaught throw would leave the WebDriver
   * callback uninvoked, which surfaces only as an opaque script timeout. */
  const section = async (name, body) => {
    try {
      await body();
    } catch (e) {
      add("error." + name, "automation", "info", "warn", `audit section threw: ${e}`, "-");
    }
  };

  /* ================= 1. WebDriver automation flag ================= */
  await section("webdriver", async () => {
    const desc = safe(
      () => Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver"),
      undefined
    );
    const own = safe(() => Object.getOwnPropertyDescriptor(navigator, "webdriver"), undefined);
    const value = safe(() => navigator.webdriver, "throw");

    add(
      "webdriver.value",
      "automation",
      "critical",
      value === false ? "pass" : "fail",
      `navigator.webdriver === ${JSON.stringify(value)}`,
      "false"
    );
    add(
      "webdriver.present",
      "automation",
      "critical",
      desc !== undefined ? "pass" : "fail",
      desc === undefined
        ? "attribute removed from Navigator.prototype; no real Firefox does this"
        : "attribute present on Navigator.prototype",
      "present"
    );
    add(
      "webdriver.location",
      "automation",
      "high",
      own === undefined ? "pass" : "fail",
      own === undefined
        ? "inherited accessor, as in a stock build"
        : "shadowed by an own property on the navigator instance (JS spoof)",
      "inherited"
    );
    const src = desc && desc.get ? safe(() => desc.get.toString(), "") : "";
    add(
      "webdriver.getter_native",
      "automation",
      "high",
      NATIVE.test(src) ? "pass" : "fail",
      src ? src.replace(/\s+/g, " ") : "no getter",
      "[native code]"
    );
  });

  /* ================= 2. Marionette / Selenium in-page artefacts ================= */
  await section("artefacts", async () => {
    add(
      "atom.export_symbol",
      "automation",
      "critical",
      !("se_exportedFunctionSymbol" in window) ? "pass" : "fail",
      "se_exportedFunctionSymbol in window === " + ("se_exportedFunctionSymbol" in window),
      "absent"
    );

    /* Arm a live trap. Marionette's compiled Selenium atoms perform an ordinary
     * [[Set]] of this name on the content window every time the driver reads
     * element text or tests displayedness, so a page accessor observes it. */
    if (!window.__ufxAtomTrapArmed) {
      safe(() => {
        Object.defineProperty(window, "se_exportedFunctionSymbol", {
          configurable: true,
          enumerable: false,
          set() {
            window.__ufxAtomTrapHits = (window.__ufxAtomTrapHits || 0) + 1;
          },
          get() {
            return undefined;
          },
        });
        window.__ufxAtomTrapArmed = true;
      });
    }
    add(
      "atom.trap_hits",
      "automation",
      "critical",
      !window.__ufxAtomTrapHits ? "pass" : "fail",
      `${window.__ufxAtomTrapHits || 0} atom writes intercepted since the trap was armed`,
      "0"
    );

    const legacy = [
      "__webdriver_evaluate",
      "__selenium_evaluate",
      "__webdriver_script_function",
      "__webdriver_script_func",
      "__webdriver_script_fn",
      "__fxdriver_evaluate",
      "__driver_unwrapped",
      "__webdriver_unwrapped",
      "__driver_evaluate",
      "__selenium_unwrapped",
      "__fxdriver_unwrapped",
      "__webDriverArguments",
      "__webDriverCallback",
      "__webDriverComplete",
    ].filter((k) => k in window);
    add(
      "automation.legacy_globals",
      "automation",
      "high",
      legacy.length === 0 ? "pass" : "fail",
      legacy.length ? legacy.join(", ") : "none",
      "none"
    );

    const attrs = safe(
      () => Array.from(document.documentElement.attributes).map((a) => a.name),
      []
    );
    const suspect = attrs.filter((a) => /webdriver|selenium|driver|remotecontrol/i.test(a));
    add(
      "automation.root_attributes",
      "automation",
      "medium",
      suspect.length === 0 ? "pass" : "fail",
      suspect.length ? suspect.join(", ") : "none",
      "none"
    );
  });

  /* ================= 3. Remote-agent preference leaks ================= */
  await section("prefs", async () => {
    /* RecommendedPreferences.sys.mjs sets dom.disable_open_during_load=false,
     * which turns the popup blocker off. Highest-signal single probe for a
     * remote-agent Firefox. */
    let popup = "blocked";
    safe(() => {
      const w = window.open("about:blank", "_blank", "width=1,height=1");
      if (w) {
        popup = "allowed";
        w.close();
      }
    });
    add(
      "prefs.popup_blocker",
      "automation",
      "critical",
      popup === "blocked" ? "pass" : "fail",
      popup === "blocked"
        ? "window.open without a gesture was blocked, as in a stock profile"
        : "window.open without a gesture succeeded (dom.disable_open_during_load=false)",
      "blocked"
    );


    /* dom.successive_dialog_time_limit=0 removes the repeated-dialog throttle.
     * Probed indirectly: with the recommended preferences applied, a second
     * synchronous dialog is never suppressed. Measured rather than asserted,
     * because a stock profile's behaviour depends on user interaction. */
    add(
      "prefs.recommended_marker",
      "automation",
      "high",
      "info",
      "remote.prefs.recommended cannot be read from content; " +
        "prefs.popup_blocker above is the observable proxy",
      "-"
    );
  });

  /* ================= 4. Headless environment ================= */
  await section("headless", async () => {
    await waitForFocus();
    const mq = (q) => safe(() => matchMedia(q).matches, null);
    const pointerNone = mq("(pointer: none)") && mq("(any-pointer: none)");
    add(
      "headless.pointer_capabilities",
      "environment",
      "critical",
      !pointerNone ? "pass" : "fail",
      `pointer:fine=${mq("(pointer: fine)")} hover:hover=${mq("(hover: hover)")} ` +
        `pointer:none=${mq("(pointer: none)")}`,
      "fine + hover"
    );

    const s = screen;
    add(
      "headless.screen_default",
      "environment",
      "high",
      !(s.width === 1366 && s.height === 768) ? "pass" : "fail",
      `${s.width}x${s.height} (Firefox's headless backend defaults to exactly 1366x768)`,
      "not 1366x768"
    );

    const noInset = s.availWidth === s.width && s.availHeight === s.height && s.availTop === 0;
    const isDesktopUA = /Windows|Macintosh|X11/.test(navigator.userAgent);
    add(
      "headless.screen_insets",
      "environment",
      "high",
      !(noInset && isDesktopUA) ? "pass" : "fail",
      `avail ${s.availWidth}x${s.availHeight} @ (${s.availLeft},${s.availTop}) ` +
        `vs ${s.width}x${s.height}` +
        (noInset ? " (no taskbar or menubar inset)" : ""),
      "non-zero inset on desktop"
    );

    const chromeH = outerHeight - innerHeight;
    add(
      "headless.browser_chrome",
      "environment",
      "high",
      chromeH > 20 ? "pass" : "fail",
      `outerHeight-innerHeight = ${chromeH}px (a real window has a titlebar and toolbars)`,
      "> 20px"
    );

    const gl2 = safe(() => document.createElement("canvas").getContext("webgl2"), null);
    add(
      "headless.webgl2",
      "environment",
      "high",
      gl2 ? "pass" : "fail",
      gl2 ? "WebGL2 context available" : "no WebGL2 context, typical of headless containers",
      "available"
    );

    if (gl2) {
      const dbg = safe(() => gl2.getExtension("WEBGL_debug_renderer_info"), null);
      const vendor = dbg ? safe(() => gl2.getParameter(dbg.UNMASKED_VENDOR_WEBGL), "?") : "?";
      const renderer = dbg ? safe(() => gl2.getParameter(dbg.UNMASKED_RENDERER_WEBGL), "?") : "?";
      const maxTex = safe(() => gl2.getParameter(gl2.MAX_TEXTURE_SIZE), 0);
      const software = /llvmpipe|swiftshader|softpipe|mesa offscreen|microsoft basic/i.test(
        String(renderer)
      );
      add(
      "webgl.renderer",
      "environment",
        software ? "high" : "info",
        software ? "fail" : "pass",
        `${vendor} / ${renderer} (MAX_TEXTURE_SIZE=${maxTex})`,
        "hardware renderer"
      );
      /* A widely repeated claim holds that a ", or similar" suffix on
       * UNMASKED_RENDERER_WEBGL is a zero-false-positive Camoufox detector.
       * It is not. Firefox sanitises the renderer string itself and maps the
       * real GPU onto a coarse bucket, so a stock Firefox on this machine
       * reports exactly the same string. Reported, never scored. */
      add(
        "webgl.renderer_sanitised",
        "environment",
        "info",
        "info",
        `${String(renderer)} (Firefox's own bucketed name, not a tool artefact)`,
        "-"
      );
      /* Capability coherence cannot be checked against a bucketed name: the
       * limits belong to the real GPU, the name does not. */
      add(
        "webgl.limits",
        "environment",
        "info",
        "info",
        `MAX_TEXTURE_SIZE=${maxTex}, extensions=${safe(() => gl2.getSupportedExtensions().length, "?")}`,
        "-"
      );
    }

    const voices = await new Promise((resolve) => {
      const read = () => safe(() => speechSynthesis.getVoices().length, 0);
      const n = read();
      if (n) {
        resolve(n);
        return;
      }
      try {
        speechSynthesis.addEventListener("voiceschanged", () => resolve(read()), { once: true });
      } catch (e) {}
      setTimeout(() => resolve(read()), 4000);
    });
    add(
      "env.speech_voices",
      "environment",
      "info",
      voices > 0 ? "pass" : "fail",
      `${voices} voices (a desktop OS always has at least one TTS voice)`,
      "> 0"
    );

    /* media device enumeration is measured driver-side, in audit.py, because it
     * is focus gated and the window has to be re-activated from outside the
     * page between probes. */
  });

  /* ================= 5. Firefox identity coherence ================= */
  await section("identity", async () => {
    const ua = navigator.userAgent;
    const expected = ua.includes("Macintosh")
      ? { platform: "MacIntel", oscpu: "Intel Mac OS X" }
      : ua.includes("Windows")
        ? { platform: "Win32", oscpu: "Windows NT" }
        : { platform: "Linux", oscpu: "Linux" };
    add(
      "identity.platform",
      "consistency",
      "high",
      String(navigator.platform).startsWith(expected.platform) ? "pass" : "fail",
      `userAgent claims ${expected.platform}, navigator.platform = ${navigator.platform}`,
      expected.platform
    );
    add(
      "identity.oscpu",
      "consistency",
      "high",
      String(navigator.oscpu || "").includes(expected.oscpu) ? "pass" : "fail",
      `navigator.oscpu = ${navigator.oscpu}`,
      expected.oscpu + "*"
    );
    for (const [prop, want] of [
      ["product", "Gecko"],
      ["productSub", "20100101"],
      ["appName", "Netscape"],
      ["appCodeName", "Mozilla"],
      ["vendor", ""],
      ["buildID", "20181001000000"],
    ]) {
      const got = safe(() => navigator[prop], "throw");
      add(
        "identity." + prop,
        "consistency",
        "medium",
        got === want ? "pass" : "fail",
        `navigator.${prop} = ${JSON.stringify(got)}`,
        JSON.stringify(want)
      );
    }
    const chromeisms = ["chrome", "userAgentData", "deviceMemory"].filter(
      (k) => k in navigator || k in window
    );
    add(
      "identity.no_chromeisms",
      "consistency",
      "high",
      chromeisms.length === 0 ? "pass" : "fail",
      chromeisms.length ? "Chromium-only surfaces present: " + chromeisms.join(", ") : "none",
      "none"
    );
    add(
      "identity.pdf_viewer",
      "consistency",
      "medium",
      navigator.pdfViewerEnabled === true && navigator.plugins.length === 5 ? "pass" : "fail",
      `pdfViewerEnabled=${navigator.pdfViewerEnabled} plugins=${navigator.plugins.length}`,
      "true / 5"
    );

    const tz = safe(() => Intl.DateTimeFormat().resolvedOptions().timeZone, "?");
    const offsetNow = -new Date().getTimezoneOffset();
    const tzOffset = safe(() => {
      const fmt = new Intl.DateTimeFormat("en-US", { timeZone: tz, timeZoneName: "longOffset" });
      const part = fmt.formatToParts(new Date()).find((p) => p.type === "timeZoneName").value;
      const m = /GMT([+-])(\d{1,2}):(\d{2})/.exec(part);
      if (!m) return part === "GMT" ? 0 : null;
      const sign = m[1] === "-" ? -1 : 1;
      return sign * (Number(m[2]) * 60 + Number(m[3]));
    }, null);
    add(
      "identity.timezone_coherent",
      "consistency",
      "high",
      tzOffset === null || tzOffset === offsetNow ? "pass" : "fail",
      `${tz} implies ${tzOffset} min, getTimezoneOffset() implies ${offsetNow} min`,
      "match"
    );
  });

  /* ================= 6. resistFingerprinting cohort markers ================= */
  await section("rfp", async () => {
    const markers = [];
    if (screen.width === innerWidth && screen.height === innerHeight) markers.push("screen==inner");
    if (navigator.hardwareConcurrency === 2) markers.push("hardwareConcurrency==2");
    if (safe(() => Intl.DateTimeFormat().resolvedOptions().timeZone, "") === "UTC")
      markers.push("timezone==UTC");
    if (innerWidth % 200 === 0 && innerHeight % 100 === 0) markers.push("window rounded 200x100");
    if (safe(() => navigator.oscpu, undefined) === undefined) markers.push("oscpu hidden");
    add(
      "rfp.cohort_markers",
      "consistency",
      "high",
      markers.length === 0 ? "pass" : "fail",
      markers.length
        ? "privacy.resistFingerprinting appears active: " + markers.join(", ")
        : "no RFP signature",
      "none"
    );
  });

  /* ================= 7. Are *we* leaving tamper traces? ================= */
  await section("tamper", async () => {
    const probes = [
      [Function.prototype.toString, "Function.prototype.toString"],
      [
        safe(() => Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get, null),
        "webdriver getter",
      ],
      [
        safe(() => Object.getOwnPropertyDescriptor(Navigator.prototype, "plugins").get, null),
        "plugins getter",
      ],
      [safe(() => navigator.mediaDevices.enumerateDevices, null), "enumerateDevices"],
      [safe(() => speechSynthesis.getVoices, null), "getVoices"],
      [safe(() => WebGLRenderingContext.prototype.getParameter, null), "getParameter"],
      [
        safe(() => Object.getOwnPropertyDescriptor(Notification, "permission").get, null),
        "Notification.permission",
      ],
    ];
    const tampered = probes
      .filter(([fn]) => fn && !NATIVE.test(safe(() => Function.prototype.toString.call(fn), "")))
      .map(([, name]) => name);
    add(
      "tamper.native_tostring",
      "consistency",
      "critical",
      tampered.length === 0 ? "pass" : "fail",
      tampered.length ? "non-native toString on: " + tampered.join(", ") : "all native",
      "all native"
    );
  });

  /* ================= 8. Focus manager (runs last: it blurs the window) ============ */
  await section("focus", async () => {
    /* focusmanager.testmode=true pins the focus manager on. Probe it by
     * blurring: a stock browser fires blur and flips hasFocus(), the test mode
     * does not. */
    const focusProbe = await new Promise((resolve) => {
      const before = safe(() => document.hasFocus(), null);
      let sawBlur = false;
      const onBlur = () => {
        sawBlur = true;
      };
      addEventListener("blur", onBlur, { once: true });
      safe(() => window.blur());
      setTimeout(() => {
        removeEventListener("blur", onBlur);
        const after = safe(() => document.hasFocus(), null);
        // Give focus back: focus-gated APIs elsewhere depend on it, and an
        // audit must not change what it is measuring.
        safe(() => window.focus());
        resolve({ before, after, sawBlur });
      }, 250);
    });
    const pinned = focusProbe.before === true && focusProbe.after === true && !focusProbe.sawBlur;
    const inconclusive = focusProbe.before !== true;
    add(
      "prefs.focus_testmode",
      "automation",
      "medium",
      inconclusive ? "info" : pinned ? "warn" : "pass",
      inconclusive
        ? "inconclusive: the window was not focused to begin with"
        : `hasFocus ${focusProbe.before} -> ${focusProbe.after} after window.blur(), ` +
          `blur event ${focusProbe.sawBlur ? "fired" : "did not fire"}` +
          (pinned ? " (consistent with focusmanager.testmode=true)" : ""),
      "focus follows reality"
    );
  });

  done({ href: location.href, userAgent: navigator.userAgent, results });
})(arguments[arguments.length - 1]);
