/* undetected_firefox content-process agent.
 *
 * Loaded into the parent and every content process via
 * Services.ppmm.loadProcessScript() from AutoConfig.  It repairs the leaks that
 * Marionette itself introduces into the pages it drives.  Everything here runs
 * with chrome privileges, before any page script.
 */
"use strict";

(() => {
  const ATOM_EXPORT = "se_exportedFunctionSymbol";

  /* ------------------------------------------------------------------ *
   * 1. Selenium atom injection.
   *
   * Marionette runs the Selenium "atoms" (getVisibleText, isElementDisplayed)
   * in a sandbox built with `sandboxPrototype: win` and Xrays waived.  The
   * compiled atom wrapper ends with
   *
   *     Y[Z] = eb;  // Y === window, Z === "se_exportedFunctionSymbol"
   *
   * so every element.text / is_displayed() / click() writes a function onto the
   * real content window.  That write is an ordinary [[Set]], so a page can trap
   * it with an accessor on window and catch the driver red-handed the first
   * time it reads any element's text.
   *
   * The fix: install a non-enumerable own *data* property just before the atom
   * runs.  An own data property shadows any inherited accessor, so the page's
   * trap never fires, the atom still finds its function, and the slot is
   * restored to its original state immediately afterwards.
   * ------------------------------------------------------------------ */
  function windowOf(args) {
    for (const arg of args) {
      if (!arg || typeof arg !== "object") continue;
      try {
        if (arg.document && arg.location && arg.Object) return arg;
      } catch (e) {
        /* cross-compartment access can throw; keep looking */
      }
    }
    for (const arg of args) {
      try {
        if (arg && arg.ownerGlobal) return arg.ownerGlobal;
      } catch (e) {}
    }
    return null;
  }

  function shielded(win, run) {
    let target;
    try {
      target = Cu.waiveXrays(win);
    } catch (e) {
      return run();
    }
    let prior;
    try {
      prior = Object.getOwnPropertyDescriptor(target, ATOM_EXPORT);
      Object.defineProperty(target, ATOM_EXPORT, {
        value: undefined,
        writable: true,
        configurable: true,
        enumerable: false,
      });
    } catch (e) {
      // The page pinned the slot with a non-configurable accessor. Refusing to
      // run the atom is strictly better than tripping the trap.
      throw new Error("ufx: refusing to run instrumented atom on a trapped window");
    }
    try {
      return run();
    } finally {
      try {
        if (prior === undefined) {
          delete target[ATOM_EXPORT];
        } else {
          Object.defineProperty(target, ATOM_EXPORT, prior);
        }
      } catch (e) {}
    }
  }

  try {
    const { atom } = ChromeUtils.importESModule(
      "chrome://remote/content/marionette/atom.sys.mjs"
    );
    for (const name of Object.keys(atom)) {
      const original = atom[name];
      if (typeof original !== "function" || original.__ufxWrapped) continue;
      const wrapper = function (...args) {
        const win = windowOf(args);
        if (!win) return original.apply(this, args);
        return shielded(win, () => original.apply(this, args));
      };
      wrapper.__ufxWrapped = true;
      atom[name] = wrapper;
    }
  } catch (e) {
    /* Marionette not present in this build/process; nothing to shield. */
  }

  /* ------------------------------------------------------------------ *
   * 2. Injected-script provenance.
   *
   * evaluate.sandbox() defaults to Cu.evalInSandbox(src, sb, "1.8", "dummy file", 0).
   * Any Error.stack captured while a driver-injected script is on the stack
   * therefore contains a frame reading "@dummy file:28:273", which no real page
   * can produce.  Re-point the filename at the document being driven so the
   * frame is indistinguishable from ordinary page script.
   * ------------------------------------------------------------------ */
  try {
    const evaluateModule = ChromeUtils.importESModule(
      "chrome://remote/content/marionette/evaluate.sys.mjs"
    );
    const evaluate = evaluateModule.evaluate;
    if (evaluate && typeof evaluate.sandbox === "function" && !evaluate.sandbox.__ufxWrapped) {
      const original = evaluate.sandbox;
      const wrapper = function (sb, script, args = [], opts = {}) {
        if (!opts.file || opts.file === "dummy file") {
          let href = null;
          try {
            href = sb && sb.window && sb.window.location && sb.window.location.href;
          } catch (e) {}
          opts = Object.assign({}, opts, { file: href || "about:blank", line: 1 });
        }
        return original.call(this, sb, script, args, opts);
      };
      wrapper.__ufxWrapped = true;
      evaluate.sandbox = wrapper;
    }
  } catch (e) {}
})();
