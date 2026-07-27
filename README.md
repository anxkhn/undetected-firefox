# undetected_firefox

[![ci](https://github.com/anxkhn/undetected-firefox/actions/workflows/ci.yml/badge.svg)](https://github.com/anxkhn/undetected-firefox/actions/workflows/ci.yml)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![license](https://img.shields.io/badge/license-MPL--2.0-brightgreen)](LICENSE)

A surgically patched, Marionette-driven Firefox that does not know it is being
controlled.

```python
from undetected_firefox import Firefox

with Firefox() as driver:
    driver.get("https://example.com")
    assert driver.execute_script("return navigator.webdriver") is False
```

> [!NOTE]
> **Summary.** `navigator.webdriver` reports `true` under automation because
> `Navigator::Webdriver()` resolves the contract ID
> `@mozilla.org/remote/marionette;1` and asks the resulting service whether it is
> running. No preference controls this: `dom.webdriver.enabled` was deleted in
> Firefox 88. This project corrupts that one string literal inside a
> copy-on-write clone of the installed Firefox, so the lookup misses and the
> function falls through to `return false`, leaving the attribute present on
> `Navigator.prototype` behind a getter that still serialises as `[native code]`.
> Three further leaks are closed: geckodriver's roughly 180 preferences, dropped
> by attaching with `--connect-existing` and disabling
> `remote.prefs.recommended`; the `window.se_exportedFunctionSymbol` assignment
> that Marionette's compiled Selenium atoms perform on the live content window
> during every `element.text`, `is_displayed` and `click`; and the `"dummy file"`
> source name that `Cu.evalInSandbox` stamps onto stack traces from injected
> scripts. The two prior projects of this name blank every occurrence of the
> ASCII string `webdriver` instead, which renames the WebIDL binding: the
> attribute becomes `undefined` and vanishes from the prototype, a stronger
> signal than the `true` it replaced. Results are reported as a diff against an
> unmodified Firefox driven by an unmodified geckodriver on the same host,
> corroborated by four public detectors, and the patch is re-planned and
> re-verified against the shipped `libxul.so`, `xul.dll` and `XUL` by CI on every
> push. Intended for anti-bot evaluation, security research and authorised
> automation.

Measured on Firefox 153.0, geckodriver 0.37.1, macOS 26 arm64.

| signal | stock Firefox + stock geckodriver | this |
| --- | --- | --- |
| `navigator.webdriver` | `true` | `false` |
| `'webdriver' in navigator` | `true` | `true` |
| `Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver')` | present | present |
| `descriptor.get.toString()` | `function webdriver() { [native code] }` | unchanged |
| own property on the `navigator` instance | none | none |
| Selenium atom writes to `window` per `element.text` | 1 | 0 |
| popup blocker | disabled | enabled |
| injected `Error.stack` filename | `dummy file` | the page URL |
| `acceptInsecureCerts` | works | works |
| self-audit score | 0.747 | 1.000 |

Verdicts from four independently maintained public detectors, same machine, same
session, run by `ufx suite`:

| detector | check | stock | this |
| --- | --- | --- | --- |
| [bot.sannysoft.com](https://bot.sannysoft.com/) | WebDriver (New) | FAIL | OK |
| [bot.incolumitas.com](https://bot.incolumitas.com/) | `intoli.webDriver` | FAIL | OK |
| [bot.incolumitas.com](https://bot.incolumitas.com/) | `fpscanner.WEBDRIVER` | FAIL | OK |
| [bot.incolumitas.com](https://bot.incolumitas.com/) | `new.webdriverPresent` | FAIL | OK |
| [CreepJS](https://abrahamjuliot.github.io/creepjs/) | headless | 33% | 0% |
| [CreepJS](https://abrahamjuliot.github.io/creepjs/) | stealth | 0% | 0% |
| [browserscan.net](https://www.browserscan.net/bot-detection) | verdict | Robot | Normal |

The CreepJS "stealth" row is the one worth reading twice. It measures detected
tampering, not automation. Removing a signal is easy. Removing it without
leaving the fingerprint of a tool that removes signals is the actual problem.

Two verdicts remain FAIL and are reported as expected rather than hidden:
`sannysoft` "Chrome (New)" and `incolumitas` `intoli.webDriverAdvanced`. Both
are Chromium-only checks. The latter is literally
`webDriverAdvanced = !window.chrome ? 'FAIL' : 'OK'` in the page source, so
every Firefox on earth fails it, including a stock one.

---

## Contents

1. [What "Marionette-driven" means](#what-marionette-driven-means)
2. [Why another one of these](#why-another-one-of-these)
3. [How it works](#how-it-works)
4. [Platform support](#platform-support)
5. [The audit is differential and adversarial](#the-audit-is-differential-and-adversarial)
6. [Install](#install)
7. [Command line](#command-line)
8. [Python API](#python-api)
9. [Known limitations](#known-limitations)
10. [Tests and CI](#tests-and-ci)
11. [References](#references)

---

## What "Marionette-driven" means

Marionette is Firefox's own remote control protocol, built into the browser and
maintained in-tree under [`remote/marionette/`](https://searchfox.org/mozilla-central/source/remote/marionette).
It is not something geckodriver adds. Start Firefox with `-marionette` and it
opens a TCP socket and speaks netstring-framed JSON on it:

```
57:{"applicationType":"gecko","marionetteProtocol":3}
```

geckodriver is a translator and nothing more. It accepts W3C WebDriver requests
over HTTP from Selenium and re-emits them as Marionette commands.

```mermaid
flowchart LR
    subgraph host["your machine"]
        py["Python<br/>undetected_firefox.Firefox"]
        gd["geckodriver<br/>--connect-existing"]
    end
    subgraph browser["patched Firefox"]
        parent["parent process<br/>Marionette server<br/>AutoConfig hook"]
        content["content process<br/>agent.js + the web page"]
    end
    py -->|"W3C WebDriver<br/>JSON over HTTP"| gd
    gd -->|"Marionette<br/>netstring JSON over TCP"| parent
    parent <-->|"JSWindowActor IPC"| content
```

So "Marionette-driven" means the thing under automation is a **real Firefox
being driven through its native protocol**. It is not a fork, not a
reimplementation, not CDP, and not a headless shell. That is the whole reason
the hard-to-fake layers come out right for free: the NSS TLS ClientHello, the
HTTP/2 SETTINGS frame and PRIORITY tree, the font stack, the codec support and
the compositor are all genuinely Firefox's, and none of them change under
geckodriver.

It also defines the problem. Because Marionette is what is running:

- `navigator.webdriver` returns `true`, since `Navigator::Webdriver()` asks the
  Marionette service whether it is running.
- Reading an element's text runs a compiled Selenium fragment inside a sandbox
  whose prototype is the live content window, which leaks a variable onto the
  page.
- Injected scripts are evaluated with the source filename `"dummy file"`.

Everything in this project follows from those three facts.

---

## Why another one of these

Two projects already carry the name `undetected_geckodriver`:

- [bytexenon/undetected_geckodriver](https://github.com/bytexenon/undetected_geckodriver),
  Python, published to PyPI as `undetected-geckodriver`.
- [coleleavitt/undetected_geckodriver](https://github.com/coleleavitt/undetected_geckodriver),
  Rust.

Both replace every occurrence of the ASCII string `webdriver` inside `libxul`
with random bytes. bytexenon's
[`constants.py`](https://github.com/bytexenon/undetected_geckodriver/blob/main/undetected_geckodriver/constants.py)
sets `TO_REPLACE_STRING = b"webdriver"`; coleleavitt's `src/main.rs` carries the
same string in its `WebdriverDetector` pattern list. coleleavitt's README
additionally recommends `user_pref("dom.webdriver.enabled", false)`.

Both approaches are broken on any current Firefox, for two reasons that are
cheap to verify.

### `dom.webdriver.enabled` has not existed since Firefox 88

It was removed in 2021 by
[bug 1632821](https://bugzilla.mozilla.org/show_bug.cgi?id=1632821), "navigator.webdriver
should no longer depend on the marionette.enabled preference". The shipped
binary confirms it:

```console
$ strings -a /Applications/Firefox.app/Contents/MacOS/XUL | grep -c dom.webdriver.enabled
0
```

Setting it writes a dead entry into `about:config` and changes nothing.

### Renaming the `webdriver` string is worse than doing nothing

The WebIDL attribute carries no preference gate at all. From
[`dom/webidl/Navigator.webidl`](https://searchfox.org/mozilla-central/source/dom/webidl/Navigator.webidl):

```webidl
Navigator includes NavigatorAutomationInformation;

// https://w3c.github.io/webdriver/webdriver-spec.html#interface
interface mixin NavigatorAutomationInformation {
  [Constant, Cached]
  readonly attribute boolean webdriver;
};
```

There is no `[Pref=...]`, no `[Func=...]`, no `[ChromeOnly]`. Corrupting the
binding string does not make the flag report `false`, it deletes the attribute.
A genuine Firefox always exposes `navigator.webdriver` with the value `false`, so
a browser where it is `undefined` and missing from `Navigator.prototype` is more
conspicuous than one where it is `true`. One line catches it:

```js
if (!Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver')) flag();
```

Neither project addresses geckodriver's preference set, the Selenium atom
injection, or the injected script provenance, all of which are described below.

---

## How it works

### 1. The binary patch

`navigator.webdriver` is not derived from a preference. It comes from two live
XPCOM service lookups in
[`dom/base/Navigator.cpp`](https://searchfox.org/mozilla-central/source/dom/base/Navigator.cpp):

```cpp
/* static */
bool Navigator::Webdriver() {
#ifdef ENABLE_WEBDRIVER
  nsCOMPtr<nsIMarionette> marionette = do_GetService(NS_MARIONETTE_CONTRACTID);
  if (marionette) {
    bool marionetteRunning = false;
    marionette->GetRunning(&marionetteRunning);
    if (marionetteRunning) {
      return true;
    }
  }

  nsCOMPtr<nsIRemoteAgent> agent = do_GetService(NS_REMOTEAGENT_CONTRACTID);
  if (agent) {
    bool remoteAgentRunning = false;
    agent->GetRunning(&remoteAgentRunning);
    if (remoteAgentRunning) {
      return true;
    }
  }
#endif

  return false;
}
```

The contract IDs are defined in
[`remote/components/nsIMarionette.idl`](https://searchfox.org/mozilla-central/source/remote/components/nsIMarionette.idl):

```c
#define NS_MARIONETTE_CONTRACTID "@mozilla.org/remote/marionette;1"
```

So the patch corrupts the C string literal that is handed to `do_GetService`.
The lookup misses, the function falls through to `return false`, and the
attribute keeps its identity intact: present, inherited from
`Navigator.prototype`, backed by a getter whose `toString()` is still
`[native code]`, and with no own property shadowing it on the instance.

Replacements preserve length. `;1` becomes `;0`, a contract ID version Gecko
never ships, so nothing relocates and no offset shifts. On the official Linux
build the entire patch is two bytes.

#### Telling the two copies apart

Each contract ID appears in the binary twice. The second copy lives inside the
static XPCOM component registry blob generated into `StaticComponents.cpp`,
which is how Marionette registers in the first place.

> [!WARNING]
> Patching the registry copy unregisters Marionette, and the browser then cannot
> be driven at all. Getting this wrong is not a cosmetic failure, and neither
> failure mode announces itself at runtime: patch the wrong copy and the driver
> hangs, patch nothing and `navigator.webdriver` stays `true`.

```mermaid
flowchart TD
    A["an occurrence of<br/>@mozilla.org/remote/marionette;1"] --> B{"inside an<br/>executable section?"}
    B -->|yes| R1["reject"]
    B -->|no| C{"immediately preceded by<br/>m-marionette or m-remote?"}
    C -->|yes| R2["reject<br/>this is the component registry"]
    C -->|no| D{"Mach-O, and not in<br/>__TEXT,__cstring?"}
    D -->|yes| R3["reject"]
    D -->|no| E{"NUL delimited<br/>on both sides?"}
    E -->|no| R4["reject<br/>substring of a longer string"]
    E -->|yes| P["patch<br/>;1 becomes ;0"]
```

Three candidate discriminators exist. Measurement, not assumption, decided which
are load bearing:

**Registry markers (universal, load bearing).** In the registry blob each
contract ID is immediately preceded by its command line handler category key,
`m-marionette` or `m-remote`. Verified on Firefox 153 for Mach-O, ELF and PE.
This is the only discriminator that works on every platform.

**Section type (Mach-O only).** On Mach-O the literal pool is a section tagged
`S_CSTRING_LITERALS` (`__TEXT,__cstring`) and the registry blob lands in
`__TEXT,__const`. On ELF this is useless: the linker merges the string pool into
the output `.rodata` section, which carries `SHF_STRINGS` and contains both
copies:

```
.rodata   kind=cstring  off=0x52000 size=37269013
@mozilla.org/remote/marionette;1   @0xd123ad   in .rodata(cstring)   <- Navigator.cpp literal
@mozilla.org/remote/marionette;1   @0x11f8dac  in .rodata(cstring)   <- registry blob
```

**Adjacency (not portable, discarded).** On Mach-O the compiler emits the two
contract IDs consecutively, which makes the pair look like a tempting signature.
On the official Linux build they are 3.6 MB apart. An early version of this
patcher required the adjacent pair and would have failed to build on Linux
entirely. Do not rely on it.

Executable sections are never written to under any circumstances.

```console
$ ufx inspect
XUL: macho [x86_64, arm64] 4 patched, 4 protected
  + webdriver.probe.marionette 0x009d40758  x86_64   __TEXT,__cstring
  + webdriver.probe.marionette 0x013a68ef8  arm64    __TEXT,__cstring
  + webdriver.probe.agent      0x009d40779  x86_64   __TEXT,__cstring
  + webdriver.probe.agent      0x013a68f19  arm64    __TEXT,__cstring
  - webdriver.probe.marionette 0x0089bdd3c  protected: preceded by registry marker 'm-marionette'
  - webdriver.probe.marionette 0x0126a60e0  protected: preceded by registry marker 'm-marionette'
  - webdriver.probe.agent      0x0089bdd66  protected: preceded by registry marker 'm-remote'
  - webdriver.probe.agent      0x0126a610a  protected: preceded by registry marker 'm-remote'
```

Four invariants are asserted before a build is accepted:

```json
{
  "registry_marionette_intact": true,
  "registry_agent_intact": true,
  "probe_literals_remaining": 0,
  "neutered_literals": 4,
  "healthy": true
}
```

`probe_literals_remaining` counts contract ID occurrences not accounted for by a
registry entry. Any survivor is a live automation probe.

#### macOS specifics

`Contents/MacOS/XUL` is a universal binary, so each architecture slice is parsed
and patched independently. Modifying it invalidates the Developer ID signature,
and on Apple silicon an invalid signature is fatal, so the bundle is re-signed
ad hoc with the hardened runtime.

The original entitlements are carried over except those that only a real team
identity may assert: `com.apple.application-identifier`,
`com.apple.developer.web-browser.public-key-credential` and similar. Keeping
them makes the kernel `SIGKILL` the process at exec with no diagnostic at all,
which presents as a silent exit with status 137.

### 2. geckodriver never touches the profile

[`testing/geckodriver/src/prefs.rs`](https://searchfox.org/mozilla-central/source/testing/geckodriver/src/prefs.rs)
writes roughly fifty preferences into the profile before launch, and
[`remote/shared/RecommendedPreferences.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/shared/RecommendedPreferences.sys.mjs)
applies roughly one hundred and thirty more at runtime. Several are directly
observable from a page:

| preference | value | how a page sees it |
| --- | --- | --- |
| `dom.disable_open_during_load` | `false` | popup blocker off, `window.open` with no gesture returns a `Window` |
| `focusmanager.testmode` | `true` | `document.hasFocus()` stays true when the window is in the background |
| `dom.navigation.navigationRateLimit.count` | `0` | navigation rate limiting removed |
| `dom.input_events.security.minNumTicks` | `0` | user activation gating removed |
| `dom.successive_dialog_time_limit` | `0` | repeated dialog throttle removed |
| `dom.permissions.testing.enabled` | `true` | OS level permission state bypassed |

> [!TIP]
> `--connect-existing` removes more detection surface than the binary patch does.
> It eliminates roughly 180 preferences through process management alone, without
> modifying a single byte of Firefox.

This library launches Firefox itself and attaches geckodriver with
`--connect-existing`. That takes the `Browser::Existing` path in
`testing/geckodriver/src/browser.rs`, where `set_prefs()` is never called:
geckodriver writes no preferences, passes no command line arguments, and sets
none of the `MOZ_CRASHREPORTER*` environment variables. The runtime set is then
disabled outright with `remote.prefs.recommended = false`, which is the kill
switch `RecommendedPreferences.applyPreferences` checks first.

```mermaid
flowchart TB
    subgraph normal["standard Selenium"]
        direction LR
        n1["geckodriver"] -->|"writes ~50 prefs<br/>sets MOZ_CRASHREPORTER*<br/>passes -marionette<br/>owns the process"| n2["Firefox"]
        n2 -->|"applies ~130 more<br/>RecommendedPreferences"| n3["profile at runtime"]
    end
    subgraph ours["undetected_firefox"]
        direction LR
        o1["undetected_firefox"] -->|"writes an audited profile<br/>launches the patched binary"| o2["Firefox"]
        o3["geckodriver<br/>--connect-existing"] -.->|"attaches to the port<br/>writes nothing at all"| o2
        o2 -->|"remote.prefs.recommended = false"| o4["no runtime set"]
    end
```

`prefs.py` keeps an explicit deny list with a reason per entry, and the launcher
refuses to write a profile containing any of it:

```python
>>> FirefoxProcess(build, LaunchOptions(extra_prefs={"focusmanager.testmode": True})).start()
ValueError: refusing to write detectable preferences:
    focusmanager.testmode (document.hasFocus() becomes unconditionally true)
```

Nothing in the profile "hardens" the browser. In particular
`privacy.resistFingerprinting` is explicitly set to `false`. RFP does not hide a
browser, it sorts it into a small, sharply defined cohort: UTC clock,
`hardwareConcurrency === 2`, window size rounded to 200x100, `screen.width ===
window.innerWidth`, canvas randomised per origin per session. Nothing under
`network.http.http2.*` is touched either, because
`Http2Session::SendHello` gates two SETTINGS entries on preferences and a
"debloat" pref list produces a SETTINGS frame that no stock Firefox emits.

### 3. The Selenium atom leak

This is live in current mozilla-central and is the Firefox equivalent of
ChromeDriver's `cdc_` properties.

`WebDriver:GetElementText` and `WebDriver:IsElementDisplayed` execute compiled
Selenium fragments from
[`remote/marionette/atom.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/marionette/atom.sys.mjs).
They run in a sandbox built by
[`remote/marionette/evaluate.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/marionette/evaluate.sys.mjs):

```js
sandbox.createMutable = function (win) {
  let opts = { wantComponents: false, wantXrays: false };
  // Note: We waive Xrays here to match potentially-accidental old behavior.
  return Cu.waiveXrays(sandbox.create(win, null, opts));
};
```

`sandboxPrototype` is the content window and Xrays are waived, so the atom
wrapper's final assignment lands on the real page:

```js
Y[Z] = eb;   // window.se_exportedFunctionSymbol = <function>
```

The name comes from Selenium's
[`javascript/private/fragment.bzl`](https://github.com/SeleniumHQ/selenium/blob/trunk/javascript/private/fragment.bzl),
where `EXPORT_FUNCTION_NAME = "se_exportedFunctionSymbol"`.
`WebDriver:ElementClick` reaches the same code because
`interaction.clickElement` tests displayedness first.

```mermaid
sequenceDiagram
    autonumber
    participant Page as page script
    participant Win as content window
    participant Atom as Marionette atom
    participant Drv as your driver code
    Page->>Win: defineProperty('se_exportedFunctionSymbol', {set})
    Drv->>Atom: WebDriver:GetElementText
    Atom->>Win: Y[Z] = eb
    Win-->>Page: setter fires
    Note over Page: automation detected
```

Because it is an ordinary `[[Set]]`, a page can trap it:

```js
Object.defineProperty(window, 'se_exportedFunctionSymbol', {
  configurable: true,
  set() { report('selenium-firefox'); },
  get() { return undefined; },
});
```

That is not a theory. Arming the trap against a stock geckodriver makes
Marionette's own atom fail:

```
javascript error: TypeError: can't access property "apply",
this.se_exportedFunctionSymbol is undefined
    @dummy file:28:273
```

Two layers close it.

**In-browser.** An agent loaded into every content process wraps the atom entry
points and installs a non-enumerable own **data** property just before each
call. An own data property shadows an inherited accessor for `[[Set]]`, so the
page's trap never fires, the atom still finds its function, and the original
descriptor is restored immediately afterwards. If the page pinned the name with
a non-configurable accessor, the agent refuses to run the atom rather than trip
the trap.

```mermaid
sequenceDiagram
    autonumber
    participant Page as page script
    participant Win as content window
    participant Agent as agent.js
    participant Atom as Marionette atom
    Page->>Win: defineProperty('se_exportedFunctionSymbol', {set})
    Agent->>Win: defineProperty own data property (shadows the accessor)
    Atom->>Win: Y[Z] = eb
    Note over Win: ordinary [[Set]] hits the own data property
    Atom->>Win: read it back, apply
    Agent->>Win: restore the original descriptor
    Note over Page: setter never fired
```

**In the driver.** `StealthElement` routes the three affected operations away
from the atoms entirely. `text` and `is_displayed` are computed with ordinary
injected script, and `click` is issued as W3C pointer actions, which is
atom-free and closer to real input.

### 4. Injected script provenance

Note the `@dummy file:28:273` frame in the error above. `evaluate.sandbox` calls

```js
Cu.evalInSandbox(src, sb, "1.8", file, line, /* enforceFilenameRestrictions */ false);
```

with `file` defaulting to `"dummy file"`, and neither the Selenium bindings nor
geckodriver override it. Any stack captured while an injected script is running
therefore names a source no page can produce. The agent re-points it at the
document being driven, so the frame reads `@https://example.com/:2:13`.

### 5. Delivery: AutoConfig, not omni.ja

The agent is delivered through
[AutoConfig](https://support.mozilla.org/en-US/kb/customizing-firefox-using-autoconfig),
Mozilla's supported enterprise mechanism for privileged startup JavaScript. Two
files are written into the patched installation:

```
<resources>/defaults/pref/autoconfig.js    pref("general.config.filename", "ufx.cfg");
                                            pref("general.config.obscure_value", 0);
                                            pref("general.config.sandbox_enabled", false);
<resources>/ufx.cfg                         the hook itself
```

The hook calls `Services.ppmm.loadProcessScript(agentUrl, true)`, which loads the
agent into the parent process and every content process, including ones spawned
later. The agent is embedded as a `data:` URL rather than a `file:` URL because
content processes run under an OS sandbox that may refuse arbitrary filesystem
reads.

This avoids unpacking and repacking `omni.ja`, which is fragile, version
specific, and interacts badly with the startup cache.

### 6. Repairing acceptInsecureCerts

`Navigator::Webdriver()` is not the only consumer of those contract IDs.
[`security/manager/ssl/nsCertOverrideService.cpp`](https://searchfox.org/mozilla-central/source/security/manager/ssl/nsCertOverrideService.cpp)
contains a byte-for-byte identical helper:

```cpp
static bool IsDebugger() {
#ifdef ENABLE_WEBDRIVER
  nsCOMPtr<nsIMarionette> marionette = do_GetService(NS_MARIONETTE_CONTRACTID);
  ...
}

NS_IMETHODIMP
nsCertOverrideService::
    SetDisableAllSecurityChecksAndLetAttackersInterceptMyData(bool aDisable) {
  if (!(PR_GetEnv("XPCSHELL_TEST_PROFILE_DIR") || IsDebugger())) {
    return NS_ERROR_NOT_AVAILABLE;
  }
```

The compiler emits one deduplicated literal, so the patch that silences
`navigator.webdriver` also disarms this gate, and `acceptInsecureCerts` stops
working. That is a real consequence of the design, not a detail to gloss over.

> [!CAUTION]
> The obvious repair is to satisfy the other half of the condition by setting
> `XPCSHELL_TEST_PROFILE_DIR`. **This project deliberately does not do that.**
> That variable is read in several other places, some of them web observable,
> and trading one known signal for three unknown ones is a bad deal for a
> project whose premise is not introducing new anomalies.

The other consumers of that environment variable:

| consumer | effect |
| --- | --- |
| `netwerk/protocol/http/Http3Session.cpp` | selects an alternative third-party-root code path in `Authenticated`, changing HTTP/3 behaviour |
| `netwerk/protocol/http/nsHttpTransaction.cpp` | enables a `mock_auth` HTTP authentication scheme |
| `gfx/thebes/gfxPlatform.cpp` | changes hardware video decoder configuration on macOS |
| `dom/ipc/ContentParent.cpp` | disables the content process force-kill timer |
| `dom/quota/QuotaManager.h` | switches storage to test mode |

Instead, when and only when the caller asks for `acceptInsecureCerts`, the
AutoConfig hook registers an `nsIMarionette` service under the **patched**
contract ID and reports `running === true` for the duration of the certificate
service call only. It wraps
[`Certificates.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/shared/webdriver/Certificates.sys.mjs):

```js
const wrapper = function (...args) {
  armed = true;
  try {
    return original.apply(this, args);
  } finally {
    armed = false;
  }
};
```

Three properties keep this safe:

1. It is registered in the **parent process only**. Web content runs in content
   processes, where the lookup still misses and `navigator.webdriver` is
   unconditionally `false`.
2. The flag is armed synchronously around a single call and cleared in a
   `finally` block.
3. It is not installed at all unless the caller opted in.

Verified end to end:

```python
with Firefox(accept_insecure_certs=True) as d:
    d.get("https://expired.badssl.com/")      # loads
    d.get("https://self-signed.badssl.com/")  # loads
    d.execute_script("return navigator.webdriver")           # False
    d.execute_script("return Object.getOwnPropertyDescriptor("
                     "Navigator.prototype,'webdriver').get.toString()")
    # 'function webdriver() {\n    [native code]\n}'
```

The audit scores 1.000 with zero failures in this mode. By default the
capability is off and an expired certificate raises
`InsecureCertificateException`, which is the behaviour the W3C WebDriver
specification requires.

### 7. Window focus

Firefox latches the focus state at the moment a focus-gated API is called and
never re-checks it. In a background window
`navigator.mediaDevices.enumerateDevices()` therefore never settles.

That state is internally coherent, since `document.hasFocus()` is `false` at the
same time, so there is nothing for a detector to catch as a contradiction. It is
still a problem: a fingerprinting script that awaits the promise never finishes,
and a fingerprint that never arrives is itself a signal. Measured against
fp-scanner on `bot.incolumitas.com`, an unfocused window produces an entirely
empty `fpscanner` result block, while a focused one produces all 21 checks.

geckodriver papers over this with `focusmanager.testmode = true`, which pins
`document.hasFocus()` to `true` regardless of reality and is detectable by
blurring the window and observing that nothing changes. Real focus is the honest
fix, so non-headless launches claim it by default and verify it from inside the
page:

```python
def ensure_focus(self, timeout: float = 6.0) -> bool:
    ...  # activate, then confirm with document.hasFocus(), and retry
```

One implementation note, recorded because it cost real time. The obvious
AppleScript,
`set frontmost of (first process whose unix id is PID) to true`, returns success
and then leaves `document.hasFocus()` false, because the matching process is not
the one owning the content window. Activating by bundle identifier works.

Set `focus_window=False` to opt out, and `headless="offscreen"` to keep a real,
fully composited, focused window positioned outside the visible desktop.

---

## Platform support

The patcher understands Mach-O (thin and universal), ELF and PE. Every layout
below was verified against the real shipped library from Mozilla, not inferred.

| platform | library | container | probe sites | registry copies protected | bytes changed | status |
| --- | --- | --- | --- | --- | --- | --- |
| macOS arm64 + x86_64 | `Firefox.app/Contents/MacOS/XUL` | Mach-O universal, 343 MB | 4 (2 per slice) | 4 | 4 | verified end to end, browser driven |
| Linux x86_64 | `firefox/libxul.so` | ELF64, 184 MB | 2 | 2 | 2 | patch verified against the shipped library |
| Windows x86_64 | `core/xul.dll` | PE32+, 176 MB | 2 | 2 | 2 | patch verified against the shipped library |

Reproduced by CI on GitHub-hosted runners, each downloading the current Firefox
from Mozilla for its own operating system:

```
ubuntu-latest    libxul.so: elf [x86_64]           2 patched, 2 protected   .rodata
windows-latest   xul.dll:   pe [x86_64]            2 patched, 2 protected   .rdata
macos-latest     XUL:       macho [x86_64, arm64]  4 patched, 4 protected   __TEXT,__cstring
```

"Verified end to end" means the patched browser was launched, driven and audited.
"Patch verified" means the official binary was downloaded, planned, patched and
checked against all four invariants, with byte-exact diffs, but not executed on
that operating system. Full runtime verification on Linux and Windows is the
main outstanding gap.

The CI workflow downloads the current Firefox for each of the three runner
operating systems and runs the planner and the apply-and-verify path against the
real, full-size library on every push.

Copy-on-write is used to materialise the isolated build: `clonefile` on APFS,
`--reflink=auto` on btrfs and XFS, plain copy elsewhere. A full patched build on
an APFS volume takes under three seconds and almost no disk.

---

## The audit is differential and adversarial

**Adversarial.** Several checks exist only to catch this library over-reaching.
`tamper.native_tostring` fails if any spoofing left a non-native `toString`
behind, on `Function.prototype.toString` itself, the `webdriver` and `plugins`
getters, `enumerateDevices`, `getVoices`, `getParameter` and
`Notification.permission`. `webdriver.location` fails if the flag was faked from
JavaScript instead of the binary. A tool that grades itself only on the things it
fixes is worthless.

**Differential.** Many properties look damning in isolation and are simply how
Firefox behaves on the host. Asserting absolutes produces confident false
positives. `ufx compare` therefore runs the identical check set against an
unmodified Firefox driven by an unmodified geckodriver and reports only the
delta:

```console
$ ufx compare https://example.com/
differential audit: stock Firefox + stock geckodriver  vs  patched build

  baseline score  0.747
  patched  score  1.000

fixed by the patched build (3):
  FIXED [critical] webdriver.value
          was: navigator.webdriver === true
          now: navigator.webdriver === false
  FIXED [critical] prefs.popup_blocker
          was: window.open without a gesture succeeded (dom.disable_open_during_load=false)
          now: window.open without a gesture was blocked, as in a stock profile
  FIXED [critical] atom.trap_after_driver_use
          was: 1 atom writes observed after the driver read element text and visibility
          now: 0 atom writes observed after the driver read element text and visibility

regressions introduced by the patched build (0):
  (none)

unchanged failures, inherent to the host or to Firefox (0):
  (none)
```

Three claims this project measured and had to correct:

**The `", or similar"` WebGL suffix is not an anti-detect artefact.** A widely
repeated claim holds that a `", or similar"` suffix on
`UNMASKED_RENDERER_WEBGL` is a zero-false-positive detector for a well known
anti-detect browser. Firefox buckets renderer strings itself. A stock Firefox on
this machine reports exactly `Apple M1, or similar` with
`MAX_TEXTURE_SIZE = 8192`. A rule built on that would block real users. Reported
by the audit, never scored.

**`history.pushState` is not rate limited.** An early check fired on 260 of 260
accepted `pushState` calls as evidence that
`dom.navigation.navigationRateLimit.count = 0` was in effect. Stock Firefox
accepts all 260 too. The check was wrong and was removed.

**A pending `enumerateDevices()` was the audit measuring itself.** The audit's
own popup-blocker probe calls `window.open`, which blurs the opener for a few
hundred milliseconds even when the popup is blocked, and `enumerateDevices()`
called during that window never settles. The probe now runs driver-side, after
re-claiming focus from outside the page.

Scoring reflects the distinction: `automation` and `consistency` checks are
scored, `environment` checks are reported but never scored, because they describe
the machine rather than the automation.

`ufx suite` complements this by driving public, independently maintained
detectors and reporting their verdicts verbatim, with a per-probe allow list for
checks that any Firefox fails.

---

## Install

Requires Python 3.10 or newer, Firefox, and geckodriver on `PATH`.

```console
git clone https://github.com/anxkhn/undetected-firefox
cd undetected-firefox
uv sync
uv run ufx info
```

The project uses [uv](https://docs.astral.sh/uv/) end to end, including
[uv's own build backend](https://docs.astral.sh/uv/concepts/build-backend/):

```toml
[build-system]
requires = ["uv_build>=0.9.0,<0.12.0"]
build-backend = "uv_build"

[tool.uv.build-backend]
module-root = "src"
module-name = "undetected_firefox"
```

```console
uv build                        # sdist and wheel
uv run pytest -q                # tests
uv run ruff check src tests     # lint
uv run black src tests          # format
```

Formatting is [black](https://black.readthedocs.io/) at line length 100, linting
is [ruff](https://docs.astral.sh/ruff/) with `E`, `F`, `I`, `UP` and `B`. The two
line lengths match, so `E501` only ever fires on things black cannot wrap:
comments, docstrings and long string literals.

Environment overrides: `UFX_FIREFOX` (installation directory, or the `.app`
bundle on macOS), `UFX_GECKODRIVER`, `UFX_CACHE`.

The system installation is never modified. A copy-on-write clone is made into a
user cache directory and the clone is patched. The cache key covers the Firefox
build fingerprint **and** a hash of this project's patch rules and runtime agent,
so both a Firefox update and an edit to the agent transparently trigger a
rebuild.

```mermaid
flowchart LR
    A["system Firefox<br/>never modified"] --> B["copy-on-write clone<br/>clonefile or reflink"]
    B --> C["patch XUL,<br/>libxul.so or xul.dll"]
    C --> D["verify four<br/>invariants"]
    D --> E["install AutoConfig<br/>ufx.cfg + autoconfig.js"]
    E --> F["macOS only:<br/>ad-hoc re-sign"]
    F --> G["cached build"]
    D -.->|"any invariant fails"| X["delete the clone<br/>and raise"]
```

```console
$ ufx build
cloning /Applications/Firefox.app -> ~/Library/Caches/undetected_firefox/...
clone method: clonefile
patching XUL (343 MB)
XUL: macho [x86_64, arm64] 4 patched, 4 protected
verification: {'registry_marionette_intact': True, 'registry_agent_intact': True,
               'probe_literals_remaining': 0, 'neutered_literals': 4, 'healthy': True}
installed runtime agent: ufx.cfg + autoconfig.js
re-signing bundle (ad-hoc, hardened runtime)
```

---

## Command line

| command | purpose |
| --- | --- |
| `ufx info` | detected installation, cached builds, geckodriver |
| `ufx inspect [path]` | dry-run the patch planner and show every site and rejection |
| `ufx build [--force]` | create or refresh the patched build |
| `ufx audit [url]` | launch and run the detection self-audit |
| `ufx compare [url]` | run the audit against stock and patched, and diff them |
| `ufx suite [--only ids]` | run public third-party detectors against stock and patched |
| `ufx open [url]` | open a URL in the patched build and wait |
| `ufx clean` | delete all cached builds |

`ufx inspect` accepts an explicit path, which is how the Linux and Windows
libraries above were checked from a macOS host.

---

## Python API

```python
Firefox(
    options=None,                  # selenium.webdriver.firefox.options.Options
    headless=False,                # False | True | "offscreen"
    profile_dir=None,              # persist a profile across runs
    keep_profile=False,
    window_size=(1280, 800),
    accept_insecure_certs=False,   # see section 6
    extra_prefs={},                # rejected if it contains a known tell
    extra_args=[],
    focus_window=None,             # None = auto, see section 7
    geckodriver=None,
    firefox_build=None,            # reuse an existing Build
    atom_free_click=True,
    log=None,
)
```

It is a `selenium.webdriver.remote.WebDriver`, so everything Selenium does works
unchanged. Additional members:

- `driver.audit(deep=True)` runs the self-audit against the current page.
- `driver.ensure_focus()` claims and verifies window focus.
- `driver.build` is the `Build` record, including the patch manifest.

---

## Known limitations

> [!IMPORTANT]
> Read this section before deciding what this project is for.

**This does not make you undetectable.** It closes the automation surface:
`navigator.webdriver`, the Selenium atom injection, the preference tells, the
injected script provenance. It does not touch the environment floor. An empty
`speechSynthesis.getVoices()`, a software WebGL renderer, a container with thirty
fonts, a datacentre ASN, or straight-line mouse movement will all still convict
you, and faking them is its own detectable act. That is exactly what
`tamper.native_tostring` exists to catch. Run this on real hardware, with a real
display, from a residential path, and drive it like a person.

**Network layer is untouched, deliberately.** Because a real Firefox binary is
driven, the NSS ClientHello and the HTTP/2 SETTINGS frame are genuinely Firefox's
and do not change under geckodriver or headless. That is a strength, and it is
also why the preference policy refuses to touch `network.http.*`.

---

## Tests and CI

```console
$ uv run pytest -q
85 passed, 3 skipped
```

The patch planner tests are the ones that matter, because a wrong site either
fails to hide the flag or silently unregisters Marionette, and neither failure is
visible at runtime. `tests/fixtures.py` builds minimal but structurally valid
Mach-O universal, ELF64 and PE32+ containers that reproduce each platform's real
Firefox 153 layout, including the detail that ELF `.rodata` carries `SHF_STRINGS`
and holds both copies. `tests/test_crossplatform.py` then asserts, per platform,
that the registry copy is never touched, that replacements preserve length, that
executable sections are never written, and that a moved patch site raises rather
than corrupting the binary.

Two of these fixtures immediately paid for themselves: they caught a Mach-O
header parsing bug where `ncmds` was reading `sizeofcmds`, and they caught the
non-portable adjacency assumption that would have broken Linux.

`tests/test_imports.py` exists because of a third defect. This project does not
use `from __future__ import annotations`, since every construct it needs, PEP 585
generics and PEP 604 unions, is native at the supported Python floor of 3.10.
Removing that import turned four self-referencing return annotations into runtime
`NameError`s, and the entire suite still passed, because nothing imported
`launcher` or `driver`. Annotations are now evaluated eagerly, so the tests
import every module and additionally run `typing.get_type_hints` over every class
and function each module defines, which makes a bad forward reference a hard
failure at the point it is introduced.

Point the opt-in environment variables at real libraries to exercise the planner
on the genuine article:

```console
UFX_TEST_XUL_LINUX=/path/to/firefox/libxul.so uv run pytest -k real_library
```

CI runs ruff, `black --check` and the unit tests on Ubuntu, macOS and Windows
against Python 3.10 and 3.13, plus a separate job per operating system that downloads the
current Firefox and runs the planner and the apply-and-verify path against the
shipped library.

---

## References

<details>
<summary><b>Firefox source</b>, via <a href="https://searchfox.org/mozilla-central/source/">Searchfox</a> and the <a href="https://github.com/mozilla-firefox/firefox">official Git mirror</a></summary>
<br />

- [`dom/base/Navigator.cpp`](https://searchfox.org/mozilla-central/source/dom/base/Navigator.cpp) : `Navigator::Webdriver`, `Navigator::GetBuildID`, `Navigator::HardwareConcurrency`
- [`dom/webidl/Navigator.webidl`](https://searchfox.org/mozilla-central/source/dom/webidl/Navigator.webidl) : `NavigatorAutomationInformation`
- [`remote/components/nsIMarionette.idl`](https://searchfox.org/mozilla-central/source/remote/components/nsIMarionette.idl) : `NS_MARIONETTE_CONTRACTID`
- [`remote/components/nsIRemoteAgent.idl`](https://searchfox.org/mozilla-central/source/remote/components/nsIRemoteAgent.idl) : `NS_REMOTEAGENT_CONTRACTID`
- [`remote/marionette/atom.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/marionette/atom.sys.mjs) : the compiled Selenium atoms
- [`remote/marionette/evaluate.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/marionette/evaluate.sys.mjs) : `sandbox.createMutable`, `evaluate.sandbox`, `"dummy file"`
- [`remote/shared/RecommendedPreferences.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/shared/RecommendedPreferences.sys.mjs) : the runtime preference set and `remote.prefs.recommended`
- [`remote/shared/webdriver/Certificates.sys.mjs`](https://searchfox.org/mozilla-central/source/remote/shared/webdriver/Certificates.sys.mjs) : `disableSecurityChecks`
- [`security/manager/ssl/nsCertOverrideService.cpp`](https://searchfox.org/mozilla-central/source/security/manager/ssl/nsCertOverrideService.cpp) : `IsDebugger`, `XPCSHELL_TEST_PROFILE_DIR`
- [`testing/geckodriver/src/prefs.rs`](https://searchfox.org/mozilla-central/source/testing/geckodriver/src/prefs.rs) : the profile preference set
- [`testing/geckodriver/src/browser.rs`](https://searchfox.org/mozilla-central/source/testing/geckodriver/src/browser.rs) : `Browser::Existing` and `set_prefs`
- [`testing/geckodriver/src/marionette.rs`](https://searchfox.org/mozilla-central/source/testing/geckodriver/src/marionette.rs) : the netstring handshake
- [`widget/nsXPLookAndFeel.cpp`](https://searchfox.org/mozilla-central/source/widget/nsXPLookAndFeel.cpp) : `sIntPrefs`, including `ui.primaryPointerCapabilities`
- [`widget/headless/HeadlessLookAndFeelGTK.cpp`](https://searchfox.org/mozilla-central/source/widget/headless/HeadlessLookAndFeelGTK.cpp) : `PointerCapabilities` under headless
- [`widget/headless/HeadlessScreenHelper.cpp`](https://searchfox.org/mozilla-central/source/widget/headless/HeadlessScreenHelper.cpp) : the 1366x768 headless default
- [`netwerk/protocol/http/Http2Session.cpp`](https://searchfox.org/mozilla-central/source/netwerk/protocol/http/Http2Session.cpp) : `SendHello` and the SETTINGS frame

</details>

<details>
<summary><b>Bugs and specifications</b></summary>
<br />

- [Bug 1632821](https://bugzilla.mozilla.org/show_bug.cgi?id=1632821) : removal of `dom.webdriver.enabled`, Firefox 88
- [Bug 1716780](https://bugzilla.mozilla.org/show_bug.cgi?id=1716780) : follow-up on that removal
- [Bug 1568991](https://bugzilla.mozilla.org/show_bug.cgi?id=1568991) : Marionette leaking `window.onunload` into content
- [W3C WebDriver, `navigator.webdriver`](https://w3c.github.io/webdriver/#interface)
- [Customizing Firefox using AutoConfig](https://support.mozilla.org/en-US/kb/customizing-firefox-using-autoconfig)

</details>

<details>
<summary><b>Selenium</b></summary>
<br />

- [`javascript/private/fragment.bzl`](https://github.com/SeleniumHQ/selenium/blob/trunk/javascript/private/fragment.bzl) : `EXPORT_FUNCTION_NAME`
- [PR #15247](https://github.com/SeleniumHQ/selenium/pull/15247) : renamed the atom export from `_` to `se_exportedFunctionSymbol`

</details>

<details open>
<summary><b>Prior art</b></summary>
<br />

- [bytexenon/undetected_geckodriver](https://github.com/bytexenon/undetected_geckodriver)
- [coleleavitt/undetected_geckodriver](https://github.com/coleleavitt/undetected_geckodriver)
- [daijro/camoufox](https://github.com/daijro/camoufox) : the deepest public work on this problem, patching Firefox C++ source directly
- [Camoufox WebGL research](https://camoufox.com/webgl-research/) : the source of the `", or similar"` renderer strings
- [Intoli, making Chrome headless undetectable](https://intoli.com/blog/not-possible-to-block-chrome-headless/)
- [antoinevastel/fp-scanner](https://github.com/antoinevastel/fpscanner) and [fp-collect](https://github.com/antoinevastel/fp-collect)
- [abrahamjuliot/creepjs](https://github.com/abrahamjuliot/creepjs)

</details>

<details open>
<summary><b>Detectors used by <code>ufx suite</code></b></summary>
<br />

- [bot.sannysoft.com](https://bot.sannysoft.com/)
- [bot.incolumitas.com](https://bot.incolumitas.com/)
- [CreepJS](https://abrahamjuliot.github.io/creepjs/)
- [browserscan.net/bot-detection](https://www.browserscan.net/bot-detection)

</details>

---

## Legal

Licensed under the Mozilla Public License 2.0, matching the Firefox code it
patches and quotes. See [LICENSE](LICENSE).

Provided for security research, anti-abuse testing, accessibility work, and
automating services you are authorised to automate. Respect `robots.txt`, terms
of service, and applicable law.
