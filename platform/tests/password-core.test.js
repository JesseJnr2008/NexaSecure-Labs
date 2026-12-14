/*
 * Regression tests for platform/password-core.js
 * Run:  node --test platform/tests/password-core.test.js     (Node 18+)
 * No dependencies, no network.
 */
"use strict";

const { test, describe } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

const CORE_PATH = path.join(__dirname, "..", "password-core.js");
const core = require(CORE_PATH);
const { CHARSETS } = core;
const ALPHABET = Object.values(CHARSETS).join("");

/** Fake crypto whose Uint32 output is scripted, for deterministic tests. */
function scripted(values) {
  const queue = values.slice();
  const calls = { count: 0 };
  return {
    calls,
    getRandomValues(buf) {
      calls.count++;
      if (queue.length === 0) throw new Error("script exhausted");
      buf[0] = queue.shift();
      return buf;
    }
  };
}

function classesOf(pw) {
  return {
    upper: [...pw].some((c) => CHARSETS.upper.includes(c)),
    lower: [...pw].some((c) => CHARSETS.lower.includes(c)),
    digit: [...pw].some((c) => CHARSETS.digit.includes(c)),
    symbol: [...pw].some((c) => CHARSETS.symbol.includes(c))
  };
}

/** A MAX_ANALYSIS_LENGTH-character password that the checker does not flag (all four classes, no patterns). */
function clean128() {
  for (let tries = 0; tries < 500; tries++) {
    const candidate = core.generatePassword(64, webcrypto) + core.generatePassword(64, webcrypto);
    if (!core.assessPassword(candidate).flagged) return candidate;
  }
  throw new Error("could not build a clean test string");
}

describe("randomInt (rejection sampling)", () => {
  test("rejects values at or above the largest multiple of max, then accepts", () => {
    const max = 71;
    const limit = Math.floor(2 ** 32 / max) * max; // 4294967287
    const rng = scripted([4294967295, limit, limit - 1]);
    assert.equal(core.randomInt(max, rng), (limit - 1) % max);
    assert.equal(rng.calls.count, 3);
  });

  test("accepts the boundary value just below the limit on the first draw", () => {
    const max = 71;
    const limit = Math.floor(2 ** 32 / max) * max;
    const rng = scripted([limit - 1]);
    core.randomInt(max, rng);
    assert.equal(rng.calls.count, 1);
  });

  test("never rejects when max is a power of two", () => {
    const rng = scripted([4294967295]);
    assert.equal(core.randomInt(4, rng), 3);
    assert.equal(rng.calls.count, 1);
  });

  test("gives up with an error if the random source never yields a usable value", () => {
    const stuck = { getRandomValues(buf) { buf[0] = 4294967295; return buf; } };
    assert.throws(() => core.randomInt(71, stuck), /failed to produce/);
  });

  test("validates max", () => {
    for (const bad of [0, -1, 1.5, NaN, Infinity, 2 ** 32 + 1, "5", null, undefined]) {
      assert.throws(() => core.randomInt(bad, webcrypto), RangeError, String(bad));
    }
    assert.equal(core.randomInt(1, webcrypto), 0);
  });

  test("throws a clear error when no secure random source exists", () => {
    assert.throws(() => core.randomInt(10, {}), /Secure random generation is not available/);
  });

  test("is statistically uniform over the 71-character alphabet (chi-square)", () => {
    const n = 142000;
    const k = 71;
    const counts = new Array(k).fill(0);
    for (let i = 0; i < n; i++) counts[core.randomInt(k, webcrypto)]++;
    const expected = n / k;
    const chi2 = counts.reduce((sum, c) => sum + (c - expected) ** 2 / expected, 0);
    // df = 70, mean 70, sd ~11.8. 160 is ~7.6 sd out: a false alarm is vanishingly rare.
    assert.ok(chi2 < 160, "chi-square too large: " + chi2.toFixed(1));
  });
});

describe("shuffleInPlace (Fisher-Yates)", () => {
  test("produces the expected permutation for a scripted random source", () => {
    // i=3: draw 1 -> swap(3,1); i=2: draw 0 -> swap(2,0); i=1: draw 1 -> swap(1,1)
    const arr = ["a", "b", "c", "d"];
    const result = core.shuffleInPlace(arr, scripted([1, 0, 1]));
    assert.equal(result, arr, "shuffles in place and returns the same array");
    assert.deepEqual(arr, ["c", "d", "a", "b"]);
  });

  test("keeps every element exactly once", () => {
    const original = Array.from({ length: 50 }, (_, i) => i);
    const copy = core.shuffleInPlace(original.slice(), webcrypto);
    assert.deepEqual(copy.slice().sort((a, b) => a - b), original);
  });

  test("handles empty and single-element arrays without drawing randomness", () => {
    const rng = scripted([]);
    assert.deepEqual(core.shuffleInPlace([], rng), []);
    assert.deepEqual(core.shuffleInPlace([7], rng), [7]);
    assert.equal(rng.calls.count, 0);
  });

  test("rejects non-arrays", () => {
    assert.throws(() => core.shuffleInPlace("abc", webcrypto), TypeError);
  });

  test("all 6 permutations of 3 items are equally likely (chi-square)", () => {
    const n = 60000;
    const counts = new Map();
    for (let i = 0; i < n; i++) {
      const key = core.shuffleInPlace([1, 2, 3], webcrypto).join("");
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    assert.equal(counts.size, 6);
    const expected = n / 6;
    let chi2 = 0;
    for (const c of counts.values()) chi2 += (c - expected) ** 2 / expected;
    // df = 5, mean 5, sd ~3.2. 30 is ~8 sd out.
    assert.ok(chi2 < 30, "chi-square too large: " + chi2.toFixed(1));
  });
});

describe("generatePassword", () => {
  test("uses only the documented alphabet and the requested length", () => {
    for (const len of [12, 20, 40, 64]) {
      const pw = core.generatePassword(len, webcrypto);
      assert.equal(pw.length, len);
      assert.ok([...pw].every((c) => ALPHABET.includes(c)), "unexpected character in " + len);
    }
  });

  test("clamps and sanitises length", () => {
    assert.equal(core.generatePassword(5, webcrypto).length, core.MIN_LENGTH);
    assert.equal(core.generatePassword(-10, webcrypto).length, core.MIN_LENGTH);
    assert.equal(core.generatePassword(10000, webcrypto).length, core.MAX_LENGTH);
    assert.equal(core.generatePassword("25", webcrypto).length, 25);
    assert.equal(core.generatePassword(20.9, webcrypto).length, 20);
    for (const odd of [undefined, null, "", NaN, "abc", Infinity, {}]) {
      assert.equal(core.generatePassword(odd, webcrypto).length, core.DEFAULT_LENGTH, String(odd));
    }
  });

  test("always contains all four character classes, even at the minimum length", () => {
    for (let i = 0; i < 20000; i++) {
      const c = classesOf(core.generatePassword(12, webcrypto));
      assert.ok(c.upper && c.lower && c.digit && c.symbol, "missing a class on iteration " + i);
    }
  });

  test("keeps the class guarantee even if the random source is degenerate", () => {
    const zeros = { getRandomValues(buf) { buf[0] = 0; return buf; } };
    const c = classesOf(core.generatePassword(12, zeros));
    assert.ok(c.upper && c.lower && c.digit && c.symbol);
  });

  test("guaranteed characters are not stuck in fixed positions", () => {
    const firstChars = new Set();
    for (let i = 0; i < 400; i++) firstChars.add(core.generatePassword(12, webcrypto)[0]);
    assert.ok(firstChars.size > 20, "first character shows too little variety: " + firstChars.size);
  });

  test("passwords differ between calls", () => {
    const seen = new Set();
    for (let i = 0; i < 1000; i++) seen.add(core.generatePassword(20, webcrypto));
    assert.equal(seen.size, 1000);
  });

  test("throws without a secure source and returns no password", () => {
    let out;
    assert.throws(() => { out = core.generatePassword(20, {}); }, /Secure random generation is not available/);
    assert.equal(out, undefined);
  });

  test("most generated passwords are not flagged by the checker", () => {
    let flagged = 0;
    const n = 2000;
    for (let i = 0; i < n; i++) if (core.assessPassword(core.generatePassword(20, webcrypto)).flagged) flagged++;
    // Only chance runs such as "aaa" can trip the checker (expected well under 1%).
    assert.ok(flagged / n < 0.02, "flag rate " + flagged + "/" + n);
  });
});

describe("assessPassword: weak and predictable inputs", () => {
  const weak = [
    ["Summer2024!!", "common word + tail"],
    ["Passw0rd!Passw0rd!", "repeated block of a leet password"],
    ["P@ssw0rd", "leet common password"],
    ["P@$$w0rd123", "leet common password with digits"],
    ["Welcome123!", "common word + tail"],
    ["iloveyou1", "common phrase + digit"],
    ["Monkey#2020", "common word + tail"],
    ["Qwerty123!Aa", "keyboard walk"],
    ["Abcd1234!Xyz9", "alphabet/number sequence"],
    ["Zzzz!1Aa9Kp2", "repeated character run"],
    ["WelcomeSummer!", "common words glued together"],
    ["NexaSecure2026!", "brand name + year"],
    ["1234567890123", "digits only"],
    ["aA1!aA1!aA1!", "repeated block"]
  ];
  for (const [pw, why] of weak) {
    test(`flags ${JSON.stringify(pw)} (${why}) and caps it at Weak`, () => {
      const r = core.assessPassword(pw);
      assert.equal(r.flagged, true);
      assert.equal(r.checks[3], false);
      assert.ok(r.score <= 1, "score " + r.score);
      assert.ok(["Very weak", "Weak"].includes(r.label), r.label);
      assert.ok(r.findings.length >= 1);
    });
  }

  test("an exact common password is 'Very weak' even if it passes other checks", () => {
    const r = core.assessPassword("P@ssw0rd");
    assert.equal(r.score, 0);
    assert.equal(r.label, "Very weak");
  });

  test("very short inputs never score above Weak", () => {
    const r = core.assessPassword("aB3$");
    assert.ok(r.score <= 1);
    assert.ok(r.findings.some((f) => f.code === "too-short"));
  });
});

describe("assessPassword: acceptable inputs", () => {
  test("a random-looking 16-character password with all classes is Strong", () => {
    const r = core.assessPassword("Zq7!mTv#9xLp2Rk&");
    assert.equal(r.flagged, false);
    assert.deepEqual(r.checks, [true, true, true, true]);
    assert.equal(r.score, 4);
    assert.equal(r.label, "Strong");
  });

  test("12-15 characters with all checks is at most Good", () => {
    const r = core.assessPassword("Zq7!mTv#9xLp");
    assert.equal(r.passed, 4);
    assert.equal(r.score, 3);
    assert.equal(r.label, "Good");
  });

  test("a long unusual passphrase is not flagged", () => {
    const r = core.assessPassword("purple tractor ferments quietly 47!");
    assert.equal(r.flagged, false);
  });

  test("handles Unicode letters, digits and symbols without throwing", () => {
    const r = core.assessPassword("Ünïcödé-Pässwörd-9X!");
    assert.equal(r.checks[1], true);
    assert.equal(r.checks[2], true);
    assert.doesNotThrow(() => core.assessPassword("\ud800 lone surrogate \udc00 ✓"));
  });

  test("combining accent marks are not counted as symbols", () => {
    // "Cafe" + U+0301 (decomposed accent): letters, digits and a mark, but no real symbol.
    const r = core.assessPassword("Cafe\u0301Aa1Bb2Cc3Dd");
    assert.equal(r.checks[2], false);
    assert.equal(core.assessPassword("Cafe\u0301Aa1Bb2Cc3Dd!").checks[2], true);
  });

  test("empty input reports 'Not checked' with no findings", () => {
    const r = core.assessPassword("");
    assert.equal(r.empty, true);
    assert.equal(r.label, "Not checked");
    assert.deepEqual(r.findings, []);
    assert.deepEqual(r.checks, [false, false, false, false]);
  });
});

describe("assessPassword: robustness against hostile or huge input", () => {
  test("non-string input is treated as empty and never throws", () => {
    for (const v of [null, undefined, 42, {}, [], () => 1, Symbol("x")]) {
      assert.equal(core.assessPassword(v).empty, true);
    }
  });

  test("a 1,000,000-character input is bounded and fast", () => {
    for (const big of ["a".repeat(1_000_000), "Aa1!".repeat(250_000), "(".repeat(1_000_000), "é".repeat(1_000_000)]) {
      const start = process.hrtime.bigint();
      const r = core.assessPassword(big);
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      assert.equal(r.truncated, true);
      assert.ok(r.findings.some((f) => f.code === "truncated"));
      assert.equal(r.checks[0], true, "length check uses the full length");
      assert.ok(ms < 1000, "took " + ms.toFixed(0) + " ms");
    }
  });

  test("only the first MAX_ANALYSIS_LENGTH characters are analysed, and the user is told", () => {
    const cap = core.MAX_ANALYSIS_LENGTH;
    let clean = "";
    for (let tries = 0; tries < 200; tries++) {
      const candidate = core.generatePassword(64, webcrypto) + core.generatePassword(64, webcrypto);
      if (!core.assessPassword(candidate).flagged) { clean = candidate; break; }
    }
    assert.equal(clean.length, cap, "could not build a clean test string");
    // A pattern placed beyond the cap must be ignored; the same pattern inside it must not be.
    const beyond = core.assessPassword(clean + "qwerty123456");
    assert.equal(beyond.truncated, true);
    assert.equal(beyond.flagged, false, "pattern past the cap was analysed");
    const inside = core.assessPassword(clean.slice(0, cap - 12) + "qwerty123456");
    assert.equal(inside.flagged, true);
  });

  test("worst-case 128-character inputs stay fast", () => {
    const start = process.hrtime.bigint();
    for (let i = 0; i < 2000; i++) {
      core.assessPassword("!".repeat(127) + "a");
      core.assessPassword("ab".repeat(64));
      core.assessPassword("1234567890".repeat(12) + "12345678");
    }
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.ok(ms < 5000, "took " + ms.toFixed(0) + " ms");
  });

  test("results never contain the password that was checked", () => {
    const samples = ["Summer2024!!", "Zq7!mTv#9xLp2Rk&", "correct horse battery", "Passw0rd!Passw0rd!", "Ünïcödé-9X!zq"];
    for (const pw of samples) {
      const json = JSON.stringify(core.assessPassword(pw));
      assert.ok(!json.includes(pw), "result leaked the input");
    }
  });
});

describe("assessPassword: inputs longer than the analysis cap", () => {
  test("a string of exactly MAX_ANALYSIS_LENGTH characters is analysed in full and can be Strong", () => {
    const pw = clean128();
    assert.equal(pw.length, core.MAX_ANALYSIS_LENGTH);
    const r = core.assessPassword(pw);
    assert.equal(r.truncated, false);
    assert.equal(r.score, 4);
    assert.equal(r.label, "Strong");
  });

  test("one character over the cap cannot be rated Strong, even though the analysed window is clean", () => {
    const r = core.assessPassword(clean128() + "x");
    assert.equal(r.truncated, true);
    assert.equal(r.flagged, false, "the analysed window should be clean");
    assert.deepEqual(r.checks, [true, true, true, true]);
    assert.equal(r.score, 3);
    assert.equal(r.label, "Good");
  });

  test("an unexamined hostile tail cannot earn Strong, and the check stays fast", () => {
    const start = process.hrtime.bigint();
    const r = core.assessPassword(clean128() + "password".repeat(100_000));
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.equal(r.truncated, true);
    assert.notEqual(r.label, "Strong");
    assert.ok(r.score <= 3, "score " + r.score);
    assert.ok(ms < 1000, "took " + ms.toFixed(0) + " ms");
  });

  test("no input beyond the cap is rated Strong, whatever its length or content", () => {
    const cap = core.MAX_ANALYSIS_LENGTH;
    const lengths = [cap + 1, cap + 2, 150, 200, 256, 1000, 10_000, 1_000_000];
    const fillers = ["x", "!", "Aa1!", "é", "password"];
    for (const len of lengths) {
      for (const filler of fillers) {
        const tail = filler.repeat(Math.ceil((len - cap) / filler.length)).slice(0, len - cap);
        const pw = clean128() + tail;
        assert.equal(pw.length, len);
        const r = core.assessPassword(pw);
        assert.equal(r.truncated, true);
        assert.ok(r.score <= 3, "score " + r.score + " for length " + len);
        assert.notEqual(r.label, "Strong", "Strong at length " + len);
      }
    }
    // Long values that look random all the way through are capped too.
    for (const len of [cap + 1, 200, 500, 1000]) {
      let pw = "";
      while (pw.length < len) pw += core.generatePassword(64, webcrypto);
      const r = core.assessPassword(pw.slice(0, len));
      assert.notEqual(r.label, "Strong", "random-looking input of length " + len);
    }
  });

  test("a pattern inside the analysed window still applies when the input is truncated", () => {
    const r = core.assessPassword("abcd" + clean128().slice(4) + "x".repeat(50));
    assert.equal(r.truncated, true);
    assert.equal(r.flagged, true);
    assert.ok(r.score <= 1, "score " + r.score);
  });

  test("the truncation finding tells the user why the rating is limited", () => {
    const finding = core.assessPassword(clean128() + "x").findings.find((f) => f.code === "truncated");
    assert.ok(finding, "no truncation finding");
    assert.ok(finding.message.includes(String(core.MAX_ANALYSIS_LENGTH)));
    assert.match(finding.message, /cannot be rated Strong/);
  });

  test("a string within the cap never carries a truncation finding", () => {
    const r = core.assessPassword(clean128());
    assert.ok(!r.findings.some((f) => f.code === "truncated"));
  });

  test("truncated results still never contain the input", () => {
    const pw = clean128() + "x".repeat(10);
    const json = JSON.stringify(core.assessPassword(pw));
    assert.ok(!json.includes(pw), "result leaked the input");
    assert.ok(!json.includes(pw.slice(0, 32)), "result leaked part of the input");
  });
});

describe("privacy contract: no transmission, no persistence", () => {
  test("source contains no network, storage, logging or dynamic-code APIs", () => {
    const raw = fs.readFileSync(CORE_PATH, "utf8");
    const code = raw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
    const forbidden = [
      "fetch", "XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource",
      "localStorage", "sessionStorage", "indexedDB", "document.cookie", "cookieStore", "caches",
      "console", "eval(", "new Function", "importScripts", "postMessage",
      "document", "window", "navigator", "clipboard", "require(", "import("
    ];
    for (const token of forbidden) {
      assert.ok(!code.includes(token), "forbidden API referenced: " + token);
    }
  });

  test("running every public function touches no network API", () => {
    const names = ["fetch", "XMLHttpRequest", "WebSocket", "EventSource"];
    const saved = new Map();
    const trap = () => { throw new Error("network API touched"); };
    for (const n of names) {
      saved.set(n, Object.getOwnPropertyDescriptor(globalThis, n));
      Object.defineProperty(globalThis, n, { value: trap, configurable: true, writable: true });
    }
    try {
      core.assessPassword("Summer2024!!");
      core.assessPassword("x".repeat(500000));
      core.generatePassword(20, webcrypto);
      core.shuffleInPlace([1, 2, 3], webcrypto);
      core.randomInt(10, webcrypto);
    } finally {
      for (const n of names) {
        const d = saved.get(n);
        if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n];
      }
    }
  });

  test("loading the module in Node adds no globals", () => {
    assert.equal(globalThis.NexaPasswordCore, undefined);
  });

  test("loaded as a classic browser script it attaches one frozen global and nothing else", () => {
    const sandbox = {};
    vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(CORE_PATH, "utf8"), sandbox);
    assert.equal(typeof sandbox.NexaPasswordCore.assessPassword, "function");
    assert.ok(Object.isFrozen(sandbox.NexaPasswordCore));
    assert.deepEqual(Object.keys(sandbox), ["NexaPasswordCore"]);
    assert.equal(sandbox.NexaPasswordCore.assessPassword("").label, "Not checked");
  });
});
