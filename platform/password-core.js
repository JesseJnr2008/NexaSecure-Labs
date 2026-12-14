/*!
 * NexaSecure Labs - password-core.js
 * STATUS: PROPOSED (Priority 1). Not integrated, committed or deployed.
 *
 * Pure logic for the Security tools: secure password generation and an
 * educational password assessment. No page access, no network, no storage.
 *
 * Works two ways with no build step:
 *   - Browser:  <script src="password-core.js" defer></script>  -> window.NexaPasswordCore
 *   - Node:     require("./password-core.js")                    -> used by the tests
 *
 * Privacy contract (enforced by tests/password-core.test.js):
 *   - A password that is typed in is analysed in memory only. It is never sent,
 *     stored, logged, or copied into any message this module returns.
 *   - Generated passwords are returned to the caller and kept nowhere else.
 */
(function (root, factory) {
  "use strict";
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.NexaPasswordCore = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  /* ------------------------------------------------------------------ *
   * Constants
   * ------------------------------------------------------------------ */

  const MIN_LENGTH = 12;
  const MAX_LENGTH = 64;
  const DEFAULT_LENGTH = 20;
  // Hard ceiling on how much of a typed password is analysed. Keeps every
  // analysis step bounded no matter how large the input is.
  const MAX_ANALYSIS_LENGTH = 128;

  const UINT32_RANGE = 4294967296; // 2^32
  const MAX_DRAWS = 256; // safety valve for a broken random source

  // Same alphabet as the existing app.js (no I, O, l, 0, 1 to avoid look-alikes).
  const CHARSETS = Object.freeze({
    upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
    lower: "abcdefghijkmnopqrstuvwxyz",
    digit: "23456789",
    symbol: "!@#$%^&*()-_=+"
  });
  const CLASS_LIST = [CHARSETS.upper, CHARSETS.lower, CHARSETS.digit, CHARSETS.symbol];
  const ALPHABET = CLASS_LIST.join("");

  const LABELS = ["Very weak", "Weak", "Fair", "Good", "Strong"];

  /* ------------------------------------------------------------------ *
   * Secure random numbers
   * ------------------------------------------------------------------ */

  function getCrypto(cryptoObj) {
    const c = cryptoObj || (typeof globalThis !== "undefined" ? globalThis.crypto : undefined);
    if (!c || typeof c.getRandomValues !== "function") {
      throw new Error("Secure random generation is not available in this browser.");
    }
    return c;
  }

  /**
   * Uniform integer in [0, max) using rejection sampling over a Uint32Array.
   * Values at or above the largest multiple of `max` that fits in 2^32 are
   * discarded, so `% max` cannot favour small results.
   */
  function randomInt(max, cryptoObj) {
    if (!Number.isInteger(max) || max < 1 || max > UINT32_RANGE) {
      throw new RangeError("max must be an integer between 1 and 2^32.");
    }
    const c = getCrypto(cryptoObj);
    const limit = Math.floor(UINT32_RANGE / max) * max;
    const buffer = new Uint32Array(1);
    for (let attempt = 0; attempt < MAX_DRAWS; attempt++) {
      c.getRandomValues(buffer);
      if (buffer[0] < limit) return buffer[0] % max;
    }
    throw new Error("Secure random source failed to produce a usable value.");
  }

  /** Unbiased Fisher-Yates shuffle, in place. Returns the same array. */
  function shuffleInPlace(array, cryptoObj) {
    if (!Array.isArray(array)) throw new TypeError("shuffleInPlace expects an array.");
    for (let i = array.length - 1; i > 0; i--) {
      const j = randomInt(i + 1, cryptoObj);
      const tmp = array[i];
      array[i] = array[j];
      array[j] = tmp;
    }
    return array;
  }

  /* ------------------------------------------------------------------ *
   * Generator
   * ------------------------------------------------------------------ */

  function normaliseLength(length) {
    if (length === null || length === undefined || length === "") return DEFAULT_LENGTH;
    const n = Math.trunc(Number(length));
    if (!Number.isFinite(n)) return DEFAULT_LENGTH;
    return Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, n));
  }

  /**
   * Random password containing at least one upper, lower, digit and symbol.
   * One character is drawn from each class, the rest from the full alphabet,
   * then everything is shuffled so the guaranteed characters are not in
   * predictable positions. Length is clamped to [MIN_LENGTH, MAX_LENGTH].
   * Requiring all four classes excludes a minority of candidate strings
   * (about half a bit of search space at length 12, less at longer lengths).
   */
  function generatePassword(length, cryptoObj) {
    const target = normaliseLength(length);
    const c = getCrypto(cryptoObj);
    const chars = CLASS_LIST.map(function (set) {
      return set[randomInt(set.length, c)];
    });
    while (chars.length < target) {
      chars.push(ALPHABET[randomInt(ALPHABET.length, c)]);
    }
    shuffleInPlace(chars, c);
    return chars.join("");
  }

  /* ------------------------------------------------------------------ *
   * Assessment data
   * ------------------------------------------------------------------ */

  // Intentionally small and local. Entries are lower-case. Digit-only and
  // look-alike (leet) forms are matched separately, so "P@ssw0rd" needs no
  // entry of its own. A larger vetted list could be loaded lazily later.
  const COMMON = new Set([
    "123456", "1234567", "12345678", "123456789", "1234567890", "12345", "1234",
    "111111", "000000", "123123", "654321", "666666", "121212", "112233",
    "987654321", "123321", "555555", "7777777", "1q2w3e4r", "1qaz2wsx",
    "password", "password1", "password123", "pass", "passcode", "passw0rd",
    "qwerty", "qwerty123", "qwertyuiop", "qwertyui", "asdfgh", "asdfghjkl",
    "zxcvbnm", "abc123", "abcd1234", "abcdef", "abcdefg",
    "letmein", "welcome", "welcome1", "admin", "admin123", "administrator",
    "root", "toor", "login", "user", "guest", "test", "test123", "changeme",
    "default", "secret", "master", "hello", "hello123", "freedom", "whatever",
    "trustno1", "iloveyou", "loveme", "love", "lovely", "forever", "family",
    "friend", "friends", "angel", "princess", "sunshine", "monkey", "dragon",
    "tigger", "hunter", "ranger", "buster", "killer", "shadow", "football",
    "baseball", "basketball", "soccer", "hockey", "batman", "superman",
    "spiderman", "starwars", "pokemon", "naruto", "michael", "jordan",
    "jessica", "jennifer", "ashley", "daniel", "thomas", "charlie", "andrew",
    "joshua", "matthew", "hannah", "amanda", "summer", "winter", "spring",
    "autumn", "january", "february", "march", "april", "may", "june", "july",
    "august", "september", "october", "november", "december", "sunday",
    "computer", "internet", "google", "facebook", "youtube", "samsung",
    "apple", "orange", "banana", "cheese", "chocolate", "cookie", "butterfly",
    "flower", "liverpool", "arsenal", "chelsea", "barcelona", "madrid",
    "ghana", "accra", "kumasi", "blackstars", "nigeria", "lagos",
    "nexasecure", "nexasecurelabs"
  ]);

  // Alphabetic entries of 4+ letters, longest first, used to detect values that
  // are just common words glued together ("welcomesummer!").
  const COVERAGE_WORDS = Array.from(COMMON)
    .filter(function (w) { return /^[a-z]{4,}$/.test(w); })
    .sort(function (a, b) { return b.length - a.length; });

  const LEET = new Map([
    ["@", "a"], ["4", "a"], ["8", "b"], ["3", "e"], ["9", "g"], ["0", "o"],
    ["5", "s"], ["$", "s"], ["7", "t"], ["+", "t"], ["!", "i"], ["|", "l"]
  ]);

  const TRAILING = /[0-9!@#$%^&*()\-_=+.,?~]+$/;

  // 5-character windows of keyboard rows, forwards and backwards.
  const KEY_GRAMS = new Set();
  ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"].forEach(function (row) {
    const reversed = row.split("").reverse().join("");
    [row, reversed].forEach(function (r) {
      for (let i = 0; i + 5 <= r.length; i++) KEY_GRAMS.add(r.slice(i, i + 5));
    });
  });

  /* ------------------------------------------------------------------ *
   * Assessment helpers (all linear or bounded by MAX_ANALYSIS_LENGTH)
   * ------------------------------------------------------------------ */

  // "1" is ambiguous in leet speak (i or l), so two variants are produced.
  function leetVariants(s) {
    let a = "";
    let b = "";
    for (const ch of s) {
      if (ch === "1") {
        a += "i";
        b += "l";
      } else {
        const m = LEET.has(ch) ? LEET.get(ch) : ch;
        a += m;
        b += m;
      }
    }
    return a === b ? [a] : [a, b];
  }

  function inCommon(s) {
    return s.length > 0 && COMMON.has(s);
  }

  function isCommonExact(lower) {
    return inCommon(lower) || leetVariants(lower).some(inCommon);
  }

  // "Summer2024!!", "Passw0rd!" -> common word plus a trailing number/symbol tail.
  function isCommonWithSuffix(lower) {
    const stripped = lower.replace(TRAILING, "");
    if (stripped.length === 0 || stripped === lower) return false;
    return inCommon(stripped) || leetVariants(stripped).some(inCommon);
  }

  function isBuiltFromCommonWords(lower) {
    if (lower.length >= 20) return false; // long passphrases get the benefit of the doubt
    return leetVariants(lower).some(function (variant) {
      let rest = variant;
      let hit = false;
      for (let i = 0; i < COVERAGE_WORDS.length; i++) {
        const w = COVERAGE_WORDS[i];
        if (rest.indexOf(w) !== -1) {
          hit = true;
          rest = rest.split(w).join("");
        }
      }
      return hit && rest.length <= 4;
    });
  }

  function hasRepeatedRun(s, minRun) {
    let run = 1;
    for (let i = 1; i < s.length; i++) {
      run = s[i] === s[i - 1] ? run + 1 : 1;
      if (run >= minRun) return true;
    }
    return false;
  }

  function isAsciiDigit(code) { return code >= 48 && code <= 57; }
  function isAsciiLower(code) { return code >= 97 && code <= 122; }

  // Ascending or descending runs such as 1234, 9876, abcd, dcba (input lower-cased).
  function hasSequentialRun(s, minRun) {
    let run = 1;
    let dir = 0;
    for (let i = 1; i < s.length; i++) {
      const a = s.charCodeAt(i - 1);
      const b = s.charCodeAt(i);
      const d = b - a;
      const stepOk = (d === 1 || d === -1) &&
        ((isAsciiDigit(a) && isAsciiDigit(b)) || (isAsciiLower(a) && isAsciiLower(b)));
      if (stepOk && (dir === 0 || dir === d)) {
        run = dir === 0 ? 2 : run + 1;
        dir = d;
      } else if (stepOk) {
        run = 2;
        dir = d;
      } else {
        run = 1;
        dir = 0;
      }
      if (run >= minRun) return true;
    }
    return false;
  }

  function hasKeyboardWalk(lower) {
    for (let i = 0; i + 5 <= lower.length; i++) {
      if (KEY_GRAMS.has(lower.slice(i, i + 5))) return true;
    }
    return false;
  }

  // "abcabc", "Passw0rd!Passw0rd!" -> the whole value is one block repeated.
  function isRepeatedBlock(s) {
    const n = s.length;
    if (n < 4) return false;
    for (let u = 1; u <= n / 2; u++) {
      if (n % u === 0 && s.slice(0, u).repeat(n / u) === s) return true;
    }
    return false;
  }

  /* ------------------------------------------------------------------ *
   * Assessment
   * ------------------------------------------------------------------ */

  function emptyAssessment() {
    return {
      empty: true,
      truncated: false,
      flagged: false,
      checks: [false, false, false, false],
      passed: 0,
      score: 0,
      label: "Not checked",
      findings: []
    };
  }

  /**
   * Educational estimate only. Never throws, never echoes the input.
   * Returns { empty, truncated, flagged, checks[4], passed, score 0-4, label, findings[{code,message}] }.
   *
   * checks (same order as the existing list in platform/index.html):
   *   0  12 or more characters
   *   1  upper and lower case letters
   *   2  a number and a symbol
   *   3  no common password or predictable pattern found
   * Anything common or predictable caps the score at "Weak" however many other
   * checks pass. Score 4 ("Strong") additionally needs 16 or more characters AND
   * an input short enough to be analysed in full: anything longer than
   * MAX_ANALYSIS_LENGTH is capped at 3 ("Good") because its tail was not examined.
   */
  function assessPassword(value) {
    if (typeof value !== "string" || value.length === 0) return emptyAssessment();

    const fullLength = value.length;
    const truncated = fullLength > MAX_ANALYSIS_LENGTH;
    const sample = truncated ? value.slice(0, MAX_ANALYSIS_LENGTH) : value;
    const lower = sample.toLowerCase();

    const findings = [];
    let flagged = false;
    let exactCommon = false;
    function flag(code, message) {
      flagged = true;
      findings.push({ code: code, message: message });
    }

    if (isCommonExact(lower)) {
      exactCommon = true;
      flag("common-password", "This is a very common password or a trivial variation of one.");
    } else if (isCommonWithSuffix(lower)) {
      flag("common-base", "This is a common word with a number or symbol added to the end.");
    } else if (isBuiltFromCommonWords(lower)) {
      flag("common-words", "This is built from common words that attackers try first.");
    }
    if (/^\p{Nd}+$/u.test(sample)) flag("digits-only", "Numbers only are quick to guess.");
    if (hasRepeatedRun(sample, 3)) flag("repeat-run", "It repeats the same character three or more times in a row.");
    if (hasSequentialRun(lower, 4)) flag("sequence", "It contains a simple sequence such as 1234 or abcd.");
    if (hasKeyboardWalk(lower)) flag("keyboard-walk", "It follows a keyboard pattern such as qwert.");
    if (isRepeatedBlock(lower)) flag("repeated-block", "It is one short block of characters repeated.");

    if (fullLength < 8) {
      findings.push({ code: "too-short", message: "Fewer than 8 characters can be guessed quickly by brute force." });
    }
    if (truncated) {
      findings.push({
        code: "truncated",
        message: "Only the first " + MAX_ANALYSIS_LENGTH + " characters were analysed, so this cannot be rated Strong."
      });
    }

    const hasLower = /\p{Ll}/u.test(sample);
    const hasUpper = /\p{Lu}/u.test(sample);
    const hasDigit = /\p{Nd}/u.test(sample);
    const hasSymbol = /[^\p{L}\p{N}\p{M}]/u.test(sample); // combining accents are not symbols

    const checks = [
      fullLength >= 12,
      hasLower && hasUpper,
      hasDigit && hasSymbol,
      !flagged
    ];
    const passed = checks.filter(Boolean).length;

    let score = passed;
    if (flagged) score = Math.min(score, exactCommon ? 0 : 1);
    if (fullLength < 8) score = Math.min(score, 1);
    else if (fullLength < 16) score = Math.min(score, 3);
    // Part of the input was never examined, so it cannot earn the top rating.
    if (truncated) score = Math.min(score, 3);

    return {
      empty: false,
      truncated: truncated,
      flagged: flagged,
      checks: checks,
      passed: passed,
      score: score,
      label: LABELS[score],
      findings: findings
    };
  }

  return Object.freeze({
    MIN_LENGTH: MIN_LENGTH,
    MAX_LENGTH: MAX_LENGTH,
    DEFAULT_LENGTH: DEFAULT_LENGTH,
    MAX_ANALYSIS_LENGTH: MAX_ANALYSIS_LENGTH,
    CHARSETS: CHARSETS,
    randomInt: randomInt,
    shuffleInPlace: shuffleInPlace,
    generatePassword: generatePassword,
    assessPassword: assessPassword
  });
});