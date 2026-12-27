// Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)
// Licence: PolyForm Shield 1.0.0, https://polyformproject.org/licenses/shield/1.0.0
//
// RFC 8785 (JCS) for the documents this library hashes or checks a signature over: the keyset, the
// binding statement and the published list.
//
// The publisher, the gateway and the Rust verifier each have their own canonicaliser. They agree on
// every document that is published today, but not on every JSON value: the Rust one sorts
// `"name":value` pairs as text and prints numbers as it parsed them. So this one accepts only the
// values on which all of them give the same bytes, and refuses the rest instead of guessing:
//
//   * member names are printable ASCII without space, `!`, `"` and `\`, and not empty;
//   * numbers are integers a double holds exactly (no fraction, no exponent that matters, no -0);
//   * strings are well-formed Unicode (no lone surrogate).

const NAME = /^[#-[\]-~]+$/;

/**
 * @param {unknown} value a value from JSON.parse
 * @returns {string} its canonical form
 */
export function jcs(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "string") return string(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new TypeError("a number that is not a plain integer cannot be canonicalised the same way everywhere");
    }
    return String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  if (typeof value === "object") {
    const names = Object.keys(value);
    for (const name of names) {
      if (!NAME.test(name)) {
        throw new TypeError("a member name outside plain ASCII cannot be ordered the same way everywhere");
      }
    }
    names.sort();
    return "{" + names.map((name) => string(name) + ":" + jcs(/** @type {any} */ (value)[name])).join(",") + "}";
  }
  throw new TypeError("not a JSON value");
}

function string(text) {
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw new TypeError("a string holds a lone surrogate");
      i++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new TypeError("a string holds a lone surrogate");
    }
  }
  return JSON.stringify(text);
}
