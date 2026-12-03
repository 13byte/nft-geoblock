//! Contract: JSON text byte-identical to the oracle's `json.dumps` calls, and SHA-256 digests.
//! Inputs: `serde_json::Value`s (objects are key-sorted: `serde_json` is built without
//! `preserve_order`, and code point order is Python's `sort_keys` order), bytes.
//! Outputs: JSON strings, `Sha256Hex`.
//! Invariants:
//! - `canonical_json(v)` == Python `json.dumps(v, ensure_ascii=True, sort_keys=True,
//!   separators=(",", ":"))` (dataset hash, catalog identity, policy hash, stored documents).
//! - `canonical_json_unicode(v)` == Python `json.dumps(v, ensure_ascii=False, sort_keys=True)`
//!   (default separators `", "` and `": "`; `runtime_state.value` in `store.py`).
//! - floats print like Python `float.__repr__` (`python_float_repr`, also giving `json.dumps`'
//!   `NaN`/`Infinity` spellings, which a `Value` cannot hold).
//! - `Sha256Hex` is always 64 lowercase hex digits.
//!
//! Must not: iterate an unordered map into output.

use core::fmt;
use core::fmt::Write as _;
use std::io;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use serde_json::ser::{CharEscape, Formatter};
use sha2::digest::Output;
use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// `serde_json` formatter with Python `json.dumps` separators, float text and (optionally)
/// `ensure_ascii` escaping. Control characters, `"` and `\` are escaped by `serde_json` exactly
/// as Python escapes them.
struct PythonFormatter {
    ensure_ascii: bool,
    compact: bool,
}

impl PythonFormatter {
    fn separator(&self) -> &'static [u8] {
        if self.compact { b"," } else { b", " }
    }
}

impl Formatter for PythonFormatter {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(python_float_repr(value).as_bytes())
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(self.separator())
        }
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(self.separator())
        }
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(if self.compact { b":" } else { b": " })
    }

    /// `ensure_ascii`: every character outside `' '..='~'` becomes `\uXXXX` (UTF-16 units).
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        if !self.ensure_ascii || fragment.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return writer.write_all(fragment.as_bytes());
        }
        let mut units = [0_u16; 2];
        for c in fragment.chars() {
            if (' '..='~').contains(&c) {
                write!(writer, "{c}")?;
            } else {
                for unit in c.encode_utf16(&mut units) {
                    write!(writer, "\\u{unit:04x}")?;
                }
            }
        }
        Ok(())
    }

    fn write_char_escape<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        escape: CharEscape,
    ) -> io::Result<()> {
        serde_json::ser::CompactFormatter.write_char_escape(writer, escape)
    }
}

fn python_json(value: &Value, formatter: PythonFormatter) -> String {
    let mut out = Vec::with_capacity(256);
    let mut serializer = serde_json::Serializer::with_formatter(&mut out, formatter);
    // Serializing a `Value` into a `Vec` cannot fail, and every byte written is either ASCII or
    // a whole UTF-8 sequence copied from a `str`.
    let _ = value.serialize(&mut serializer);
    String::from_utf8(out).unwrap_or_default()
}

/// Python `json.dumps(v, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    python_json(
        value,
        PythonFormatter {
            ensure_ascii: true,
            compact: true,
        },
    )
}

/// Python `json.dumps(v, ensure_ascii=False, sort_keys=True)` (default separators).
#[must_use]
pub fn canonical_json_unicode(value: &Value) -> String {
    python_json(
        value,
        PythonFormatter {
            ensure_ascii: false,
            compact: false,
        },
    )
}

/// Python `float.__repr__`, with `json.dumps` spellings for non-finite values.
#[must_use]
pub fn python_float_repr(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_owned();
    }
    // Rust's `{:e}` prints the shortest round-trip digits, as Python's `repr` does.
    let sci = format!("{value:e}");
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa),
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    if !(-4..16).contains(&exponent) {
        let (head, tail) = digits.split_at(1);
        let dot = if tail.is_empty() {
            String::new()
        } else {
            format!(".{tail}")
        };
        let exp_sign = if exponent < 0 { '-' } else { '+' };
        return format!("{sign}{head}{dot}e{exp_sign}{:02}", exponent.unsigned_abs());
    }
    let point = exponent + 1; // digits before the decimal point
    if point <= 0 {
        let zeros = "0".repeat(usize::try_from(-point).unwrap_or(0));
        return format!("{sign}0.{zeros}{digits}");
    }
    let point = usize::try_from(point).unwrap_or(0);
    if digits.len() <= point {
        let zeros = "0".repeat(point - digits.len());
        format!("{sign}{digits}{zeros}.0")
    } else {
        let (int_part, frac_part) = digits.split_at(point);
        format!("{sign}{int_part}.{frac_part}")
    }
}

/// 64 lowercase hexadecimal digits.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// Accept exactly 64 lowercase hex digits (`bundle.is_sha256`).
    pub fn parse(text: &str) -> Result<Self, CoreError> {
        if text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(CoreError::InvalidSha256(text.to_owned()))
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The hex text of a finished SHA-256 digest.
    #[must_use]
    pub fn from_digest(digest: &Output<Sha256>) -> Self {
        let mut text = String::with_capacity(64);
        for byte in digest.iter() {
            let _ = write!(text, "{byte:02x}");
        }
        Self(text)
    }

    /// The first 12 hex digits (legacy chain/set name suffix).
    #[must_use]
    pub fn short12(&self) -> &str {
        self.0.get(..12).unwrap_or(&self.0)
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Sha256Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_digest(&Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    #[test]
    fn compact_ascii_form() {
        let value = json!({
            "b": [1, {}],
            "a": [],
            "\u{e9}": "\u{7f}\u{0}\u{2028}\u{1F600}\u{e9}\"\\\n\r\t\u{8}\u{c}\u{1f}",
            "n": null,
            "t": true,
            "f": false,
            "i": -9_007_199_254_740_993_i64,
            "u": u64::MAX,
        });
        assert_eq!(
            canonical_json(&value),
            r#"{"a":[],"b":[1,{}],"f":false,"i":-9007199254740993,"n":null,"t":true,"u":18446744073709551615,"\u00e9":"\u007f\u0000\u2028\ud83d\ude00\u00e9\"\\\n\r\t\b\f\u001f"}"#
        );
    }

    #[test]
    fn default_separator_unicode_form() {
        let value = json!({"b": [1, {}, 600.0], "a": "\u{7f}\u{0}\u{2028}\u{1F600}\u{e9}"});
        assert_eq!(
            canonical_json_unicode(&value),
            "{\"a\": \"\u{7f}\\u0000\u{2028}\u{1F600}\u{e9}\", \"b\": [1, {}, 600.0]}"
        );
    }

    #[test]
    fn float_repr_matches_python() {
        let cases = [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (600.0, "600.0"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-7, "1.5e-07"),
            (0.1, "0.1"),
            (123.456, "123.456"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (5e-324, "5e-324"),
            (1_733_133_600.123_456_7, "1733133600.1234567"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
            (-2.5e20, "-2.5e+20"),
            (9_999_999_999_999_998.0, "9999999999999998.0"),
        ];
        for (value, text) in cases {
            assert_eq!(python_float_repr(value), text, "{value:e}");
        }
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"").as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let abc = sha256_hex(b"abc");
        assert_eq!(
            abc.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(abc.short12(), "ba7816bf8f01");
        assert_eq!(Sha256Hex::parse(abc.as_str()), Ok(abc.clone()));
        assert!(Sha256Hex::parse(&abc.as_str().to_uppercase()).is_err());
        assert!(Sha256Hex::parse(&abc.as_str()[1..]).is_err());
        assert!(serde_json::from_str::<Sha256Hex>("\"abc\"").is_err());
        assert_eq!(serde_json::to_string(&abc).ok(), Some(format!("\"{abc}\"")));
    }

    proptest! {
        #[test]
        fn compact_json_is_ascii_and_parses_back(text in "\\PC*", key in "\\PC{0,8}", number in any::<i64>()) {
            prop_assume!(key != "n");
            let mut entries = serde_json::Map::new();
            entries.insert(key.clone(), Value::String(text.clone()));
            entries.insert("n".to_owned(), Value::from(number));
            let json = canonical_json(&Value::Object(entries));
            prop_assert!(json.is_ascii());
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&json);
            prop_assert!(parsed.is_ok());
            let parsed = parsed.unwrap_or_default();
            prop_assert_eq!(parsed.get(&key).and_then(|v| v.as_str()), Some(text.as_str()));
        }

        #[test]
        fn float_repr_round_trips(bits in any::<u64>()) {
            let value = f64::from_bits(bits);
            prop_assume!(value.is_finite());
            let text = python_float_repr(value);
            prop_assert_eq!(text.parse::<f64>().map(f64::to_bits), Ok(bits));
        }
    }
}
