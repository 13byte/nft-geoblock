//! Contract: crate-private helpers that reproduce the Python `str` primitives the oracle applies
//! to user text before validating it.
//! Inputs: `&str`/`char`. Outputs: trimmed slices, decimal digit values.
//! Invariants: `py_strip` removes exactly the characters for which Python 3.14 `str.isspace()`
//! is true; `py_decimal_value` returns `Some` exactly for Unicode category `Nd` (Unicode 16.0,
//! the database of Python 3.14), which is what Python's `re` `\d` and `int()` accept.
//! Both facts are checked against the committed vectors (`tests/python_vectors.rs`).
//! Must not: allocate, or accept characters Python would reject.

/// Python `str.isspace()`: Unicode `White_Space` plus the four ASCII separators 0x1C..=0x1F.
pub(crate) fn py_is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()` with no arguments.
pub(crate) fn py_strip(text: &str) -> &str {
    text.trim_matches(py_is_space)
}

/// First code point (digit zero) of every run of ten `Nd` characters in Unicode 16.0.
const ND_ZEROS: [u32; 76] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66,
    0xDE6, 0xE50, 0xED0, 0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
    0x104A0, 0x10D30, 0x10D40, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0,
    0x11650, 0x116C0, 0x116D0, 0x116DA, 0x11730, 0x118E0, 0x11950, 0x11BF0, 0x11C50, 0x11D50,
    0x11DA0, 0x11F50, 0x16130, 0x16A60, 0x16AC0, 0x16B50, 0x16D70, 0x1CCF0, 0x1D7CE, 0x1D7D8,
    0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E4F0, 0x1E5F1, 0x1E950, 0x1FBF0,
];

/// Decimal value of a Unicode `Nd` character, as Python `int()` reads it.
pub(crate) fn py_decimal_value(c: char) -> Option<u8> {
    let point = u32::from(c);
    let index = ND_ZEROS
        .partition_point(|&zero| zero <= point)
        .checked_sub(1)?;
    let offset = point.checked_sub(ND_ZEROS[index])?;
    if offset < 10 {
        u8::try_from(offset).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{ND_ZEROS, py_decimal_value, py_strip};

    #[test]
    fn zero_table_is_strictly_ascending_and_runs_do_not_overlap() {
        assert!(ND_ZEROS.windows(2).all(|pair| pair[0] + 10 <= pair[1]));
    }

    #[test]
    fn decimal_values() {
        assert_eq!(py_decimal_value('0'), Some(0));
        assert_eq!(py_decimal_value('9'), Some(9));
        assert_eq!(py_decimal_value('\u{663}'), Some(3));
        assert_eq!(py_decimal_value('\u{FF19}'), Some(9));
        assert_eq!(py_decimal_value('a'), None);
        assert_eq!(py_decimal_value('/'), None);
        assert_eq!(py_decimal_value(':'), None);
        assert_eq!(
            py_decimal_value('\u{2155}'),
            None,
            "vulgar fraction is No, not Nd"
        );
        assert_eq!(
            py_decimal_value('\u{B2}'),
            None,
            "superscript two is No, not Nd"
        );
    }

    #[test]
    fn strip_includes_ascii_separators_but_not_zero_width_space() {
        assert_eq!(py_strip("\u{1c}\u{1f} KR\u{3000}\n"), "KR");
        assert_eq!(py_strip("\u{200b}KR"), "\u{200b}KR");
    }
}
