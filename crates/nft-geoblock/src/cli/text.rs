//! Contract: text-mode rendering helpers: `key: value` lines and aligned tables.
//! Inputs: any serialisable report, or a header and rows of cells.
//! Outputs: English text ending with a newline (a table with no rows is its header line).
//! Invariants: nested objects flatten to dotted keys (`apply.mode: full`), array elements to
//! indexed keys (`steps.0.name`), arrays of scalars to one comma-separated value; `null`,
//! empty strings and empty arrays/objects print `-`; keys are sorted (deterministic); table
//! columns are padded to the widest cell, the last column is not padded.
//! Must not: print.

use core::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("-".to_owned()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        Value::String(text) if text.is_empty() => Some("-".to_owned()),
        Value::String(text) => Some(text.clone()),
        Value::Array(items) if items.is_empty() => Some("-".to_owned()),
        Value::Object(map) if map.is_empty() => Some("-".to_owned()),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Array(_) | Value::Object(_) => None,
                other => scalar(other),
            })
            .collect::<Option<Vec<String>>>()
            .map(|parts| parts.join(", ")),
        Value::Object(_) => None,
    }
}

fn flatten(prefix: &str, value: &Value, out: &mut String) {
    if let Some(text) = scalar(value) {
        let _ = writeln!(out, "{prefix}: {text}");
        return;
    }
    let join = |key: &str| {
        if prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{prefix}.{key}")
        }
    };
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                flatten(&join(key), item, out);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                flatten(&join(&index.to_string()), item, out);
            }
        }
        _ => {}
    }
}

/// `key: value` lines of a report.
#[must_use]
pub fn key_values<T: Serialize>(data: &T) -> String {
    let value = serde_json::to_value(data).unwrap_or(Value::Null);
    let mut out = String::new();
    match &value {
        Value::Object(map) if !map.is_empty() => flatten("", &value, &mut out),
        other => {
            let _ = writeln!(out, "{}", scalar(other).unwrap_or_default());
        }
    }
    out
}

/// An aligned table with a header line.
#[must_use]
pub fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = header.iter().map(|cell| cell.chars().count()).collect();
    for row in rows {
        for (index, cell) in row.iter().enumerate() {
            if let Some(width) = widths.get_mut(index) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut out = String::new();
    row_line(&mut out, &widths, header);
    for row in rows {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        row_line(&mut out, &widths, &cells);
    }
    out
}

fn row_line(out: &mut String, widths: &[usize], cells: &[&str]) {
    let mut text = String::new();
    for (index, cell) in cells.iter().enumerate() {
        let width = widths.get(index).copied().unwrap_or(0);
        if index + 1 == widths.len() {
            text.push_str(cell);
        } else {
            let _ = write!(text, "{cell:<width$}  ");
        }
    }
    out.push_str(text.trim_end());
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{key_values, table};

    #[test]
    fn nested_values_flatten_to_dotted_keys() {
        let data = json!({
            "b": {"mode": "full", "steps": [{"name": "x", "ok": true}]},
            "a": null,
            "list": ["KR", "US"],
            "empty": [],
            "n": 3
        });
        assert_eq!(
            key_values(&data),
            "a: -\nb.mode: full\nb.steps.0.name: x\nb.steps.0.ok: true\nempty: -\nlist: KR, US\nn: 3\n"
        );
    }

    #[test]
    fn table_aligns_columns_and_trims_the_last() {
        let rows = vec![
            vec!["KR".to_owned(), "allow".to_owned(), "Korea".to_owned()],
            vec!["US".to_owned(), "block".to_owned(), String::new()],
        ];
        assert_eq!(
            table(&["CODE", "ACTION", "NAME"], &rows),
            "CODE  ACTION  NAME\nKR    allow   Korea\nUS    block\n"
        );
    }
}
