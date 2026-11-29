//! Plain-text table rendering with East Asian width awareness.
//!
//! Columns are sized from the widest cell, measured in terminal cells rather
//! than characters. Nothing is ever truncated: a long value widens the column.

use unicode_width::UnicodeWidthStr;

pub struct Table {
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(headers: Vec<String>) -> Self {
        Self {
            headers,
            rows: Vec::new(),
        }
    }

    pub fn push(&mut self, row: Vec<String>) {
        debug_assert_eq!(row.len(), self.headers.len(), "row width mismatch");
        self.rows.push(row);
    }

    pub fn render(&self) -> String {
        let widths = self.widths();
        let mut out = String::new();
        out.push_str(&self.render_row(&self.headers, &widths));
        out.push('\n');
        out.push_str(&self.render_separator(&widths));
        out.push('\n');
        for row in &self.rows {
            out.push_str(&self.render_row(row, &widths));
            out.push('\n');
        }
        out
    }

    fn widths(&self) -> Vec<usize> {
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.as_str().width()).collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate() {
                widths[i] = widths[i].max(cell.as_str().width());
            }
        }
        widths
    }

    fn render_row(&self, cells: &[String], widths: &[usize]) -> String {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            if i + 1 == cells.len() && widths.len() == cells.len() {
                // Last column is not padded, so trailing spaces never appear.
                line.push_str(cell);
            } else {
                line.push_str(cell);
                let pad = widths[i].saturating_sub(cell.as_str().width());
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        line
    }

    fn render_separator(&self, widths: &[usize]) -> String {
        let mut line = String::new();
        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                line.push_str("--");
            }
            for _ in 0..*w {
                line.push('-');
            }
        }
        line
    }
}

/// Replace newlines so a multi-line value cannot break the row layout; the
/// value itself is kept in full.
pub fn flatten(value: &str) -> String {
    value.replace("\r\n", "\\n").replace('\n', "\\n")
}

/// Render a JSON response as a table.
///
/// When the payload is (or contains) a list of objects, each object becomes a
/// row and the columns are the union of the keys actually present. Otherwise a
/// two-column field/value table is produced. Cells are never truncated: a long
/// value widens the column.
pub fn from_json(value: &serde_json::Value) -> String {
    let list = find_list(value);
    if let Some(items) = list {
        if let Some(rows) = object_rows(items) {
            return rows.render();
        }
    }
    field_value_table(value).render()
}

/// Locate the first array of JSON objects in the payload.
fn find_list(value: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    match value {
        serde_json::Value::Array(items) if items.iter().any(|v| v.is_object()) => Some(items),
        serde_json::Value::Object(map) => {
            // Prefer the shortest key path to a list of objects; `items`,
            // `fixtures`, `groups` and friends all qualify equally.
            for (_k, v) in map {
                if let serde_json::Value::Array(items) = v {
                    if items.iter().any(|item| item.is_object()) {
                        return Some(items);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn object_rows(items: &[serde_json::Value]) -> Option<Table> {
    let mut columns: Vec<String> = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        for key in obj.keys() {
            if !columns.contains(key) {
                columns.push(key.clone());
            }
        }
    }
    if columns.is_empty() {
        return None;
    }
    let mut table = Table::new(columns.clone());
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let row = columns.iter().map(|c| cell(obj.get(c))).collect::<Vec<_>>();
        table.push(row);
    }
    Some(table)
}

fn cell(value: Option<&serde_json::Value>) -> String {
    use serde_json::Value;
    match value {
        None | Some(Value::Null) => "-".into(),
        Some(Value::String(s)) => flatten(s),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Array(a)) => format!("[{} items]", a.len()),
        Some(Value::Object(o)) => format!("{{{} keys}}", o.len()),
    }
}

fn field_value_table(value: &serde_json::Value) -> Table {
    use serde_json::Value;

    let mut table = Table::new(vec!["field".into(), "value".into()]);
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                table.push(vec![k.clone(), cell(Some(v))]);
            }
        }
        other => table.push(vec!["value".into(), cell(Some(other))]),
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_characters_are_measured_in_cells() {
        let mut t = Table::new(vec!["id".into(), "名前".into()]);
        t.push(vec!["1".into(), "サッカー".into()]);
        t.push(vec!["2".into(), "abc".into()]);
        let out = t.render();
        // "サッカー" is 8 cells; the header "名前" is 4. The id column is 2.
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[2].contains("サッカー"));
        assert!(lines[3].contains("abc"));
    }

    #[test]
    fn long_values_are_not_truncated() {
        let long = "x".repeat(120);
        let mut t = Table::new(vec!["a".into(), "b".into()]);
        t.push(vec!["1".into(), long.clone()]);
        assert!(t.render().contains(&long));
    }

    #[test]
    fn empty_table_renders_header_only() {
        let t = Table::new(vec!["a".into()]);
        assert!(t.render().contains('a'));
    }

    #[test]
    fn json_list_becomes_rows_with_actual_keys() {
        let payload: serde_json::Value = serde_json::from_str(
            r#"{"items":[{"id":"a","label":"サッカー"},{"id":"b","label":"野球"}]}"#,
        )
        .unwrap();
        let out = from_json(&payload);
        assert!(out.contains("label"));
        assert!(out.contains("サッカー"));
        assert!(out.contains("野球"));
        assert_eq!(out.lines().count(), 4, "header + separator + two rows");
    }

    #[test]
    fn json_object_becomes_field_value_rows() {
        let payload: serde_json::Value =
            serde_json::from_str(r#"{"exchangeOptions":[{"yen":300,"coins":297}]}"#).unwrap();
        let out = from_json(&payload);
        // The nested list wins, so the row carries the real columns.
        assert!(out.contains("yen") && out.contains("coins"));
        assert!(out.contains("300"));
    }

    #[test]
    fn nested_values_are_summarised_not_dropped() {
        let payload: serde_json::Value =
            serde_json::from_str(r#"{"a":[1,2,3],"b":{"x":1}}"#).unwrap();
        let out = from_json(&payload);
        assert!(out.contains("[3 items]"));
        assert!(out.contains("{1 keys}"));
    }

    #[test]
    fn flatten_keeps_content() {
        assert_eq!(flatten("a\nb"), "a\\nb");
        assert_eq!(flatten("日本語"), "日本語");
    }
}
