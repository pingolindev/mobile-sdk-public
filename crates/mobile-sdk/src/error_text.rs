// Copyright (c) 2026 Pingolin LLC
//
// This file is part of Pingolin Mobile SDK.
//
// Pingolin Mobile SDK is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Pingolin Mobile SDK is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License

//! What the SDK says of another library's error, in an error of its own or in
//! a log line.
//!
//! Several libraries quote what they were given. serde writes the value it
//! met, SQLite the words of a query and the path of a file, reqwest the
//! address it asked for. The value can be decrypted, a query is what a person
//! typed, and a tile's name says where they looked. The apps log the SDK's
//! errors, so these texts name the kind of failure and its place only.

use serde_json::error::Category;

/// A JSON error: its kind, with the line and column where there is one.
pub(crate) fn json(e: &serde_json::Error) -> String {
    let kind = match e.classify() {
        Category::Io => "JSON that cannot be read or written",
        Category::Syntax => "not JSON",
        Category::Data => "JSON of another shape",
        Category::Eof => "JSON that ends too early",
    };
    match e.line() {
        0 => kind.to_string(),
        line => format!("{kind} at line {line}, column {}", e.column()),
    }
}

/// An SQLite error: its code, and what the code means.
pub(crate) fn sql(e: &rusqlite::Error) -> String {
    use rusqlite::Error::*;
    match e {
        SqliteFailure(code, _) | SqlInputError { error: code, .. } => code.to_string(),
        QueryReturnedNoRows => "no rows".to_string(),
        InvalidColumnType(..) | FromSqlConversionFailure(..) | IntegralValueOutOfRange(..) | Utf8Error(..) => {
            "a column of another type".to_string()
        }
        InvalidPath(_) | NulError(_) => "a path SQLite cannot open".to_string(),
        _ => "an SQLite call that does not fit the file".to_string(),
    }
}

/// A network error with its causes, without the address.
pub(crate) fn net(e: reqwest::Error) -> String {
    format!("{:?}", e.without_url())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_error_says_its_kind_and_place_only() {
        let of = |text: &str| json(&serde_json::from_str::<Vec<f64>>(text).unwrap_err());
        assert_eq!(of(r#"[1, "Rosenweg 14"]"#), "JSON of another shape at line 1, column 17");
        assert_eq!(of("[1, Rosenweg]"), "not JSON at line 1, column 5");
        assert_eq!(of("[1, 2"), "JSON that ends too early at line 1, column 5");
    }

    /// SQLite repeats the words of a full-text query it can't read.
    #[test]
    fn an_sqlite_error_does_not_repeat_the_query() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE VIRTUAL TABLE t USING fts5(name); CREATE TABLE u (name TEXT); INSERT INTO u VALUES ('Rosenweg');").unwrap();
        let search = |words: &str| conn.query_row("SELECT rowid FROM t WHERE t MATCH ?1", [words], |r| r.get::<_, i64>(0)).unwrap_err();
        let e = search("rosenweg: 14");
        assert!(e.to_string().contains("rosenweg"), "SQLite's own words: {e}");
        assert!(!sql(&e).contains("rosenweg"), "{}", sql(&e));
        let e = conn.prepare("SELECT Rosenweg FROM t").unwrap_err();
        assert!(!sql(&e).contains("Rosenweg"), "{}", sql(&e));
        let e = conn.query_row("SELECT name FROM u", [], |r| r.get::<_, i64>(0)).unwrap_err();
        assert_eq!(sql(&e), "a column of another type");
    }
}
