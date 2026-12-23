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

//! What a search on the area and place files asks, from what was typed.
//!
//! One reading of the words serves three queries: the full-text query on a
//! tile's `addresses_fts` / `pois_fts` (every published file carries them, and
//! a tile written from a compact cell builds them), the LIKE patterns for a tile
//! without them, and the street lookup in a city's shard. An address is written
//! in more than one way, so each word stands for its other forms too: "n" for
//! North and "north" for N, "st" and "street", "6th" and "sixth", "ss" and "ß".
//! A house number is a whole word ("121" is not 1212), a possessive is found
//! with or without its apostrophe ("pinks" finds Pink's), and full stops go
//! ("st." is st). A word the files hold nothing like is looked up in the
//! index's own words for one a typo away (`corrections`).

use rusqlite::Connection;

use crate::geocoding::{osa_distance_within, typo_budget};

/// What a word is, which decides how it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// All digits, a house number: matched whole.
    Number,
    /// "6th", "21st": matched whole, and as its word ("sixth").
    Ordinal,
    /// One letter: matched whole ("854 I St" asks for the I street), and a
    /// compass letter as its word too (n, north).
    Letter,
    /// Anything else: matched as the start of a word ("sacra" finds Sacramento).
    Word,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub text: String,
    pub kind: Kind,
}

/// A search's words, and the postcode it names, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Words {
    pub tokens: Vec<Token>,
    /// Five digits after the first word ("starbucks 95354", "1315 10th st
    /// sacramento 95814"): a postcode, which the rows found must carry. First,
    /// five digits are a house number ("20000 east colfax").
    pub postcode: Option<String>,
}

/// One form a word may take in a row: the start of a word, or a whole word (or a
/// phrase of words, "togo s").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Form {
    Prefix(String),
    Whole(String),
}

const ORDINALS: &[(&str, &str)] = &[
    ("first", "1st"), ("second", "2nd"), ("third", "3rd"), ("fourth", "4th"), ("fifth", "5th"),
    ("sixth", "6th"), ("seventh", "7th"), ("eighth", "8th"), ("ninth", "9th"), ("tenth", "10th"),
    ("eleventh", "11th"), ("twelfth", "12th"), ("thirteenth", "13th"), ("fourteenth", "14th"),
    ("fifteenth", "15th"), ("sixteenth", "16th"), ("seventeenth", "17th"), ("eighteenth", "18th"),
    ("nineteenth", "19th"), ("twentieth", "20th"), ("thirtieth", "30th"), ("fortieth", "40th"),
    ("fiftieth", "50th"), ("sixtieth", "60th"), ("seventieth", "70th"), ("eightieth", "80th"),
    ("ninetieth", "90th"), ("hundredth", "100th"),
];

const DIRECTIONS: &[(&str, &str)] = &[
    ("north", "n"), ("south", "s"), ("east", "e"), ("west", "w"),
    ("northeast", "ne"), ("northwest", "nw"), ("southeast", "se"), ("southwest", "sw"),
];

const STREET_TYPES: &[(&str, &str)] = &[
    ("street", "st"), ("avenue", "ave"), ("boulevard", "blvd"), ("road", "rd"), ("drive", "dr"),
    ("lane", "ln"), ("court", "ct"), ("place", "pl"), ("terrace", "ter"), ("parkway", "pkwy"),
    ("highway", "hwy"), ("circle", "cir"), ("square", "sq"), ("straße", "str"),
];

/// The words of `query`, as the files are searched for them.
pub(crate) fn words(query: &str) -> Words {
    let mut tokens: Vec<Token> = query
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/'))
        .map(|t| {
            t.to_lowercase()
                .chars()
                .filter(|c| !matches!(c, '\'' | '\u{2019}' | '.' | '#' | '(' | ')' | '"' | ':' | '*' | '^'))
                .collect::<String>()
        })
        .map(|t| t.trim_matches('-').to_string())
        .filter(|t| !t.is_empty())
        .map(|text| {
            let kind = if text.bytes().all(|b| b.is_ascii_digit()) {
                Kind::Number
            } else if is_numeric_ordinal(&text) {
                Kind::Ordinal
            } else if text.chars().count() == 1 {
                Kind::Letter
            } else {
                Kind::Word
            };
            Token { text, kind }
        })
        .collect();
    let postcode = tokens
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, t)| t.kind == Kind::Number && t.text.len() == 5)
        .map(|(i, _)| i);
    let postcode = postcode.map(|i| tokens.remove(i).text);
    Words { tokens, postcode }
}

/// Whether `word` has a digit in it: a number, or a word with one ("1311", "221b",
/// "6th", "b2042"). Such a word has to be typed right: a number typed is never
/// nearly another.
pub(crate) fn has_digit(word: &str) -> bool {
    word.bytes().any(|b| b.is_ascii_digit())
}

/// The numbers written in `text`, in order: "1311 union street" [1311], "pier39"
/// [39]. A name nearly what was typed holds the same ones.
pub(crate) fn numbers(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).collect()
}

fn is_numeric_ordinal(t: &str) -> bool {
    ["st", "nd", "rd", "th"].iter().any(|s| {
        t.strip_suffix(s).is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Every form `t` may take in a row, the typed one first.
pub(crate) fn forms(t: &Token) -> Vec<Form> {
    let w = t.text.as_str();
    let mut out = match t.kind {
        Kind::Number | Kind::Ordinal | Kind::Letter => vec![Form::Whole(w.to_string())],
        Kind::Word => vec![Form::Prefix(w.to_string())],
    };
    for &(word, num) in ORDINALS {
        if w == word {
            out.push(Form::Whole(num.to_string()));
        } else if w == num {
            out.push(Form::Prefix(word.to_string()));
        }
    }
    for &(full, abbr) in DIRECTIONS.iter().chain(STREET_TYPES) {
        if w == full {
            out.push(Form::Whole(abbr.to_string()));
        } else if w == abbr {
            out.push(Form::Prefix(full.to_string()));
        }
    }
    // Typed so far, a street type's abbreviation ("pk" of pkwy, "av" of ave):
    // its full word too.
    if t.kind == Kind::Word && w.chars().count() >= 2 {
        for &(full, abbr) in STREET_TYPES {
            if abbr.len() > w.len() && abbr.starts_with(w) {
                out.push(Form::Prefix(full.to_string()));
            }
        }
    }
    if t.kind == Kind::Word {
        if w.contains("ss") {
            out.push(Form::Prefix(w.replace("ss", "ß")));
        }
        if w.contains('ß') {
            out.push(Form::Prefix(w.replace('ß', "ss")));
        }
        // Typed without its apostrophe: also the stem then a whole "s", the
        // possessive as an index splits "Pink's" (the web's rule).
        if w.chars().count() >= 3 && w.ends_with('s') {
            out.push(Form::Whole(format!("{} s", &w[..w.len() - 1])));
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|f| seen.insert(f.clone()));
    out
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// The full-text query for `column` (`text` of `addresses_fts`, `name` of
/// `pois_fts`): every word, in one of its forms or `more[i]`'s whole words.
pub(crate) fn fts_query(column: &str, tokens: &[Token], more: &[Vec<String>]) -> String {
    tokens
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let mut terms: Vec<String> = forms(t)
                .iter()
                .map(|f| match f {
                    Form::Prefix(s) => format!("{column} : {}*", quoted(s)),
                    Form::Whole(s) => format!("{column} : {}", quoted(s)),
                })
                .collect();
            for m in more.get(i).into_iter().flatten() {
                terms.push(format!("{column} : {}", quoted(m)));
            }
            if terms.len() == 1 {
                terms.remove(0)
            } else {
                format!("({})", terms.join(" OR "))
            }
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// `column` as the LIKE patterns read it: apostrophes gone, hyphens and full
/// stops as spaces, ß as ss (LIKE folds the case of A to Z only).
pub(crate) fn like_column(column: &str) -> String {
    format!(
        "REPLACE(REPLACE(REPLACE(REPLACE(REPLACE({column}, '''', ''), '’', ''), '-', ' '), '.', ' '), 'ß', 'ss')"
    )
}

/// The LIKE condition and its binds for `column` (already `like_column`'d): the
/// same words and forms as `fts_query`, for a tile without the full-text index.
/// With `squeezed`, a word of four letters or more also matches the column with
/// its spaces gone, so "lasalle" finds "La Salle" (for the shards' short lists).
pub(crate) fn like_condition(column: &str, tokens: &[Token], more: &[Vec<String>], squeezed: bool) -> (String, Vec<String>) {
    let mut parts = Vec::new();
    let mut binds = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        let mut ors = Vec::new();
        let add = |f: &Form, ors: &mut Vec<String>, binds: &mut Vec<String>| {
            match f {
                Form::Prefix(s) => {
                    let s = s.replace('ß', "ss");
                    ors.push(format!("{column} LIKE ? OR {column} LIKE ?"));
                    binds.push(format!("{s}%"));
                    binds.push(format!("% {s}%"));
                    if squeezed && s.chars().count() >= 4 {
                        ors.push(format!("REPLACE({column}, ' ', '') LIKE ?"));
                        binds.push(format!("%{s}%"));
                    }
                }
                Form::Whole(s) => {
                    let s = s.replace('ß', "ss");
                    ors.push(format!("{column} LIKE ? OR {column} LIKE ? OR {column} LIKE ? OR {column} LIKE ?"));
                    binds.push(s.clone());
                    binds.push(format!("{s} %"));
                    binds.push(format!("% {s} %"));
                    binds.push(format!("% {s}"));
                }
            }
        };
        for f in forms(t) {
            add(&f, &mut ors, &mut binds);
        }
        for m in more.get(i).into_iter().flatten() {
            add(&Form::Whole(m.clone()), &mut ors, &mut binds);
        }
        parts.push(format!("({})", ors.join(" OR ")));
    }
    (parts.join(" AND "), binds)
}

/// Whether the database has a table or index called `name`.
pub(crate) fn has_table(conn: &Connection, name: &str) -> bool {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE name = ?1", [name], |_| Ok(())).is_ok()
}

/// The first string after every string starting with `s`: the end of its range.
fn after_prefix(s: &str) -> Option<String> {
    let mut chars: Vec<char> = s.chars().collect();
    while let Some(last) = chars.pop() {
        if let Some(next) = char::from_u32(last as u32 + 1) {
            chars.push(next);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

/// `street`, an address line, holds every word in one of its forms, accents and
/// punctuation aside: a row there is on the street the words name ("champs
/// elysees", 103 Avenue des Champs-Élysées; "10th st", 1000 10th Street, not
/// 1000 I Street).
pub(crate) fn names_street(street: &str, tokens: &[Token]) -> bool {
    use crate::town_search::fold;
    let line = format!(" {} ", fold(street));
    !tokens.is_empty()
        && tokens.iter().all(|t| {
            forms(t).iter().any(|f| match f {
                Form::Prefix(s) => line.contains(&format!(" {}", fold(s))),
                Form::Whole(s) => line.contains(&format!(" {} ", fold(s))),
            })
        })
}

/// A town's address index: its tables, their names, and the folded names written
/// beside them (`fold_index`).
const FOLDED: [(&str, &str, &str); 2] = [("addr_index", "street_norm", "street_fold"), ("poi_index", "poi_norm", "poi_fold")];

fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    conn.prepare(&format!("SELECT {column} FROM {table} LIMIT 0")).is_ok()
}

/// `pgn_fold(text)`: town_search::fold in SQL.
fn register_fold(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "pgn_fold",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8 | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| Ok(ctx.get::<Option<String>>(0)?.map(|s| crate::town_search::fold(&s))),
    )
}

/// Whether every table of the index has its folded names (`fold_index`).
pub(crate) fn is_folded(conn: &Connection) -> bool {
    FOLDED.iter().all(|(table, _, folded)| !has_table(conn, table) || has_column(conn, table, folded))
}

/// Writes the index's names folded (town_search::fold) beside its own:
/// `street_fold`, `poi_fold`. A lookup then folds what was typed and no row:
/// folding each row at every lookup took a slow phone 0.14 to 0.5 s for a city's
/// 56,000 to 98,000 rows. All tables or none. Only for a file no lookup reads (a
/// download, or a copy, put in place whole after): a shard is replaced by
/// rename, and SQLite can corrupt a file written in place while that happens.
pub(crate) fn fold_index(conn: &Connection) -> Result<(), String> {
    register_fold(conn).map_err(|e| crate::error_text::sql(&e))?;
    let mut sql = String::new();
    for (table, name, folded) in FOLDED {
        if has_table(conn, table) && !has_column(conn, table, folded) {
            sql += &format!("ALTER TABLE {table} ADD COLUMN {folded} TEXT; UPDATE {table} SET {folded} = pgn_fold({name}); ");
        }
    }
    if sql.is_empty() {
        return Ok(());
    }
    conn.execute_batch(&format!("BEGIN IMMEDIATE; {sql}COMMIT;")).map_err(|e| {
        let _ = conn.execute_batch("ROLLBACK");
        crate::error_text::sql(&e)
    })
}

/// The tiles a town's address index (its shard: `addr_index` of street names,
/// `poi_index` of place names) names for `tokens`: of the streets that hold
/// every word, a house number aside, and of the places whose names hold every
/// word, a number too ("pier 39"). A street written apart is found ("lasalle",
/// La Salle), and accents are no matter on either side (town_search::fold): the
/// index writes "kurfürstendamm", and "kurfurstendamm" found nothing. The folded
/// names `fold_index` wrote are read; an index without them is folded row by row.
/// It only reads.
pub(crate) fn shard_tiles(conn: &Connection, tokens: &[Token]) -> Vec<String> {
    let folded_tokens = |keep: &dyn Fn(&Token) -> bool| -> Vec<Token> {
        tokens
            .iter()
            .filter(|t| keep(t))
            .map(|t| Token { text: crate::town_search::fold(&t.text), kind: t.kind })
            .filter(|t| !t.text.is_empty())
            .collect()
    };
    let streets = folded_tokens(&|t| t.kind != Kind::Number);
    let places = folded_tokens(&|_| true);
    let mut tile_ids: Vec<String> = Vec::new();
    for ((table, name, folded), words) in FOLDED.into_iter().zip([&streets, &places]) {
        if words.is_empty() {
            continue;
        }
        let column = if has_column(conn, table, folded) {
            folded.to_string()
        } else {
            if let Err(e) = register_fold(conn) {
                tracing::warn!("city shard: no fold function: {}", e);
                continue;
            }
            format!("pgn_fold({name})")
        };
        let (condition, binds) = like_condition(&column, words, &[], true);
        let Ok(mut stmt) = conn.prepare(&format!("SELECT DISTINCT tile_id FROM {table} WHERE {condition}")) else {
            // An index from before poi_index has only the street table.
            continue;
        };
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
        let found: Vec<String> = stmt
            .query_map(&refs[..], |row| row.get::<_, String>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        for tile in found {
            if !tile_ids.contains(&tile) {
                tile_ids.push(tile);
            }
        }
    }
    tile_ids
}

/// The words every address is written with alike: ordinals, compass points and
/// street types, in full.
fn spelled_alike() -> impl Iterator<Item = &'static str> {
    ORDINALS.iter().chain(DIRECTIONS).chain(STREET_TYPES).map(|&(full, _)| full)
}

/// `word` and its other forms, as whole words: "fourth" and "4th", "street" and
/// "st", as `forms` pairs them.
fn with_forms(word: &str) -> Vec<String> {
    let mut out = vec![word.to_string()];
    for &(a, b) in ORDINALS.iter().chain(DIRECTIONS).chain(STREET_TYPES) {
        if word == a {
            out.push(b.to_string());
        } else if word == b {
            out.push(a.to_string());
        }
    }
    out
}

/// What each word may also be, as whole words, for a search that found nothing,
/// in groups (a word with its other forms: "fourth" also matches "4th"), the
/// likeliest first:
///
/// - a word every address is written with alike that it is a typo of ("stret"
///   street, "forth" fourth), from five letters ("lake" is a letter from "lane"),
///   even where a tile holds the typo too (Sacramento's addresses have "stret");
/// - for a word the full-text index `table` (`addresses_fts`, `pois_fts`) of none
///   of `conns` holds a word starting with, the index's words a typo away
///   (`typo_budget`), the nearest then those in most rows first, at most three.
///
/// Words starting with the same letter only: the first letter is the one people
/// get right. Only for words of four letters or more, and not for a word with a
/// digit in it, nor as an index word with one: a number typed is never nearly
/// another ("1311", "221c"); no group for every other word.
pub(crate) fn correction_groups(conns: &[&Connection], table: &str, tokens: &[Token]) -> Vec<Vec<Vec<String>>> {
    let vocab = format!("temp.{table}_words");
    let create = format!("CREATE VIRTUAL TABLE IF NOT EXISTS {vocab} USING fts5vocab(main, {table}, row)");
    let usable: Vec<&Connection> = conns.iter().copied().filter(|c| has_table(c, table) && c.execute_batch(&create).is_ok()).collect();
    let in_range = |c: &Connection, lo: &str, hi: &str| -> Vec<(String, i64)> {
        let sql = format!("SELECT term, doc FROM {vocab} WHERE term >= ?1 AND term < ?2");
        c.prepare(&sql)
            .and_then(|mut s| s.query_map([lo, hi], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>())
            .unwrap_or_default()
    };
    tokens
        .iter()
        .map(|t| {
            let n = t.text.chars().count();
            if t.kind != Kind::Word || n < 4 || has_digit(&t.text) {
                return Vec::new();
            }
            let budget = typo_budget(n);
            let first: String = t.text.chars().take(1).collect();
            let mut alike: Vec<(usize, &str)> = Vec::new();
            if n >= 5 {
                for word in spelled_alike() {
                    if word != t.text && word.starts_with(first.as_str()) && !word.starts_with(t.text.as_str()) {
                        if let Some(d) = osa_distance_within(&t.text, word, budget) {
                            alike.push((d, word));
                        }
                    }
                }
            }
            alike.sort_by_key(|&(d, _)| d);
            let mut groups: Vec<Vec<String>> = alike.into_iter().map(|(_, word)| with_forms(word)).collect();
            if usable.is_empty() {
                return groups;
            }
            let known = forms(t).iter().any(|f| {
                let (Form::Prefix(s) | Form::Whole(s)) = f;
                let Some(hi) = after_prefix(s) else { return false };
                usable.iter().any(|c| {
                    let sql = format!("SELECT 1 FROM {vocab} WHERE term >= ?1 AND term < ?2 LIMIT 1");
                    c.query_row(&sql, [s.as_str(), hi.as_str()], |_| Ok(())).is_ok()
                })
            });
            if known {
                return groups;
            }
            let Some(hi) = after_prefix(&first) else { return groups };
            let mut found: std::collections::HashMap<String, (usize, i64)> = std::collections::HashMap::new();
            for c in &usable {
                for (term, doc) in in_range(c, &first, &hi) {
                    let m = term.chars().count();
                    if m + budget < n || n + budget < m || has_digit(&term) {
                        continue;
                    }
                    if let Some(d) = osa_distance_within(&t.text, &term, budget) {
                        let e = found.entry(term).or_insert((d, 0));
                        e.0 = e.0.min(d);
                        e.1 += doc;
                    }
                }
            }
            let mut best: Vec<(String, (usize, i64))> = found.into_iter().collect();
            best.sort_by(|a, b| a.1 .0.cmp(&b.1 .0).then(b.1 .1.cmp(&a.1 .1)).then(a.0.cmp(&b.0)));
            for (term, _) in best.into_iter().take(3) {
                if !groups.iter().any(|g| g.first() == Some(&term)) {
                    groups.push(with_forms(&term));
                }
            }
            groups
        })
        .collect()
}

/// Each word's groups as one list of whole words, for `fts_query` and
/// `like_condition`: all of them, or with `first_only` the likeliest group.
pub(crate) fn alternatives(groups: &[Vec<Vec<String>>], first_only: bool) -> Vec<Vec<String>> {
    groups
        .iter()
        .map(|word| {
            let mut seen = std::collections::HashSet::new();
            word.iter()
                .take(if first_only { 1 } else { usize::MAX })
                .flatten()
                .filter(|w| seen.insert(w.as_str()))
                .cloned()
                .collect()
        })
        .collect()
}

/// `correction_groups`, every group of a word in one list.
#[cfg(test)]
pub(crate) fn corrections(conns: &[&Connection], table: &str, tokens: &[Token]) -> Vec<Vec<String>> {
    alternatives(&correction_groups(conns, table, tokens), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(q: &str) -> Vec<(String, Kind)> {
        words(q).tokens.into_iter().map(|t| (t.text, t.kind)).collect()
    }

    #[test]
    fn what_was_typed_is_read_as_words() {
        assert_eq!(
            kinds("1315 10TH ST., Sacramento"),
            [("1315".into(), Kind::Number), ("10th".into(), Kind::Ordinal), ("st".into(), Kind::Word), ("sacramento".into(), Kind::Word)]
        );
        assert_eq!(kinds("Pink's  hot-dogs"), [("pinks".into(), Kind::Word), ("hot-dogs".into(), Kind::Word)]);
        assert_eq!(kinds("854 I St"), [("854".into(), Kind::Number), ("i".into(), Kind::Letter), ("st".into(), Kind::Word)]);
    }

    #[test]
    fn five_digits_after_the_first_word_are_a_postcode() {
        let w = words("starbucks 95354");
        assert_eq!((w.tokens.len(), w.postcode.as_deref()), (1, Some("95354")));
        let w = words("1315 10th st sacramento 95814");
        assert_eq!(w.postcode.as_deref(), Some("95814"));
        assert_eq!(words("20000 east colfax").postcode, None, "first, a house number");
        assert_eq!(words("1315 10th st").postcode, None);
    }

    #[test]
    fn a_word_stands_for_its_other_forms() {
        let f = |q: &str| forms(&words(q).tokens[0]);
        assert_eq!(f("n"), [Form::Whole("n".into()), Form::Prefix("north".into())]);
        assert_eq!(f("north"), [Form::Prefix("north".into()), Form::Whole("n".into())]);
        assert_eq!(f("southwest"), [Form::Prefix("southwest".into()), Form::Whole("sw".into())]);
        assert_eq!(f("sw"), [Form::Prefix("sw".into()), Form::Prefix("southwest".into())]);
        assert_eq!(f("pkwy"), [Form::Prefix("pkwy".into()), Form::Prefix("parkway".into())]);
        assert_eq!(f("tenth"), [Form::Prefix("tenth".into()), Form::Whole("10th".into())]);
        assert_eq!(f("10th"), [Form::Whole("10th".into()), Form::Prefix("tenth".into())]);
        assert_eq!(f("121"), [Form::Whole("121".into())]);
        assert_eq!(f("i"), [Form::Whole("i".into())]);
        assert!(f("friedrichstrasse").contains(&Form::Prefix("friedrichstraße".into())));
        assert!(f("pinks").contains(&Form::Whole("pink s".into())));
    }

    fn tile() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT);
             CREATE VIRTUAL TABLE addresses_fts USING fts5(text, content='addresses', content_rowid='id');
             INSERT INTO addresses (text) VALUES
               ('121 North LaSalle Street'), ('1212 North LaSalle Drive'), ('200 East Colfax Avenue'),
               ('20000 East Colfax Avenue'), ('1221 SW 4th Avenue'), ('43 Friedrichstraße'), ('1315 10th Street'),
               ('854 I Street'), ('854 Irving Street'), ('715 North La Brea Avenue'), ('1600 Amphitheatre Parkway');
             INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');",
        )
        .unwrap();
        c
    }

    fn fts(c: &Connection, q: &str) -> Vec<String> {
        let w = words(q);
        let sql = "SELECT text FROM addresses WHERE id IN (SELECT rowid FROM addresses_fts WHERE addresses_fts MATCH ?1) ORDER BY id";
        c.prepare(sql).unwrap().query_map([fts_query("text", &w.tokens, &[])], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    fn like(c: &Connection, q: &str) -> Vec<String> {
        let w = words(q);
        let (cond, binds) = like_condition(&like_column("text"), &w.tokens, &[], false);
        let sql = format!("SELECT text FROM addresses WHERE {cond} ORDER BY id");
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
        c.prepare(&sql).unwrap().query_map(&refs[..], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    /// The misses of the 74 searches compared with the server, each
    /// found, the same by either query.
    #[test]
    fn the_ways_an_address_is_written_find_it() {
        let c = tile();
        for (q, want) in [
            ("121 n lasalle st", vec!["121 North LaSalle Street"]),
            ("121 north lasalle street", vec!["121 North LaSalle Street"]),
            ("200 e colfax ave", vec!["200 East Colfax Avenue"]),
            ("1221 southwest 4th avenue", vec!["1221 SW 4th Avenue"]),
            ("friedrichstrasse 43", vec!["43 Friedrichstraße"]),
            ("1315 10TH ST.", vec!["1315 10th Street"]),
            ("1315 tenth street", vec!["1315 10th Street"]),
            ("854 i st", vec!["854 I Street"]),
            ("1600 amphitheatre pkwy", vec!["1600 Amphitheatre Parkway"]),
            ("1600 amphitheatre pk", vec!["1600 Amphitheatre Parkway"]),
        ] {
            assert_eq!(fts(&c, q), want, "full-text: {q}");
            assert_eq!(like(&c, q), want, "LIKE: {q}");
        }
    }

    #[test]
    fn a_word_a_typo_away_is_found_in_the_index() {
        let c = tile();
        let w = words("200 e colefax ave");
        let more = corrections(&[&c], "addresses_fts", &w.tokens);
        assert_eq!(more, [vec![], vec![], vec!["colfax".to_string()], vec![]]);
        let sql = "SELECT text FROM addresses WHERE id IN (SELECT rowid FROM addresses_fts WHERE addresses_fts MATCH ?1)";
        let found: Vec<String> = c.prepare(sql).unwrap().query_map([fts_query("text", &w.tokens, &more)], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(found, ["200 East Colfax Avenue"]);
        let w = words("1600 amphitheater parkway");
        assert_eq!(corrections(&[&c], "addresses_fts", &w.tokens)[1], ["amphitheatre"]);
        let w = words("121 north lasalle street");
        assert!(corrections(&[&c], "addresses_fts", &w.tokens).iter().all(|m| m.is_empty()), "known words are left alone");
    }

    /// A typo of a street type, compass point or ordinal is read as the word,
    /// with its other forms, even where a row holds the typo too; and a word
    /// found in the index brings its other forms ("nrth", North, also N).
    #[test]
    fn a_typo_of_a_word_every_address_uses_is_read_as_it() {
        let c = tile();
        c.execute_batch("INSERT INTO addresses (text) VALUES ('77 Stret Lane'), ('600 4th Avenue');
            INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');").unwrap();
        let sql = "SELECT text FROM addresses WHERE id IN (SELECT rowid FROM addresses_fts WHERE addresses_fts MATCH ?1)";
        let found = |q: &str| -> (Vec<Vec<String>>, Vec<String>) {
            let w = words(q);
            let more = corrections(&[&c], "addresses_fts", &w.tokens);
            let rows = c.prepare(sql).unwrap().query_map([fts_query("text", &w.tokens, &more)], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
            (more, rows)
        };
        let (more, rows) = found("1315 10th stret");
        assert_eq!(more[2], ["street", "st"], "a row holds \"stret\"");
        assert_eq!(rows, ["1315 10th Street"]);
        let (more, rows) = found("600 forth ave");
        assert_eq!(more[1], ["fourth", "4th"]);
        assert_eq!(rows, ["600 4th Avenue"]);
        let (more, rows) = found("121 nrth lasalle");
        assert_eq!(more[1], ["north", "n"]);
        assert_eq!(rows, ["121 North LaSalle Street"]);
        // With no index to ask, the words every address uses still; not from four letters.
        let none: [&Connection; 0] = [];
        assert_eq!(corrections(&none, "addresses_fts", &words("1315 10th stret").tokens)[2], ["street", "st"]);
        assert_eq!(corrections(&none, "addresses_fts", &words("12 lake st").tokens), [Vec::<String>::new(), vec![], vec![]]);
        assert!(corrections(&none, "addresses_fts", &words("12 stre").tokens)[1].is_empty(), "the start of a word is not a typo of it");
    }

    /// A word with a digit in it is never read as another, nor a word as one with a
    /// digit: a number typed is never nearly another ("221c" is not 221B).
    #[test]
    fn a_word_with_a_digit_is_never_read_as_another() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT, street TEXT, city TEXT);
             CREATE VIRTUAL TABLE addresses_fts USING fts5(text, street, city, content='addresses', content_rowid='id');
             INSERT INTO addresses (text) VALUES ('221B Baker Street'), ('12 B0co Road'), ('14 Bacon Street');
             INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');",
        )
        .unwrap();
        let more = |q: &str| corrections(&[&c], "addresses_fts", &words(q).tokens);
        assert_eq!(more("221c baker street"), [Vec::<String>::new(), vec![], vec![]]);
        assert!(more("221 baker stre3t")[2].is_empty(), "not even a word a letter away");
        assert!(more("12 boco road")[1].is_empty(), "not into a word with a digit");
        assert_eq!(more("14 bacno street")[1], ["bacon"], "a word still is");
    }

    /// A word's readings come likeliest first: the nearest, then the word in most
    /// rows; the first alone, or all of them.
    #[test]
    fn the_likeliest_reading_of_a_word_comes_first() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, category TEXT, city TEXT);
             CREATE VIRTUAL TABLE pois_fts USING fts5(name, category, city, content='pois', content_rowid='id');
             INSERT INTO pois (name) VALUES ('Costco'), ('Costco Gasoline'), ('T-Mobile at Costco'), ('Coco Moka Cafe'), ('Cosmo Salon');
             INSERT INTO pois_fts(pois_fts) VALUES('rebuild');",
        )
        .unwrap();
        let groups = correction_groups(&[&c], "pois_fts", &words("cosco").tokens);
        assert_eq!(groups, [vec![vec!["costco".to_string()], vec!["coco".to_string()], vec!["cosmo".to_string()]]]);
        assert_eq!(alternatives(&groups, true), [vec!["costco".to_string()]]);
        assert_eq!(alternatives(&groups, false), [vec!["costco".to_string(), "coco".to_string(), "cosmo".to_string()]]);
        let groups = correction_groups(&[&c], "pois_fts", &words("600 forth").tokens);
        assert_eq!(alternatives(&groups, true), [vec![], vec!["fourth".to_string(), "4th".to_string()]], "a word every address uses first");
        let none: [&Connection; 0] = [];
        let groups = correction_groups(&none, "pois_fts", &words("12 northwst").tokens);
        assert_eq!(groups[1], [vec!["northwest".to_string(), "nw".to_string()], vec!["northeast".to_string(), "ne".to_string()]], "the nearest first");
    }

    #[test]
    fn a_row_is_on_the_street_its_line_names() {
        let on = |line: &str, q: &str| names_street(line, &words(q).tokens);
        assert!(on("103 Avenue Des Champs Elysées", "champs elysees"));
        assert!(on("1 Avenue des Champs-Élysées", "champs elysees"));
        assert!(!on("86 Boulevard de Sébastopol", "champs elysees"));
        assert!(on("1000 10th Street", "10th st"));
        assert!(on("1000 10th Street", "tenth street"));
        assert!(!on("1000 I Street", "10th st"));
        assert!(on("43 Friedrichstraße", "friedrichstrasse"));
        assert!(!on("12 Stockton Boulevard", "stock market"));
        assert!(!on("12 Main Street", ""), "no words, no street");
    }

    #[test]
    fn the_shard_lookup_finds_a_street_written_apart() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE addr_index (street_norm TEXT, tile_id TEXT);
            INSERT INTO addr_index VALUES ('north la salle street', 'dp3wm'), ('unter den linden', 'u33db');").unwrap();
        let find = |q: &str| shard_tiles(&c, &words(q).tokens);
        assert_eq!(find("121 n lasalle st"), ["dp3wm"]);
        assert_eq!(find("unter den linden 77"), ["u33db"]);
    }

    /// The index writes a street's accents and special letters, and what is typed
    /// may lack them, or carry them where the index doesn't; a place's name keeps
    /// its number; an index without poi_index answers from its streets.
    #[test]
    fn the_shard_lookup_minds_no_accents() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE addr_index (street_norm TEXT, tile_id TEXT); CREATE TABLE poi_index (poi_norm TEXT, tile_id TEXT);
            INSERT INTO addr_index VALUES ('kurfürstendamm', 'u336x'), ('friedrichstraße', 'u33d8'), ('rue de rivoli', 'u09tv');
            INSERT INTO poi_index VALUES ('café de flore', 'u09ty'), ('pier 39', '9q8zn');").unwrap();
        let find = |q: &str| shard_tiles(&c, &words(q).tokens);
        assert_eq!(find("Kurfurstendamm 231"), ["u336x"]);
        assert_eq!(find("kurfürstendamm 231"), ["u336x"]);
        assert_eq!(find("friedrichstrasse 43"), ["u33d8"]);
        assert_eq!(find("Rue de Rivolí 99"), ["u09tv"]);
        assert_eq!(find("cafe de flore"), ["u09ty"]);
        assert_eq!(find("pier 39"), ["9q8zn"]);
        assert!(find("pier 40").is_empty());
        let old = Connection::open_in_memory().unwrap();
        old.execute_batch("CREATE TABLE addr_index (street_norm TEXT, tile_id TEXT); INSERT INTO addr_index VALUES ('kurfürstendamm', 'u336x');").unwrap();
        assert_eq!(shard_tiles(&old, &words("kurfurstendamm").tokens), ["u336x"]);
        // Folded once, beside the names, the same answers, read from the folded column.
        assert!(!is_folded(&c));
        fold_index(&c).unwrap();
        assert!(is_folded(&c));
        assert!(has_column(&c, "addr_index", "street_fold") && has_column(&c, "poi_index", "poi_fold"));
        let folded: String = c.query_row("SELECT street_fold FROM addr_index WHERE tile_id = 'u336x'", [], |r| r.get(0)).unwrap();
        assert_eq!(folded, "kurfurstendamm");
        c.execute_batch("UPDATE addr_index SET street_fold = 'elsewhere' WHERE tile_id = 'u33d8'").unwrap();
        assert!(find("friedrichstrasse 43").is_empty(), "the folded column is what is read");
        assert_eq!(find("Kurfurstendamm 231"), ["u336x"]);
        assert_eq!(find("cafe de flore"), ["u09ty"]);
        fold_index(&c).unwrap();
        // An index from before poi_index: its one table.
        assert!(!is_folded(&old));
        fold_index(&old).unwrap();
        assert!(is_folded(&old));
        assert_eq!(shard_tiles(&old, &words("kurfurstendamm").tokens), ["u336x"]);
    }

    #[test]
    fn an_index_is_folded_whole_or_not_at_all() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE addr_index (street_norm TEXT, tile_id TEXT); INSERT INTO addr_index VALUES ('kurfürstendamm', 'u336x');
             CREATE TABLE poi_index (poi_norm TEXT, tile_id TEXT); INSERT INTO poi_index VALUES ('café de flore', 'u09ty');
             CREATE TRIGGER no_poi_writes BEFORE UPDATE ON poi_index BEGIN SELECT RAISE(ABORT, 'read only'); END;",
        )
        .unwrap();
        assert!(fold_index(&c).is_err());
        assert!(!has_column(&c, "addr_index", "street_fold"), "the street table is left as it was too");
        assert_eq!(shard_tiles(&c, &words("kurfurstendamm").tokens), ["u336x"]);
    }
}
