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

//! The compact geocoding files.
//!
//! A region's pack holds its cells, each one zstd frame that is fetched on its own
//! by byte range. This module reads a pack's directory, opens a cell, and writes it
//! as the SQLite file the tile search reads (`tile_<id>.sqlite`, `poi_<id>.sqlite`):
//! the export's tables and rows, and the full-text indexes the search reads
//! (`tile_search`). Not the spatial index the published files also carry for the
//! web: nothing on the phone reads it, and building it was most of a cell's time on
//! a slow phone. A cell is 0.54 MB where Modesto's area file is 4.18 MB.
//!
//! Checked against the sample the writer makes, copied to tests/data and
//! SHA-256 pinned below.

use rusqlite::{params, Connection};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

pub(crate) const PACK_MAGIC: &[u8; 4] = b"PGR1";
pub(crate) const CELL_MAGIC: &[u8; 4] = b"PGA1";
pub(crate) const FORMAT_VERSION: u16 = 1;
pub(crate) const HEADER_LEN: usize = 16;
pub(crate) const ENTRY_LEN: usize = 28;
pub(crate) const KIND_AREA: u8 = 1;
pub(crate) const KIND_PLACES: u8 = 2;
const COORD_SCALE: f64 = 1_000_000.0;
const CONFIDENCE_SCALE: f64 = 10_000.0;
/// No cell comes near this: the biggest built (Mexico City, 9g3w) holds 1.4 M rows.
const MAX_PAYLOAD: u64 = 512 * 1024 * 1024;
/// A region has a few hundred cells at most; a directory claiming more is not one.
const MAX_CELLS: u32 = 1 << 16;

/// The compact files' manifest, `compact-v1/manifest-compact-v1.json`.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Manifest {
    pub families: HashMap<String, Family>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Family {
    pub version: String,
    /// Under the base URL, with a trailing slash: `compact-v1/areas/`.
    #[serde(default)]
    pub path: String,
    /// The version of the published files (manifest-v4's `tiles_version` or
    /// `pois_version`) the packs were built from.
    #[serde(default)]
    pub source_version: String,
    #[serde(default)]
    pub regions: HashMap<String, Region>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Region {
    pub bytes: u64,
    pub sha256: String,
    pub cells: u32,
}

/// One cell of a pack's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub cell: String,
    pub offset: u64,
    pub length: u32,
    pub hash8: [u8; 8],
}

/// A cell's rows as owned values: what the tests compare (`decode_cell`).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Address {
    pub house_number: String,
    pub street: String,
    pub city: String,
    pub state: String,
    pub postcode: String,
    pub country: String,
    pub lat_e6: i64,
    pub lng_e6: i64,
    pub source: String,
    pub confidence_e4: i64,
    pub text: String,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub name: String,
    pub category: String,
    pub city: String,
    pub state: String,
    pub country: String,
    pub lat_e6: i64,
    pub lng_e6: i64,
    pub source: String,
    pub housenumber: String,
    pub street: String,
    pub postcode: String,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cell {
    pub kind: u8,
    pub meta: Vec<(String, String)>,
    pub addresses: Vec<Address>,
    pub places: Vec<Place>,
}

// ------------------------------------------------------------------ a pack

/// The byte length of a pack's header and directory, from its first 16 bytes:
/// what to ask for to read the directory.
pub(crate) fn directory_len(head: &[u8]) -> Result<usize, String> {
    if head.len() < HEADER_LEN {
        return Err("pack header cut short".into());
    }
    if &head[0..4] != PACK_MAGIC {
        return Err("not a compact pack".into());
    }
    let version = u16::from_le_bytes([head[4], head[5]]);
    if version != FORMAT_VERSION {
        return Err(format!("pack format {version}, this reader knows {FORMAT_VERSION}"));
    }
    let count = u32::from_le_bytes(head[8..12].try_into().unwrap());
    let size = u32::from_le_bytes(head[12..16].try_into().unwrap());
    if count > MAX_CELLS || size as usize != count as usize * ENTRY_LEN {
        return Err(format!("a directory of {count} cells cannot be {size} bytes"));
    }
    Ok(HEADER_LEN + size as usize)
}

/// A pack's directory, from its first bytes (at least `directory_len`).
pub(crate) fn parse_directory(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let len = directory_len(bytes)?;
    if bytes.len() < len {
        return Err("pack directory cut short".into());
    }
    let mut out = Vec::with_capacity((len - HEADER_LEN) / ENTRY_LEN);
    let mut end = len as u64;
    for chunk in bytes[HEADER_LEN..len].chunks_exact(ENTRY_LEN) {
        let id_len = chunk[0..8].iter().position(|&b| b == 0).unwrap_or(8);
        let cell = std::str::from_utf8(&chunk[0..id_len]).map_err(|_| "a cell id that is not text")?;
        if cell.is_empty() || !cell.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("a cell id of other characters than letters and digits".to_string());
        }
        let offset = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let length = u32::from_le_bytes(chunk[16..20].try_into().unwrap());
        // Back to back, in order: anything else is a damaged or foreign directory.
        if offset != end {
            return Err("a cell that is not where the directory says".to_string());
        }
        end = offset + u64::from(length);
        out.push(Entry { cell: cell.to_string(), offset, length, hash8: chunk[20..28].try_into().unwrap() });
    }
    if out.windows(2).any(|w| w[0].cell >= w[1].cell) {
        return Err("the directory is not in cell order".into());
    }
    Ok(out)
}

/// The cell in one frame: its bytes checked against the directory, then decoded.
pub(crate) fn open_frame(frame: &[u8], hash8: &[u8; 8]) -> Result<Vec<u8>, String> {
    let digest = Sha256::digest(frame);
    if &digest[..8] != hash8 {
        return Err("the cell's bytes do not match the directory".into());
    }
    let size = zstd::zstd_safe::get_frame_content_size(frame)
        .map_err(|_| "not a zstd frame".to_string())?
        .ok_or("a cell frame without its size")?;
    if size > MAX_PAYLOAD {
        return Err(format!("a cell of {size} bytes"));
    }
    zstd::bulk::decompress(frame, size as usize).map_err(|e| format!("decompression failed: {e}"))
}

// ------------------------------------------------------------------ a cell

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut n: u64 = 0;
        let mut shift = 0;
        loop {
            let b = *self.data.get(self.pos).ok_or("cell cut short")?;
            self.pos += 1;
            n |= u64::from(b & 0x7F) << shift;
            if b < 0x80 {
                return Ok(n);
            }
            shift += 7;
            if shift > 63 {
                return Err("a number longer than 64 bits".into());
            }
        }
    }

    fn zigzag(&mut self) -> Result<i64, String> {
        let z = self.varint()?;
        Ok(((z >> 1) as i64) ^ -((z & 1) as i64))
    }

    fn count(&mut self) -> Result<usize, String> {
        let n = self.varint()?;
        // Each counted item takes at least a byte: more than are left is damage.
        if n as usize > self.data.len() - self.pos.min(self.data.len()) {
            return Err("a count larger than the cell".into());
        }
        Ok(n as usize)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.data.len()).ok_or("cell cut short")?;
        let b = &self.data[self.pos..end];
        self.pos = end;
        Ok(b)
    }
}

/// An address as a cell gives it, its strings in the cell (`read_cell`).
struct AddressRow<'a> {
    house_number: &'a str,
    street: &'a str,
    city: &'a str,
    state: &'a str,
    postcode: &'a str,
    country: &'a str,
    source: &'a str,
    /// As the export writes it: "1220 Canal Drive", unless the cell says otherwise.
    text: &'a str,
    confidence_e4: i64,
    lat_e6: i64,
    lng_e6: i64,
}

/// A place as a cell gives it.
struct PlaceRow<'a> {
    name: &'a str,
    category: &'a str,
    city: &'a str,
    state: &'a str,
    country: &'a str,
    source: &'a str,
    housenumber: &'a str,
    street: &'a str,
    postcode: &'a str,
    lat_e6: i64,
    lng_e6: i64,
}

/// What reading a cell hands on, row by row: the file's writer (`write_db`) and,
/// for the tests, the owned rows (`decode_cell`).
trait CellRows {
    fn meta(&mut self, key: &str, value: &str) -> Result<(), String>;
    fn address(&mut self, a: &AddressRow) -> Result<(), String>;
    fn place(&mut self, p: &PlaceRow) -> Result<(), String>;
}

/// The cell's kind, from its header, which is checked.
fn cell_kind(payload: &[u8]) -> Result<u8, String> {
    if payload.len() < 6 || &payload[0..4] != CELL_MAGIC {
        return Err("not a compact cell".into());
    }
    if u16::from(payload[4]) != FORMAT_VERSION {
        return Err(format!("cell format {}, this reader knows {FORMAT_VERSION}", payload[4]));
    }
    match payload[5] {
        kind @ (KIND_AREA | KIND_PLACES) => Ok(kind),
        kind => Err(format!("a cell of kind {kind}")),
    }
}

fn string_at<'p>(table: &[&'p str], i: u64) -> Result<&'p str, String> {
    table.get(i as usize).copied().ok_or_else(|| format!("string {i} of {}", table.len()))
}

/// Read a cell's payload (after zstd) in place, handing each row to `rows`
/// with its strings left in the payload: copying them, eight to an
/// address, took a quarter of a cell's time on a slow phone. Damage of any
/// kind is an error, at whichever row it is met. Returns the cell's kind.
fn read_cell(payload: &[u8], rows: &mut impl CellRows) -> Result<u8, String> {
    use std::fmt::Write as _;
    let kind = cell_kind(payload)?;
    let mut rd = Reader { data: payload, pos: 6 };
    let n = rd.count()?;
    let mut table = Vec::with_capacity(n + 1);
    table.push("");
    for _ in 0..n {
        let len = rd.varint()? as usize;
        table.push(std::str::from_utf8(rd.take(len)?).map_err(|_| "a string that is not UTF-8")?);
    }
    let s = |i: u64| string_at(&table, i);
    for _ in 0..rd.count()? {
        let (k, v) = (rd.varint()?, rd.varint()?);
        rows.meta(s(k)?, s(v)?)?;
    }
    let (mut number, mut text) = (String::new(), String::new());
    let (mut lat, mut lng) = (0i64, 0i64);
    for _ in 0..rd.count()? {
        let (street, city, state, country) = (s(rd.varint()?)?, s(rd.varint()?)?, s(rd.varint()?)?, s(rd.varint()?)?);
        for _ in 0..rd.count()? {
            if kind == KIND_PLACES {
                return Err("a places cell with addresses".into());
            }
            let h = rd.varint()?;
            let house_number = if h & 1 == 0 {
                number.clear();
                let _ = write!(number, "{}", h >> 1);
                number.as_str()
            } else {
                s(h >> 1)?
            };
            let postcode = s(rd.varint()?)?;
            let source = s(rd.varint()?)?;
            let flags = rd.varint()?;
            let confidence_e4 = if flags & 1 != 0 { rd.zigzag()? } else { CONFIDENCE_SCALE as i64 };
            let text = if flags & 2 != 0 {
                s(rd.varint()?)?
            } else {
                text.clear();
                if !house_number.is_empty() {
                    text.push_str(house_number);
                    text.push(' ');
                }
                text.push_str(street);
                text.as_str()
            };
            lat = lat.checked_add(rd.zigzag()?).ok_or("latitude out of range")?;
            lng = lng.checked_add(rd.zigzag()?).ok_or("longitude out of range")?;
            rows.address(&AddressRow {
                house_number,
                street,
                city,
                state,
                postcode,
                country,
                source,
                text,
                confidence_e4,
                lat_e6: lat,
                lng_e6: lng,
            })?;
        }
    }
    let (mut lat, mut lng) = (0i64, 0i64);
    for _ in 0..rd.count()? {
        let mut f = [""; 9];
        for field in f.iter_mut() {
            *field = s(rd.varint()?)?;
        }
        lat = lat.checked_add(rd.zigzag()?).ok_or("latitude out of range")?;
        lng = lng.checked_add(rd.zigzag()?).ok_or("longitude out of range")?;
        rows.place(&PlaceRow {
            name: f[0],
            category: f[1],
            city: f[2],
            state: f[3],
            country: f[4],
            source: f[5],
            housenumber: f[6],
            street: f[7],
            postcode: f[8],
            lat_e6: lat,
            lng_e6: lng,
        })?;
    }
    if rd.pos != payload.len() {
        return Err(format!("{} bytes after the last place", payload.len() - rd.pos));
    }
    Ok(kind)
}

/// A cell's payload as owned rows, for the tests to compare.
#[cfg(test)]
pub(crate) fn decode_cell(payload: &[u8]) -> Result<Cell, String> {
    #[derive(Default)]
    struct Owned {
        meta: Vec<(String, String)>,
        addresses: Vec<Address>,
        places: Vec<Place>,
    }
    impl CellRows for Owned {
        fn meta(&mut self, key: &str, value: &str) -> Result<(), String> {
            self.meta.push((key.into(), value.into()));
            Ok(())
        }
        fn address(&mut self, a: &AddressRow) -> Result<(), String> {
            self.addresses.push(Address {
                house_number: a.house_number.into(),
                street: a.street.into(),
                city: a.city.into(),
                state: a.state.into(),
                postcode: a.postcode.into(),
                country: a.country.into(),
                lat_e6: a.lat_e6,
                lng_e6: a.lng_e6,
                source: a.source.into(),
                confidence_e4: a.confidence_e4,
                text: a.text.into(),
            });
            Ok(())
        }
        fn place(&mut self, p: &PlaceRow) -> Result<(), String> {
            self.places.push(Place {
                name: p.name.into(),
                category: p.category.into(),
                city: p.city.into(),
                state: p.state.into(),
                country: p.country.into(),
                lat_e6: p.lat_e6,
                lng_e6: p.lng_e6,
                source: p.source.into(),
                housenumber: p.housenumber.into(),
                street: p.street.into(),
                postcode: p.postcode.into(),
            });
            Ok(())
        }
    }
    let mut rows = Owned::default();
    let kind = read_cell(payload, &mut rows)?;
    Ok(Cell { kind, meta: rows.meta, addresses: rows.addresses, places: rows.places })
}

// ------------------------------------------------------------------ the SQLite file

/// The area file's address table, as the export writes it.
const AREA_TABLES: &str = "
    CREATE TABLE addresses (
        id INTEGER PRIMARY KEY, text TEXT NOT NULL, house_number TEXT, street TEXT, city TEXT,
        state TEXT, postcode TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
        source TEXT NOT NULL, confidence REAL DEFAULT 1.0);";

/// The places table of both kinds of file, and the metadata.
const PLACES_TABLES: &str = "
    CREATE TABLE pois (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT, city TEXT, state TEXT, country TEXT,
        lat REAL NOT NULL, lng REAL NOT NULL, source TEXT, housenumber TEXT, street TEXT, postcode TEXT);
    CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);";

/// The full-text indexes of the published files, which the search reads
/// (`tile_search`): of each table, and how to fill it from the table.
const FULL_TEXT: [(&str, &str, &str); 2] = [
    ("addresses", "CREATE VIRTUAL TABLE addresses_fts USING fts5(text, street, city, content='addresses', content_rowid='id');",
     "INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');"),
    ("pois", "CREATE VIRTUAL TABLE pois_fts USING fts5(name, category, city, content='pois', content_rowid='id');",
     "INSERT INTO pois_fts(pois_fts) VALUES('rebuild');"),
];

/// Give the tile file at `path` the full-text indexes it lacks, a tile written
/// before they came back: true when it built any. A tile already
/// holding them is left as it is.
pub(crate) fn ensure_full_text(path: &Path) -> Result<bool, String> {
    let sql = |e: rusqlite::Error| format!("cannot index the tile: {}", crate::error_text::sql(&e));
    let mut conn = Connection::open(path).map_err(sql)?;
    conn.busy_timeout(std::time::Duration::from_secs(2)).map_err(sql)?;
    let missing: Vec<&(&str, &str, &str)> = FULL_TEXT
        .iter()
        .filter(|(table, _, _)| {
            crate::tile_search::has_table(&conn, table) && !crate::tile_search::has_table(&conn, &format!("{table}_fts"))
        })
        .collect();
    if missing.is_empty() {
        return Ok(false);
    }
    let tx = conn.transaction().map_err(sql)?;
    for (_, create, fill) in missing {
        tx.execute_batch(create).map_err(sql)?;
        tx.execute_batch(fill).map_err(sql)?;
    }
    tx.commit().map_err(sql)?;
    Ok(true)
}

/// NULL where the export writes NULL: a cell keeps an empty text for both.
fn nullable(v: &str) -> Option<&str> {
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// Write a cell's payload as the SQLite file the tile search reads, at `path`
/// (whole or not at all: written beside it, then moved): the export's tables and
/// rows, ids 1 up in the cell's order, NULL where the export writes NULL, and the
/// full-text indexes the search reads. Not the spatial index: the nearest row is
/// found by latitude and longitude, never through it. How many addresses and
/// places were written.
pub(crate) fn write_db(path: &Path, payload: &[u8]) -> Result<(usize, usize), String> {
    let tmp = path.with_extension("sqlite.part");
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<(usize, usize), String> {
        let sql = |e: rusqlite::Error| format!("cannot write the cell's file: {}", crate::error_text::sql(&e));
        let kind = cell_kind(payload)?;
        let mut conn = Connection::open(&tmp).map_err(sql)?;
        conn.execute_batch("PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;").map_err(sql)?;
        if kind == KIND_AREA {
            conn.execute_batch(AREA_TABLES).map_err(sql)?;
        }
        conn.execute_batch(PLACES_TABLES).map_err(sql)?;
        let tx = conn.transaction().map_err(sql)?;
        let written = {
            let mut writer = TableWriter {
                meta: tx.prepare("INSERT OR REPLACE INTO metadata (key, value) VALUES (?1, ?2)").map_err(sql)?,
                addresses: if kind == KIND_AREA {
                    Some(tx.prepare(
                        "INSERT INTO addresses (id, text, house_number, street, city, state, postcode, country, lat, lng, source, confidence)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                    ).map_err(sql)?)
                } else {
                    None
                },
                places: tx.prepare(
                    "INSERT INTO pois (id, name, category, city, state, country, lat, lng, source, housenumber, street, postcode)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                ).map_err(sql)?,
                addresses_written: 0,
                places_written: 0,
            };
            read_cell(payload, &mut writer)?;
            (writer.addresses_written, writer.places_written)
        };
        for (table, create, fill) in FULL_TEXT {
            if table == "pois" || kind == KIND_AREA {
                tx.execute_batch(create).map_err(sql)?;
                tx.execute_batch(fill).map_err(sql)?;
            }
        }
        tx.commit().map_err(sql)?;
        Ok(written)
    })();
    match result {
        Ok(written) => {
            std::fs::rename(&tmp, path).map_err(|e| format!("cannot move the file in place: {e}"))?;
            Ok(written)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// The rows of a cell into its file's tables (`write_db`).
struct TableWriter<'c> {
    meta: rusqlite::Statement<'c>,
    addresses: Option<rusqlite::Statement<'c>>,
    places: rusqlite::Statement<'c>,
    addresses_written: usize,
    places_written: usize,
}

impl CellRows for TableWriter<'_> {
    fn meta(&mut self, key: &str, value: &str) -> Result<(), String> {
        self.meta.execute(params![key, value]).map(|_| ()).map_err(|e| crate::error_text::sql(&e))
    }

    fn address(&mut self, a: &AddressRow) -> Result<(), String> {
        let ins = self.addresses.as_mut().ok_or("an address in a places cell")?;
        self.addresses_written += 1;
        ins.execute(params![
            self.addresses_written as i64,
            a.text,
            nullable(a.house_number),
            nullable(a.street),
            nullable(a.city),
            nullable(a.state),
            nullable(a.postcode),
            nullable(a.country),
            a.lat_e6 as f64 / COORD_SCALE,
            a.lng_e6 as f64 / COORD_SCALE,
            a.source,
            a.confidence_e4 as f64 / CONFIDENCE_SCALE,
        ])
        .map(|_| ())
        .map_err(|e| crate::error_text::sql(&e))
    }

    fn place(&mut self, p: &PlaceRow) -> Result<(), String> {
        self.places_written += 1;
        self.places.execute(params![
            self.places_written as i64,
            p.name,
            nullable(p.category),
            nullable(p.city),
            nullable(p.state),
            nullable(p.country),
            p.lat_e6 as f64 / COORD_SCALE,
            p.lng_e6 as f64 / COORD_SCALE,
            nullable(p.source),
            nullable(p.housenumber),
            nullable(p.street),
            nullable(p.postcode),
        ])
        .map(|_| ())
        .map_err(|e| crate::error_text::sql(&e))
    }
}

// ------------------------------------------------------------------ fetching

/// Bytes `start..=end` of `url`. A server that answers the whole file is
/// answered too: the range is cut out of it.
pub(crate) async fn fetch_range(client: &reqwest::Client, url: &str, start: u64, end: u64) -> Result<Vec<u8>, String> {
    let want = (end - start + 1) as usize;
    let mut last = String::new();
    for attempt in 1..=3u64 {
        match client.get(url).header(reqwest::header::RANGE, format!("bytes={start}-{end}")).send().await {
            Ok(resp) if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT => match resp.bytes().await {
                Ok(b) if b.len() == want => return Ok(b.to_vec()),
                Ok(b) => last = format!("{} bytes for a range of {want}", b.len()),
                Err(e) => last = crate::error_text::net(e),
            },
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if b.len() >= start as usize + want => return Ok(b[start as usize..start as usize + want].to_vec()),
                Ok(b) => last = format!("a file of {} bytes for bytes {start}-{end}", b.len()),
                Err(e) => last = crate::error_text::net(e),
            },
            Ok(resp) => last = format!("HTTP {}", resp.status()),
            Err(e) => last = crate::error_text::net(e),
        }
        if attempt < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(500 * attempt)).await;
        }
    }
    Err(last)
}

/// The directory of a region's pack, read with one range request.
pub(crate) async fn fetch_directory(client: &reqwest::Client, url: &str, region: &Region) -> Result<Vec<Entry>, String> {
    let len = HEADER_LEN + region.cells as usize * ENTRY_LEN;
    if len as u64 > region.bytes {
        return Err(format!("a directory of {len} bytes in a pack of {}", region.bytes));
    }
    let bytes = fetch_range(client, url, 0, len as u64 - 1).await?;
    let entries = parse_directory(&bytes)?;
    if entries.len() != region.cells as usize {
        return Err(format!("{} cells in the directory, {} in the manifest", entries.len(), region.cells));
    }
    Ok(entries)
}

/// One cell of a pack, fetched by range and opened.
pub(crate) async fn fetch_cell(client: &reqwest::Client, url: &str, entry: &Entry) -> Result<Vec<u8>, String> {
    if entry.length == 0 {
        return Err("a cell with no bytes".to_string());
    }
    let frame = fetch_range(client, url, entry.offset, entry.offset + u64::from(entry.length) - 1).await?;
    open_frame(&frame, &entry.hash8)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AREAS: &[u8] = include_bytes!("../tests/data/compact-sample-areas.bin");
    const PLACES: &[u8] = include_bytes!("../tests/data/compact-sample-places.bin");
    const DESCRIBED: &str = include_str!("../tests/data/compact-sample.json");

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    /// The sample the writer's test script writes; made again there, copied here.
    #[test]
    fn the_sample_is_the_writers() {
        assert_eq!(sha(AREAS), "5520f246e9eb98781449fd7b7b0c08e5a183e75bb20e14e69eb4c11eb7146c8a");
        assert_eq!(sha(PLACES), "1d7785a172ea381ffd74bbbcdced44a96a960f67bae54dd6826ac7d625420319");
        assert_eq!(sha(DESCRIBED.as_bytes()), "dfa9c37d6381aa41e59da4318384b82045db73cea542e949f1d0d56b9dc17f73");
    }

    fn described(family: &str) -> Vec<serde_json::Value> {
        let all: serde_json::Value = serde_json::from_str(DESCRIBED).unwrap();
        all[family].as_array().unwrap().clone()
    }

    fn text(v: &serde_json::Value, k: &str) -> String {
        v[k].as_str().unwrap().to_string()
    }

    /// Every cell of each pack holds what the writer says it holds.
    #[test]
    fn a_pack_reads_as_the_writer_wrote_it() {
        for (family, pack) in [("areas", AREAS), ("places", PLACES)] {
            let want = described(family);
            let head_len = directory_len(&pack[..HEADER_LEN]).unwrap();
            let entries = parse_directory(&pack[..head_len]).unwrap();
            assert_eq!(entries.len(), want.len());
            for (e, w) in entries.iter().zip(&want) {
                assert_eq!(e.cell, text(w, "cell"));
                assert_eq!((e.offset, u64::from(e.length)), (w["offset"].as_u64().unwrap(), w["length"].as_u64().unwrap()));
                assert_eq!(hex::encode(e.hash8), text(w, "sha256_8"));
                let frame = &pack[e.offset as usize..(e.offset + u64::from(e.length)) as usize];
                let cell = decode_cell(&open_frame(frame, &e.hash8).unwrap()).unwrap();
                assert_eq!(u64::from(cell.kind), w["kind"].as_u64().unwrap());
                let meta: Vec<(String, String)> = w["meta"].as_array().unwrap().iter()
                    .map(|m| (m[0].as_str().unwrap().to_string(), m[1].as_str().unwrap().to_string())).collect();
                assert_eq!(cell.meta, meta);
                let addresses: Vec<Address> = w["addresses"].as_array().unwrap().iter().map(|a| Address {
                    house_number: text(a, "house_number"), street: text(a, "street"), city: text(a, "city"),
                    state: text(a, "state"), postcode: text(a, "postcode"), country: text(a, "country"),
                    lat_e6: a["lat"].as_i64().unwrap(), lng_e6: a["lng"].as_i64().unwrap(), source: text(a, "source"),
                    confidence_e4: a["confidence"].as_i64().unwrap(), text: text(a, "text"),
                }).collect();
                assert_eq!(cell.addresses, addresses, "{}", e.cell);
                let places: Vec<Place> = w["places"].as_array().unwrap().iter().map(|p| Place {
                    name: text(p, "name"), category: text(p, "category"), city: text(p, "city"), state: text(p, "state"),
                    country: text(p, "country"), lat_e6: p["lat"].as_i64().unwrap(), lng_e6: p["lng"].as_i64().unwrap(),
                    source: text(p, "source"), housenumber: text(p, "housenumber"), street: text(p, "street"),
                    postcode: text(p, "postcode"),
                }).collect();
                assert_eq!(cell.places, places, "{}", e.cell);
            }
        }
    }

    /// The parts of an address the format only implies: its text, a number that is
    /// not one, a confidence, a split cell's longer id.
    #[test]
    fn what_the_format_implies_comes_back() {
        let entries = parse_directory(AREAS).unwrap();
        assert_eq!(entries.iter().map(|e| e.cell.as_str()).collect::<Vec<_>>(), ["9q9y", "9q9yb", "9q9z"]);
        let e = &entries[0];
        let cell = decode_cell(&open_frame(&AREAS[e.offset as usize..][..e.length as usize], &e.hash8).unwrap()).unwrap();
        let by = |street: &str| cell.addresses.iter().find(|a| a.street == street).unwrap().clone();
        assert_eq!(by("Canal Drive").text, "1220 Canal Drive");
        assert_eq!(by("Hauptstraße").text, "Hauptstraße 5");
        assert_eq!(by("Hauptstraße").confidence_e4, 8500);
        assert_eq!(by("Bond St").house_number, "007");
        assert_eq!(by("Nameless Way").text, "Nameless Way");
        assert_eq!(cell.addresses.iter().filter(|a| a.street == "Canal Drive").count(), 1);
        assert!(cell.meta.iter().all(|(k, _)| k != "created_at"), "the export's time is not kept");
    }

    /// A damaged byte anywhere is an error, never another cell.
    #[test]
    fn damage_is_noticed() {
        let entries = parse_directory(AREAS).unwrap();
        let e = &entries[1];
        let mut frame = AREAS[e.offset as usize..][..e.length as usize].to_vec();
        frame[7] ^= 0x40;
        assert!(open_frame(&frame, &e.hash8).is_err());
        let mut pack = AREAS.to_vec();
        pack[HEADER_LEN + 9] ^= 1;  // an offset
        assert!(parse_directory(&pack).is_err());
        let mut pack = AREAS.to_vec();
        pack[0] = b'X';
        assert!(directory_len(&pack).is_err());
        assert!(parse_directory(&AREAS[..HEADER_LEN + 10]).is_err(), "a directory cut short");
        // A payload pointing at a string it does not have.
        let mut payload = Vec::from(&CELL_MAGIC[..]);
        payload.extend([1u8, KIND_AREA, 0, 1, 5, 0]);
        assert!(decode_cell(&payload).is_err());
        assert!(decode_cell(b"PGA1\x02\x01").is_err(), "a later format");
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pgn_compact_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The payload of each cell of a sample pack.
    fn payloads(pack: &[u8]) -> Vec<(String, Vec<u8>)> {
        parse_directory(pack).unwrap().into_iter()
            .map(|e| { let p = open_frame(&pack[e.offset as usize..][..e.length as usize], &e.hash8).unwrap(); (e.cell, p) })
            .collect()
    }

    /// The file's tables, not the full-text indexes' own.
    fn tables(conn: &Connection) -> Vec<String> {
        conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '%_fts_%' ORDER BY name").unwrap()
            .query_map([], |r| r.get(0)).unwrap().map(|t| t.unwrap()).collect()
    }

    /// The file written from a cell holds the export's tables and rows, NULL where the
    /// export writes NULL, and answers the search's own queries: its full-text index,
    /// the nearest row by latitude and longitude. No spatial index, which nothing reads.
    #[test]
    fn a_cell_is_written_as_the_area_file() {
        let dir = temp_dir("db");
        let (_, payload) = payloads(AREAS).remove(0);
        let path = dir.join("tile_9q9y.sqlite");
        let (addresses, places) = write_db(&path, &payload).unwrap();
        let cell = decode_cell(&payload).unwrap();
        assert_eq!((addresses, places), (cell.addresses.len(), cell.places.len()));
        let conn = Connection::open(&path).unwrap();
        assert_eq!(tables(&conn), ["addresses", "addresses_fts", "metadata", "pois", "pois_fts"]);
        let n: i64 = conn.query_row("SELECT count(*) FROM addresses", [], |r| r.get(0)).unwrap();
        assert_eq!(n as usize, cell.addresses.len());
        let (text, postcode, conf): (String, Option<String>, f64) = conn.query_row(
            "SELECT text, postcode, confidence FROM addresses WHERE street = 'Bond St'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        assert_eq!((text.as_str(), postcode, conf), ("007 Bond St", None, 1.0));
        let found: String = conn.query_row(
            "SELECT a.text FROM addresses_fts JOIN addresses a ON a.id = addresses_fts.rowid WHERE addresses_fts MATCH ?",
            ["text : \"1220\" AND text : \"canal\"*"], |r| r.get(0)).unwrap();
        assert_eq!(found, "1220 Canal Drive");
        let near: String = conn.query_row(
            "SELECT text FROM addresses WHERE lat BETWEEN ?1 - ?3 AND ?1 + ?3 AND lng BETWEEN ?2 - ?3 AND ?2 + ?3
             ORDER BY ((lat - ?1) * (lat - ?1) + (lng - ?2) * (lng - ?2)) LIMIT 1",
            params![37.74171, -121.12444, 0.001], |r| r.get(0)).unwrap();
        assert_eq!(near, "1220 Canal Drive");
        let poi: String = conn.query_row(
            "SELECT p.name FROM pois_fts JOIN pois p ON p.id = pois_fts.rowid WHERE pois_fts MATCH ?",
            ["name : \"pink s\""], |r| r.get(0)).unwrap();
        assert_eq!(poi, "Pink's Hot Dogs");
        let geohash: String = conn.query_row("SELECT value FROM metadata WHERE key = 'geohash'", [], |r| r.get(0)).unwrap();
        assert_eq!(geohash, "9q9y");
        assert!(!dir.join("tile_9q9y.sqlite.part").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A places cell is the place file: its places, no addresses table.
    #[test]
    fn a_places_cell_is_written_as_the_place_file() {
        let dir = temp_dir("pois");
        let (_, payload) = payloads(PLACES).remove(0);
        let path = dir.join("poi_9q9y.sqlite");
        assert_eq!(write_db(&path, &payload).unwrap(), (0, 2));
        let conn = Connection::open(&path).unwrap();
        assert_eq!(tables(&conn), ["metadata", "pois", "pois_fts"]);
        let license: String = conn.query_row("SELECT value FROM metadata WHERE key = 'license'", [], |r| r.get(0)).unwrap();
        assert!(license.contains("odbl"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every cell of the sample packs, written: each row of the file is the cell's,
    /// column by column in the export's terms (ids 1 up, NULL for an empty text,
    /// degrees, confidence 0 to 1), and SQLite's own check passes.
    #[test]
    fn written_files_hold_the_cells_rows() {
        type Row = (i64, String, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, f64, f64, Option<String>, Option<f64>);
        let some = |v: &str| (!v.is_empty()).then(|| v.to_string());
        let dir = temp_dir("rows");
        for pack in [AREAS, PLACES] {
            for (id, payload) in payloads(pack) {
                let cell = decode_cell(&payload).unwrap();
                let path = dir.join(format!("{id}.sqlite"));
                write_db(&path, &payload).unwrap();
                let conn = Connection::open(&path).unwrap();
                let read = |sql: &str| -> Vec<Row> {
                    conn.prepare(sql).unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                        r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?))).unwrap().map(|r| r.unwrap()).collect()
                };
                if cell.kind == KIND_AREA {
                    let want: Vec<Row> = cell.addresses.iter().enumerate().map(|(i, a)| (i as i64 + 1, a.text.clone(), some(&a.house_number),
                        some(&a.street), some(&a.city), some(&a.state), some(&a.postcode), some(&a.country), a.lat_e6 as f64 / COORD_SCALE,
                        a.lng_e6 as f64 / COORD_SCALE, Some(a.source.clone()), Some(a.confidence_e4 as f64 / CONFIDENCE_SCALE))).collect();
                    assert_eq!(read("SELECT id, text, house_number, street, city, state, postcode, country, lat, lng, source, confidence FROM addresses ORDER BY id"), want, "{id}");
                }
                let want: Vec<Row> = cell.places.iter().enumerate().map(|(i, p)| (i as i64 + 1, p.name.clone(), some(&p.category), some(&p.city),
                    some(&p.state), some(&p.country), some(&p.housenumber), some(&p.street), p.lat_e6 as f64 / COORD_SCALE,
                    p.lng_e6 as f64 / COORD_SCALE, some(&p.source), None)).collect();
                let got: Vec<Row> = read("SELECT id, name, category, city, state, country, housenumber, street, lat, lng, source, NULL FROM pois ORDER BY id");
                assert_eq!(got, want, "{id}");
                let postcodes: Vec<Option<String>> = conn.prepare("SELECT postcode FROM pois ORDER BY id").unwrap()
                    .query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
                assert_eq!(postcodes, cell.places.iter().map(|p| some(&p.postcode)).collect::<Vec<_>>(), "{id}");
                let meta: Vec<(String, String)> = conn.prepare("SELECT key, value FROM metadata").unwrap()
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect();
                let mut want_meta = cell.meta.clone();
                want_meta.sort();
                let mut meta = meta;
                meta.sort();
                assert_eq!(meta, want_meta, "{id}");
                let check: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
                assert_eq!(check, "ok", "{id}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tile written without the full-text indexes (as some earlier builds did)
    /// gets them, once, and a tile that has them is left alone.
    #[test]
    fn a_tile_without_the_full_text_indexes_gets_them() {
        let dir = temp_dir("fts");
        let path = dir.join("tile_9q9y.sqlite");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&format!("{AREA_TABLES}{PLACES_TABLES}
                INSERT INTO addresses (id, text, lat, lng, source) VALUES (1, '200 East Colfax Avenue', 39.7, -104.9, 'oa');
                INSERT INTO pois (id, name, lat, lng) VALUES (1, 'Pink''s Hot Dogs', 34.08, -118.34);")).unwrap();
        }
        assert!(ensure_full_text(&path).unwrap());
        assert!(!ensure_full_text(&path).unwrap(), "once");
        let conn = Connection::open(&path).unwrap();
        let n: i64 = conn.query_row("SELECT count(*) FROM addresses_fts WHERE addresses_fts MATCH 'colfax'", [], |r| r.get(0)).unwrap();
        let m: i64 = conn.query_row("SELECT count(*) FROM pois_fts WHERE pois_fts MATCH 'pink'", [], |r| r.get(0)).unwrap();
        assert_eq!((n, m), (1, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cell damaged past its header writes nothing, wherever the damage is met:
    /// the caller then downloads the file itself.
    #[test]
    fn a_damaged_cell_writes_nothing() {
        let dir = temp_dir("damaged");
        let (_, payload) = payloads(AREAS).remove(0);
        let path = dir.join("tile_9q9y.sqlite");
        let mut longer = payload.clone();
        longer.push(0);
        assert!(write_db(&path, &longer).unwrap_err().contains("after the last place"));
        let mut shorter = payload.clone();
        shorter.truncate(payload.len() - 3);
        assert!(write_db(&path, &shorter).is_err());
        let mut foreign = payload.clone();
        foreign[5] = 9;
        assert!(write_db(&path, &foreign).unwrap_err().contains("kind 9"));
        assert!(!path.exists() && !dir.join("tile_9q9y.sqlite.part").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SQLite is built without memory statistics (LIBSQLITE3_FLAGS in
    /// .cargo/config.toml): with them every allocation takes one lock, and tiles
    /// written side by side wait on each other.
    #[test]
    fn sqlite_keeps_no_memory_statistics() {
        let conn = Connection::open_in_memory().unwrap();
        let options: Vec<String> = conn.prepare("PRAGMA compile_options").unwrap()
            .query_map([], |r| r.get(0)).unwrap().map(|o| o.unwrap()).collect();
        assert!(options.iter().any(|o| o == "DEFAULT_MEMSTATUS=0"), "{options:?}");
    }

    /// A tiny HTTP server for range requests: answers 206 with the asked bytes, or
    /// the whole file when `whole` (a server that ignores ranges).
    fn serve(file: Vec<u8>, whole: bool) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/compact-v1/areas/9q9.bin", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut s = match stream { Ok(s) => s, Err(_) => continue };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let range = req.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("range: bytes=").map(str::to_string));
                log.lock().unwrap().push(range.clone().unwrap_or_default());
                let (status, body) = match (range, whole) {
                    (Some(r), false) => {
                        let (a, b) = r.trim().split_once('-').unwrap();
                        let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                        ("206 Partial Content", file[a..=b.min(file.len() - 1)].to_vec())
                    }
                    _ => ("200 OK", file.clone()),
                };
                let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(&body);
            }
        });
        (url, asked)
    }

    /// The directory with one request, then one cell with another, as the app does.
    #[test]
    fn a_cell_is_fetched_by_range() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let client = crate::tls::http_client_builder().build().unwrap();
        let region = Region { bytes: AREAS.len() as u64, sha256: sha(AREAS), cells: 3 };
        for whole in [false, true] {
            let (url, asked) = serve(AREAS.to_vec(), whole);
            let entries = rt.block_on(fetch_directory(&client, &url, &region)).unwrap();
            let cell = decode_cell(&rt.block_on(fetch_cell(&client, &url, &entries[0])).unwrap()).unwrap();
            assert_eq!(cell.places.len(), 2, "whole: {whole}");
            let asked = asked.lock().unwrap().clone();
            let dir_end = HEADER_LEN + 3 * ENTRY_LEN - 1;
            assert_eq!(asked[0], format!("0-{dir_end}"));
            assert_eq!(asked[1], format!("{}-{}", entries[0].offset, entries[0].offset + u64::from(entries[0].length) - 1));
        }
        let (url, _) = serve(AREAS.to_vec(), false);
        let wrong = Region { cells: 2, ..region };
        assert!(rt.block_on(fetch_directory(&client, &url, &wrong)).is_err(), "a directory unlike the manifest");
    }
}
