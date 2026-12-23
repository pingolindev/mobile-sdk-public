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

//! The worldwide name index, following the shared name-index rule and file format: which
//! cells hold what was typed, for a search that names no town and finds nothing on the map
//! ("zuni cafe", "1 infinite loop", "94133"). The keys of what was typed, where each key
//! lives, the cells the index names for it, and which of them to search.
//! `TileGeocoder::name_index_cells` reads the published packs with it.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub(crate) const SLOTS: u32 = 1024;
/// A pack's header and directory: what an app reads first, and keeps for the version.
pub(crate) const HEADER_BYTES: usize = 16 + SLOTS as usize * 8;
/// The rule's number of cells to search; the apps pass it as `limit`.
#[allow(dead_code)]
pub(crate) const SEARCHED: usize = 3;
pub(crate) const MANIFEST: &str = "names-v1/manifest-names-v1.json";

fn words(text: &str) -> Vec<String> {
    crate::town_search::fold(text).split(' ').filter(|w| !w.is_empty()).map(str::to_string).collect()
}

fn is_number(w: &str) -> bool {
    !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit())
}

fn could_be_postcode(w: &str) -> bool {
    (3..=10).contains(&w.len())
        && w.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        && w.bytes().any(|b| b.is_ascii_digit())
}

/// The keys of what was typed, in the shared rule's order.
pub(crate) fn query_keys(query: &str, home: Option<&str>) -> Vec<String> {
    let ws = words(query);
    let mut keys: Vec<String> = Vec::new();
    if ws.len() == 1 {
        keys.push(ws[0].clone());
    } else {
        let pairs: Vec<String> = ws.windows(2).map(|p| format!("{} {}", p[0], p[1])).collect();
        let named: Vec<String> = pairs.iter().filter(|p| !is_number(p.split(' ').next().unwrap_or(""))).cloned().collect();
        keys.extend(if named.is_empty() { pairs } else { named });
    }
    let home = home.filter(|h| !h.is_empty());
    for (i, w) in ws.iter().enumerate() {
        if (ws.len() == 1 || i > 0) && could_be_postcode(w) {
            let mut more: Vec<String> = home.map(|h| vec![format!("{} {}", h.to_lowercase(), w)]).unwrap_or_default();
            more.push(w.clone());
            for k in more {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    keys
}

/// A key's chunk (0 to 262,143) and its fingerprint in the chunk.
pub(crate) fn place(key: &str) -> (u32, u32) {
    let h = Sha256::digest(key.as_bytes());
    let first = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
    let second = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    (first >> 14, second)
}

const B32: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

/// The centre of geohash cell `cell`, as (lat, lng); None for what is not one.
fn centre(cell: &str) -> Option<(f64, f64)> {
    let (mut la, mut lo, mut even) = ([-90.0f64, 90.0], [-180.0f64, 180.0], true);
    for c in cell.bytes() {
        let v = B32.iter().position(|&b| b == c)?;
        for bit in (0..5).rev() {
            let rng = if even { &mut lo } else { &mut la };
            let mid = (rng[0] + rng[1]) / 2.0;
            if (v >> bit) & 1 == 1 {
                rng[0] = mid;
            } else {
                rng[1] = mid;
            }
            even = !even;
        }
    }
    Some(((la[0] + la[1]) / 2.0, (lo[0] + lo[1]) / 2.0))
}

fn km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1, la2, lo2) = (a.0.to_radians(), a.1.to_radians(), b.0.to_radians(), b.1.to_radians());
    let h = ((la2 - la1) / 2.0).sin().powi(2) + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    6371.0 * 2.0 * h.min(1.0).sqrt().asin()
}

/// The cells to search, best first: those holding more of the keys, then the nearer to
/// `at`, then by id; at most `limit`.
pub(crate) fn rank(cells_by_key: &[(String, Vec<String>)], at: Option<(f64, f64)>, limit: usize) -> Vec<String> {
    let mut score: HashMap<&str, usize> = HashMap::new();
    for (_, cells) in cells_by_key {
        let once: HashSet<&str> = cells.iter().map(String::as_str).collect();
        for c in once {
            *score.entry(c).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(&str, usize, f64)> = score
        .into_iter()
        .map(|(c, s)| (c, s, match (at, centre(c)) {
            (Some(a), Some(b)) => km(a, b),
            _ => 0.0,
        }))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.total_cmp(&b.2)).then(a.0.cmp(b.0)));
    ranked.into_iter().take(limit).map(|(c, _, _)| c.to_string()).collect()
}

/// A chunk's offset and length in its pack, from the pack's header and directory.
pub(crate) fn slot_range(header: &[u8], slot: u32) -> Result<(u64, u32), String> {
    if header.len() < HEADER_BYTES || &header[0..4] != b"PGN1" {
        return Err("not a name index pack".into());
    }
    let u16_at = |i: usize| u16::from_le_bytes([header[i], header[i + 1]]);
    let u32_at = |i: usize| u32::from_le_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
    if u16_at(4) != 1 || u32_at(8) != SLOTS || u32_at(12) != SLOTS * 8 || slot >= SLOTS {
        return Err("a name index pack of another format".into());
    }
    let at = 16 + slot as usize * 8;
    Ok((u64::from(u32_at(at)), u32_at(at + 4)))
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let (mut value, mut shift) = (0u64, 0u32);
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        if shift > 63 {
            return None;
        }
        value |= u64::from(b & 0x7F) << shift;
        if b < 0x80 {
            return Some(value);
        }
        shift += 7;
    }
}

/// The cell numbers a chunk holds for `fingerprint`: None when it holds no such key, or its
/// bytes do not read.
pub(crate) fn chunk_cells(chunk: &[u8], fingerprint: u32) -> Option<Vec<u32>> {
    let mut pos = 0usize;
    while pos < chunk.len() {
        let fp = u32::from_le_bytes(chunk.get(pos..pos + 4)?.try_into().ok()?);
        pos += 4;
        let n = read_varint(chunk, &mut pos)?;
        if fp == fingerprint {
            let mut cells = Vec::with_capacity(n.min(4096) as usize);
            let mut last = 0u64;
            for _ in 0..n {
                last += read_varint(chunk, &mut pos)?;
                cells.push(u32::try_from(last).ok()?);
            }
            return Some(cells);
        }
        for _ in 0..n {
            read_varint(chunk, &mut pos)?;
        }
        if fp > fingerprint {
            return None; // keys are by fingerprint, ascending
        }
    }
    None
}

/// What a pack read is asked for: the header and directory, or a chunk's bytes.
pub(crate) enum Read {
    Header(u32),
    Chunk(u32, u64, u32),
}

/// The cells of each key of `query`, from packs read through `fetch` (a pack's header
/// and directory, or a chunk); `cells` is the sorted cell list the index was built on. A key
/// whose read fails is left out.
pub(crate) fn lookup(
    query: &str,
    home: Option<&str>,
    cells: &[String],
    mut fetch: impl FnMut(Read) -> Result<std::sync::Arc<Vec<u8>>, String>,
) -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    for key in query_keys(query, home) {
        let (chunk, fp) = place(&key);
        let (pack, slot) = (chunk >> 10, chunk & (SLOTS - 1));
        let Ok(header) = fetch(Read::Header(pack)) else { continue };
        let Ok((offset, length)) = slot_range(&header, slot) else { continue };
        if length == 0 {
            continue;
        }
        let Ok(bytes) = fetch(Read::Chunk(pack, offset, length)) else { continue };
        if let Some(nums) = chunk_cells(&bytes, fp) {
            let named: Vec<String> = nums.iter().filter_map(|&n| cells.get(n as usize).cloned()).collect();
            if !named.is_empty() {
                found.push((key, named));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const VECTORS: &str = include_str!("../tests/data/name-index-vectors.json");

    #[test]
    fn the_vectors_are_the_shared_ones() {
        // The same file as the name-index rule's own vectors and the web's copy.
        assert_eq!(hex::encode(Sha256::digest(VECTORS.as_bytes())), PINNED_VECTORS);
    }

    const PINNED_VECTORS: &str = "41f82a2450868a910948594d73004c53046ece0e9844c9c63fd565c2622398a0";

    #[test]
    fn keys_places_and_ranks_are_the_rules() {
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        for q in v["queries"].as_array().unwrap() {
            let (typed, home) = (q[0].as_str().unwrap(), q[1].as_str());
            let want: Vec<String> = q[2].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect();
            assert_eq!(query_keys(typed, home), want, "keys of {typed:?}");
        }
        for p in v["places"].as_array().unwrap() {
            let key = p[0].as_str().unwrap();
            assert_eq!(place(key), (p[1].as_u64().unwrap() as u32, p[2].as_u64().unwrap() as u32), "place of {key:?}");
        }
        for r in v["ranks"].as_array().unwrap() {
            let cells_by_key: Vec<(String, Vec<String>)> = r[0]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, cs)| (k.clone(), cs.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect()))
                .collect();
            let at = r[1].as_array().map(|a| (a[0].as_f64().unwrap(), a[1].as_f64().unwrap()));
            let want: Vec<String> = r[2].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
            assert_eq!(rank(&cells_by_key, at, SEARCHED), want, "rank of {cells_by_key:?}");
        }
    }

    fn fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/name-index")
    }

    /// The shared name-index rule's fixture index (six made-up cells), read
    /// as the app reads the published one: what each search loads is what the rule's reader said.
    #[test]
    fn a_search_loads_the_cells_the_rule_says() {
        let dir = fixture();
        let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("manifest-names-v1.json")).unwrap()).unwrap();
        let version = manifest["version"].as_str().unwrap().to_string();
        let cells: Vec<String> = serde_json::from_str(&std::fs::read_to_string(dir.join("cells.json")).unwrap()).unwrap();
        let lookups: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("lookups.json")).unwrap()).unwrap();
        let mut reads = 0;
        for l in lookups["lookups"].as_array().unwrap() {
            let (typed, home) = (l[0].as_str().unwrap(), l[1].as_str());
            let at = l[2].as_array().map(|a| (a[0].as_f64().unwrap(), a[1].as_f64().unwrap()));
            let want: Vec<String> = l[3].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
            let found = lookup(typed, home, &cells, |read| {
                reads += 1;
                let (pack, range) = match read {
                    Read::Header(p) => (p, (0u64, HEADER_BYTES as u64)),
                    Read::Chunk(p, offset, length) => (p, (offset, u64::from(length))),
                };
                let bytes = std::fs::read(dir.join(&version).join(format!("{pack:02x}.bin"))).map_err(|e| e.to_string())?;
                let (start, len) = (range.0 as usize, range.1 as usize);
                bytes.get(start..start + len).map(|b| Arc::new(b.to_vec())).ok_or_else(|| "short pack".to_string())
            });
            assert_eq!(rank(&found, at, SEARCHED), want, "{typed:?} from {at:?}");
        }
        assert!(reads > 0);
    }

    #[test]
    fn a_damaged_chunk_names_nothing() {
        assert_eq!(chunk_cells(&[1, 2, 3], 7), None);
        let mut chunk = 7u32.to_le_bytes().to_vec();
        chunk.extend([2, 5, 0x80]); // two cells, the second cut short
        assert_eq!(chunk_cells(&chunk, 7), None);
        let mut ok = 7u32.to_le_bytes().to_vec();
        ok.extend([2, 5, 3]);
        assert_eq!(chunk_cells(&ok, 7), Some(vec![5, 8]));
        assert_eq!(chunk_cells(&ok, 6), None);
        assert!(slot_range(b"PGN1", 0).is_err());
    }
}
