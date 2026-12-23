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

//! Farther away: where a place search looks when nothing near the map has it. The place
//! files of the tiles in rings 2 and 3 around the map's centre, each ring nearest first,
//! resolved through the manifest's variable precision. `TileGeocoder::farther_rings`
//! gives them for the manifest in use, and
//! `TileGeocoder::ensure_place_tiles_loaded_within` loads them.

use std::collections::HashSet;

/// The rings this step reads; rings 0 and 1 are the area the search has read already.
pub(crate) const RINGS: [i32; 2] = [2, 3];
/// What the step may download by itself on an unmetered network, in all.
/// The apps pass it as `total`.
#[allow(dead_code)]
pub(crate) const FARTHER_BYTES: u32 = 8_000_000;
/// The largest part it takes on a metered network, once the person asks.
#[allow(dead_code)]
pub(crate) const METERED_PART_BYTES: u32 = 2_000_000;

const B32: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";

fn encode(lat: f64, lng: f64, precision: usize) -> String {
    let (mut la, mut lo) = ((-90.0f64, 90.0f64), (-180.0f64, 180.0f64));
    let mut out = String::with_capacity(precision);
    let (mut even, mut bit, mut ch) = (true, 0u8, 0usize);
    while out.len() < precision {
        let (range, v) = if even { (&mut lo, lng) } else { (&mut la, lat) };
        let mid = (range.0 + range.1) / 2.0;
        if v >= mid {
            ch |= 1 << (4 - bit);
            range.0 = mid;
        } else {
            range.1 = mid;
        }
        even = !even;
        if bit < 4 {
            bit += 1;
        } else {
            out.push(B32[ch] as char);
            bit = 0;
            ch = 0;
        }
    }
    out
}

/// ((south, north), (west, east)) of a geohash cell; None for what is not one.
fn bounds(cell: &str) -> Option<((f64, f64), (f64, f64))> {
    let (mut la, mut lo) = ((-90.0f64, 90.0f64), (-180.0f64, 180.0f64));
    let mut even = true;
    for c in cell.bytes() {
        let v = B32.iter().position(|&b| b == c)?;
        for b in (0..5).rev() {
            let range = if even { &mut lo } else { &mut la };
            let mid = (range.0 + range.1) / 2.0;
            if (v >> b) & 1 == 1 {
                range.0 = mid;
            } else {
                range.1 = mid;
            }
            even = !even;
        }
    }
    Some((la, lo))
}

/// The manifest's tile at a point, at precision 4, else 5, else 3.
fn tile_at(lat: f64, lng: f64, has_tile: &dyn Fn(&str) -> bool) -> Option<String> {
    [4usize, 5, 3].into_iter().map(|p| encode(lat, lng, p)).find(|cell| has_tile(cell))
}

fn km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let p = std::f64::consts::PI / 180.0;
    let h = ((b.0 - a.0) * p / 2.0).sin().powi(2) + (a.0 * p).cos() * (b.0 * p).cos() * ((b.1 - a.1) * p / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.min(1.0).sqrt().asin()
}

/// Whole metres from `at` to the cell's nearest point, the cell taken on the side of
/// the antimeridian nearer `at`.
fn nearest_metres(at: (f64, f64), cell: &str) -> i64 {
    let Some(((s, n), (w, e))) = bounds(cell) else { return i64::MAX };
    let lat = at.0.clamp(s, n);
    let mut best = (f64::INFINITY, at.1);
    for shift in [-360.0, 0.0, 360.0] {
        let lng = at.1.clamp(w + shift, e + shift);
        let d = (lng - at.1).abs();
        if d < best.0 {
            best = (d, lng);
        }
    }
    (km(at, (lat, best.1)) * 1000.0 + 0.5).floor() as i64
}

/// [ring 2, ring 3], each a list of tile ids with a place file, nearest first.
pub(crate) fn rings(at: (f64, f64), has_tile: &dyn Fn(&str) -> bool, has_places: &dyn Fn(&str) -> bool) -> Vec<Vec<String>> {
    let empty = || vec![Vec::new(); RINGS.len()];
    let Some(centre) = tile_at(at.0, at.1, has_tile) else { return empty() };
    let Some(((s, n), (w, e))) = bounds(&centre) else { return empty() };
    let (dlat, dlng) = (n - s, e - w);
    let (mlat, mlng) = ((s + n) / 2.0, (w + e) / 2.0);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for r in 0..=RINGS[RINGS.len() - 1] {
        let mut ring = Vec::new();
        for i in -r..=r {
            for j in -r..=r {
                if i.abs().max(j.abs()) != r {
                    continue;
                }
                let lat = mlat + f64::from(i) * dlat;
                if lat <= -90.0 || lat >= 90.0 {
                    continue;
                }
                let lng = (mlng + f64::from(j) * dlng + 540.0) % 360.0 - 180.0;
                let Some(tile) = tile_at(lat, lng, has_tile) else { continue };
                if seen.insert(tile.clone()) {
                    ring.push(tile);
                }
            }
        }
        if RINGS.contains(&r) {
            ring.retain(|t| has_places(t));
            ring.sort_by(|a, b| nearest_metres(at, a).cmp(&nearest_metres(at, b)).then_with(|| a.cmp(b)));
            out.push(ring);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const VECTORS: &str = include_str!("../tests/data/farther-vectors.json");
    const PINNED_VECTORS: &str = "f28e2afe6b7b60fb6687430f7b367e7f5e32a4a9491ebbfedf26231b6a8d7f8c";

    #[test]
    fn the_vectors_are_the_shared_ones() {
        // The same file as the web's copy.
        assert_eq!(hex::encode(Sha256::digest(VECTORS.as_bytes())), PINNED_VECTORS);
    }

    fn strings(v: &serde_json::Value) -> Vec<String> {
        v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn the_rings_are_the_rules() {
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let c = &v["constants"];
        assert_eq!(c["rings"], serde_json::json!(RINGS));
        assert_eq!(c["farther_bytes"].as_u64(), Some(u64::from(FARTHER_BYTES)));
        assert_eq!(c["metered_part_bytes"].as_u64(), Some(u64::from(METERED_PART_BYTES)));
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 8);
        for case in cases {
            let at = (case["at"][0].as_f64().unwrap(), case["at"][1].as_f64().unwrap());
            let tiles: HashSet<String> = strings(&case["tiles"]).into_iter().collect();
            let without: HashSet<String> = strings(&case["without_places"]).into_iter().collect();
            let want: Vec<Vec<String>> = case["rings"].as_array().unwrap().iter().map(strings).collect();
            let got = rings(at, &|t| tiles.contains(t), &|t| tiles.contains(t) && !without.contains(t));
            assert_eq!(got, want, "{}", case["name"]);
        }
    }

    #[test]
    fn a_cell_is_measured_from_its_nearest_point() {
        // Inside the cell: nothing to walk.
        assert_eq!(nearest_metres((37.64, -121.0), &encode(37.64, -121.0, 4)), 0);
        // Across the antimeridian a cell beside the point is near, not a world away.
        let east = encode(-16.8, -179.9, 4);
        assert!(nearest_metres((-16.8, 179.99), &east) < 20_000);
        assert_eq!(nearest_metres((0.0, 0.0), "not a cell"), i64::MAX);
    }
}
