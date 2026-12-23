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
// along with Pingolin Mobile SDK. If not, see <https://www.gnu.org/licenses/>.

//! Offline geocoding using local SQLite databases
//!
//! Provides forward geocoding (address -> coordinates) and reverse geocoding
//! (coordinates -> address). Every query runs locally on-device for privacy.
//!
//! The data is small geohash tiles auto-downloaded on demand from a CDN, plus
//! a city-name index that resolves a search to the right tile.
//! `purge_retired_region_files` reclaims the whole-region database files that
//! older versions downloaded.

use rusqlite::{Connection, OpenFlags};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::town_search::{match_expression, CitySearchOptions, Misspelling, Town, TownOrder, REST};
use crate::MobileError;

// ============================================================================
// Geohash encoding for tile-based geocoding
// ============================================================================

/// Base32 alphabet used by geohash (excludes a, i, l, o to avoid confusion)
const GEOHASH_ALPHABET: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

/// Encode latitude/longitude to a geohash string.
fn encode_geohash(lat: f64, lng: f64, precision: usize) -> String {
    let mut lat_range = (-90.0_f64, 90.0_f64);
    let mut lng_range = (-180.0_f64, 180.0_f64);
    let mut geohash = Vec::with_capacity(precision);
    let mut bits = 0u8;
    let mut bit_count = 0;
    let mut even = true;

    while geohash.len() < precision {
        if even {
            let mid = (lng_range.0 + lng_range.1) / 2.0;
            if lng >= mid {
                bits = (bits << 1) | 1;
                lng_range = (mid, lng_range.1);
            } else {
                bits <<= 1;
                lng_range = (lng_range.0, mid);
            }
        } else {
            let mid = (lat_range.0 + lat_range.1) / 2.0;
            if lat >= mid {
                bits = (bits << 1) | 1;
                lat_range = (mid, lat_range.1);
            } else {
                bits <<= 1;
                lat_range = (lat_range.0, mid);
            }
        }

        even = !even;
        bit_count += 1;

        if bit_count == 5 {
            geohash.push(GEOHASH_ALPHABET[bits as usize]);
            bits = 0;
            bit_count = 0;
        }
    }

    String::from_utf8(geohash).unwrap_or_default()
}

/// A geocoding result from a local query
/// What `TileGeocoder::ensure_place_tiles_loaded_within` loaded: the ids whose
/// places are loaded, in the order given, and the bytes it downloaded for them,
/// so that a caller can give the next ring what is left of one total.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PlaceFilesLoaded {
    pub ids: Vec<String>,
    pub bytes: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeocodingResult {
    /// Single-line display text: address rows hold the street line ("900 East
    /// 11th Street"), POI rows hold name + locality ("The White Horse, Austin,
    /// TX"). This is the wire format for callers that render one line; prefer
    /// the structured fields below for a two-line layout.
    pub text: String,
    /// Latitude
    pub lat: f64,
    /// Longitude
    pub lng: f64,
    /// Result type: "address" or "poi"
    pub result_type: String,
    /// Ranking score; higher sorts first. Address rows stay within 0.0-1.0,
    /// POI rows are deliberately boosted above them (see `build_poi_row`).
    pub confidence: f64,
    /// POI name only (not present on address rows). Lets the UI render
    /// "The White Horse" as primary + "Austin, TX" as secondary
    /// without splitting `text` on commas.
    pub name: Option<String>,
    /// Locality fields, populated when the underlying tile schema carries
    /// them. Same shape the web client returns, so a client can render
    /// two-line results (street/POI primary, "City, State" secondary).
    pub city: Option<String>,
    pub state: Option<String>,
    pub postcode: Option<String>,
    pub country: Option<String>,
    /// Street line for POI rows ("1500 McHenry Avenue").
    ///
    /// Preferred source is the POI's OWN housenumber/street, which newer tile
    /// generations carry on the `pois` table for Overture-sourced rows.
    /// Anything without one (OSM-sourced rows, and every row from an older
    /// tile) falls back to the nearest address in the same cell, which is an
    /// approximation: the venue's real house number may differ.
    ///
    /// None on address rows (their `text` already is the street) and when
    /// neither source has anything. Lets the UI show a POI's address to
    /// disambiguate same-named places (e.g. multiple "Togo's").
    pub address: Option<String>,
}




// ============================================================================
// Query normalization (ordinal + street-type OR-expansion)
// ============================================================================
//
// Address data is indexed with numeric ordinals ("6th Street") and a mix of
// full / abbreviated street types. A user who types "sixth street" or
// "6th st" should still match. We OR-expand each query token to its known
// equivalents so the search matches whichever form the data happens to use,
// without rewriting the query (which would break POIs like "Second Cup").

/// Delete leftover whole-region databases that older versions downloaded.
///
/// Regions were written flat into the geocoding root as `{region_id}.sqlite`
/// (mean 2.25 GB, `us-ca` 4.5 GB). Nothing else in the SDK reclaims that
/// space on a device that used the feature.
///
/// Deliberately narrow so it can never eat live data. It looks only at files
/// directly in the root (tiles live in a `tiles/` subdirectory and are named
/// `tile_*.sqlite`), and only at names shaped like a region id: two letters,
/// optionally `-` plus more, e.g. "de", "gb", "us-ca".
fn purge_retired_region_files(storage_path: &str) {
    fn looks_like_region_id(stem: &str) -> bool {
        let (head, tail) = match stem.split_once('-') {
            Some((h, t)) => (h, Some(t)),
            None => (stem, None),
        };
        if head.len() != 2 || !head.chars().all(|c| c.is_ascii_lowercase()) {
            return false;
        }
        match tail {
            None => true,
            Some(t) => {
                !t.is_empty() && t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            }
        }
    }

    let dir = Path::new(storage_path);
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut freed: u64 = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        let stem = match name.strip_suffix(".sqlite") {
            Some(s) => s,
            None => match name.strip_suffix(".sqlite.zst") {
                Some(s) => s,
                None => continue,
            },
        };
        if name.starts_with("tile_") || !looks_like_region_id(stem) {
            continue;
        }
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        if std::fs::remove_file(&path).is_ok() {
            freed += size;
        }
    }
    if freed > 0 {
        tracing::info!(
            "reclaimed {} MB from retired region databases",
            freed / 1_000_000
        );
    }
}




/// Owns the geocoding storage root.
///
/// Clients need a handle on the storage path; constructing it also triggers
/// the one-time reclaim of leftover region databases (see
/// `purge_retired_region_files`).
#[derive(uniffi::Object)]
pub struct GeocodingDownloader {
    storage_path: String,
}

#[uniffi::export]
impl GeocodingDownloader {
    #[uniffi::constructor]
    pub fn new(storage_path: String) -> Self {
        // Best-effort and idempotent: after the first run it is a directory
        // scan. See `purge_retired_region_files`.
        purge_retired_region_files(&storage_path);
        Self { storage_path }
    }


    pub fn get_storage_path(&self) -> String {
        self.storage_path.clone()
    }






}

// ============================================================================
// Tile-based geocoding (auto-download on demand)
// ============================================================================

/// Where the tiles, city lists and shards are published.
const CDN_URL: &str = "https://geocoding.pingolin.com";

// A file's URL names one build of its family (`versioned`): a rebuild overwrites the
// files under the names they had, so without the version a cache on the way can answer
// with an earlier build's copy, which would then be kept here as the new one.

/// What a download larger than its caller allows fails with
/// (`TileGeocoder::ensure_tile_for_coords_loaded_within`), read by `is_over_cap`.
const OVER_CAP: &str = "larger than the download allowed";

fn over_cap(what: &str, bytes: u64, cap: Option<u64>) -> MobileError {
    MobileError::NetworkError(format!("{what}: {bytes} bytes, {OVER_CAP} ({})", cap.unwrap_or_default()))
}

fn is_over_cap(e: &MobileError) -> bool {
    matches!(e, MobileError::NetworkError(m) if m.contains(OVER_CAP))
}

/// A response's body as `body_within` read it.
enum Body {
    Read(Vec<u8>),
    /// More bytes than allowed, by its Content-Length or as they arrived: the
    /// rest is not read.
    TooLarge(u64),
    Failed(String),
}

/// A response's body, unless it is larger than `cap` bytes.
async fn body_within(mut resp: reqwest::Response, cap: Option<u64>) -> Body {
    let Some(cap) = cap else {
        return match resp.bytes().await {
            Ok(b) => Body::Read(b.to_vec()),
            Err(e) => Body::Failed(crate::error_text::net(e)),
        };
    };
    if let Some(n) = resp.content_length().filter(|&n| n > cap) {
        return Body::TooLarge(n);
    }
    let mut out = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                out.extend_from_slice(&c);
                if out.len() as u64 > cap {
                    return Body::TooLarge(out.len() as u64);
                }
            }
            Ok(None) => return Body::Read(out),
            Err(e) => return Body::Failed(crate::error_text::net(e)),
        }
    }
}

/// What `TileGeocoder::compact_cell` found.
enum CompactCell {
    /// The cell, and the bytes fetched for it.
    Fetched(Vec<u8>, u32),
    /// Larger than the caller allows: its file, larger still, is not asked for
    /// either.
    TooLarge(u32),
    /// Not to be had: the compact files are off, of another version or without
    /// the cell, or it could not be read.
    Missing,
}

/// Folds a shard's names into `file` (tile_search::fold_index): a copy that no
/// lookup reads yet. Its journal is kept in memory, so none is left on disk to
/// be applied to another file.
fn fold_shard_file(file: &Path) -> Result<(), String> {
    let conn = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(|e| crate::error_text::sql(&e))?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode = MEMORY", [], |r| r.get(0))
        .map_err(|e| crate::error_text::sql(&e))?;
    if !mode.eq_ignore_ascii_case("memory") {
        return Err(format!("journal mode {mode}"));
    }
    crate::tile_search::fold_index(&conn)
}

fn versioned(url: String, version: &str) -> String {
    if version.is_empty() {
        return url;
    }
    let escaped: String = version
        .bytes()
        .map(|b| match b {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect();
    format!("{}?v={}", url, escaped)
}

/// Slim manifest format (v3.0): the precision plus the sorted list of tile
/// IDs that exist on the CDN, and nothing else. It carries no per-tile
/// filename or size: the URL is always `tiles/<tile_id>.sqlite.zst` so the
/// client derives it, and the size comes from HTTP Content-Length on the
/// actual GET. That is ~14 MB smaller over the wire than listing them.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ManifestV3 {
    pub version: String,
    #[serde(default)]
    pub updated_at: String,
    pub precision: u32,
    pub tiles: Vec<String>,
    // v4 additions (absent in v3 → default empty). The `pois` family is the
    // Overture-enriched POI tiles; `pois_version` is its per-family cache key.
    #[serde(default)]
    pub pois: Vec<String>,
    #[serde(default)]
    pub pois_version: String,
    // Address tiles: the version in their URL. A cached one is still checked
    // against `updated_at`.
    #[serde(default)]
    pub tiles_version: String,
    // The per-city shards under `addr/`.
    #[serde(default)]
    pub addr_version: String,
    // The town lists (`cities/`): a phone checks its lists again when it changes
    // (`CityIndex::follow_lists_version`).
    #[serde(default)]
    pub cities_version: String,
}

/// In-memory tile manifest. Owns a HashSet for O(1) tile-existence
/// checks rather than a Vec scan. Cache invalidation rides on the
/// top-level `updated_at` field (see `ensure_tile_loaded`).
#[derive(Debug, Clone)]
pub struct TileManifest {
    // Manifest schema version; retained for diagnostics. Cache invalidation uses
    // `updated_at`, not this, so it isn't read.
    #[allow(dead_code)]
    pub version: String,
    pub updated_at: String,
    pub precision: u32,
    pub tiles: std::collections::HashSet<String>,
    /// Enriched POI tile ids (the `pois/` family). Empty under a v3 manifest.
    pub pois: std::collections::HashSet<String>,
    /// Per-family cache key for `pois/`: a POI refresh bumps only this, so
    /// cached address tiles survive (see `ensure_pois_tile_within`).
    pub pois_version: String,
    /// Version of the `tiles/` family, for the URL (see `versioned`).
    pub tiles_version: String,
    /// Cache key of the per-city shards. Empty when the manifest has none.
    pub addr_version: String,
    /// Version of the town lists. Empty when the manifest has none.
    pub cities_version: String,
}

// ============================================================================
// On-disk manifest cache
// ============================================================================
//
// `fetch_manifest` runs on every app launch (iOS `GeocodingService.bootstrap`,
// Android `MainViewModel.initialize`), and the manifest is 3.4 MB of JSON
// (1.15 MB over the wire with gzip). It changes a few times a year and the CDN
// already says how long it may be reused (`cache-control: max-age=86400`) and
// how to revalidate it (`etag`, `last-modified`); without a cache the SDK
// would ignore all three and download it whole every time. The cache below
// keeps the last body and its validators beside the tiles: a launch inside
// max-age touches no network, a later one asks "changed?" and usually gets an
// empty 304, and an offline launch still has a manifest.

/// The cached manifest body, verbatim as the CDN served it.
const MANIFEST_CACHE_BODY: &str = "manifest-cache.json";
/// Validators and freshness for `MANIFEST_CACHE_BODY`.
const MANIFEST_CACHE_META: &str = "manifest-cache.meta.json";
/// Reuse window when the CDN names no `max-age`. Revalidation keeps a stale
/// copy cheap, so this only decides how often a launch asks.
const MANIFEST_DEFAULT_FRESH_SECS: u64 = 3_600;
/// Upper bound on the reuse window, whatever the CDN says: a new manifest (and
/// with it new or refreshed tiles) reaches every device within a day.
const MANIFEST_MAX_FRESH_SECS: u64 = 86_400;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct ManifestCacheMeta {
    /// The file the body came from (`manifest-v4.json` / `manifest-v3.json`).
    /// Validators are only ever sent to that same URL.
    source: String,
    etag: Option<String>,
    last_modified: Option<String>,
    /// Wall-clock ms when the body was last confirmed current: fetched, or
    /// revalidated with a 304.
    confirmed_at_ms: i64,
    /// How long after `confirmed_at_ms` the body may be used without asking.
    fresh_for_secs: u64,
}

impl ManifestCacheMeta {
    fn is_fresh(&self, now_ms: i64) -> bool {
        let age_ms = now_ms.saturating_sub(self.confirmed_at_ms);
        // A clock that stepped backwards reads as "not fresh": the cost is one
        // conditional request, not a wrong manifest.
        age_ms >= 0 && (age_ms as u64) < self.fresh_for_secs.saturating_mul(1_000)
    }
}

/// Seconds a manifest response may be reused without revalidation: its
/// `max-age`, less the `Age` it already spent in a shared cache, capped at
/// [`MANIFEST_MAX_FRESH_SECS`]. `no-cache`/`no-store` mean "ask every time".
fn manifest_fresh_secs(cache_control: Option<&str>, age: Option<&str>) -> u64 {
    let cc = cache_control.unwrap_or("").to_ascii_lowercase();
    let directives: Vec<&str> = cc.split(',').map(str::trim).collect();
    if directives.iter().any(|d| *d == "no-cache" || *d == "no-store") {
        return 0;
    }
    let max_age = directives
        .iter()
        .find_map(|d| d.strip_prefix("max-age=")?.trim_matches('"').parse::<u64>().ok());
    let Some(max_age) = max_age else {
        return MANIFEST_DEFAULT_FRESH_SECS;
    };
    let spent = age.and_then(|a| a.trim().parse::<u64>().ok()).unwrap_or(0);
    max_age.saturating_sub(spent).min(MANIFEST_MAX_FRESH_SECS)
}

/// The cached manifest, parsed. `None` when either file is missing or does not
/// parse: a damaged cache is simply no cache.
fn load_cached_manifest(dir: &Path) -> Option<(ManifestCacheMeta, ManifestV3)> {
    let meta: ManifestCacheMeta =
        serde_json::from_slice(&std::fs::read(dir.join(MANIFEST_CACHE_META)).ok()?).ok()?;
    let manifest: ManifestV3 =
        serde_json::from_slice(&std::fs::read(dir.join(MANIFEST_CACHE_BODY)).ok()?).ok()?;
    Some((meta, manifest))
}

/// Persist the cache. The body (when there is a new one) is written before
/// the meta, each atomically, so an interrupted write can leave a newer body
/// behind old validators (which the next revalidation corrects) but never
/// new validators on an old body.
fn store_cached_manifest(
    dir: &Path,
    meta: &ManifestCacheMeta,
    body: Option<&[u8]>,
) -> std::io::Result<()> {
    fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, path)
    }
    std::fs::create_dir_all(dir)?;
    if let Some(body) = body {
        write_atomically(&dir.join(MANIFEST_CACHE_BODY), body)?;
    }
    let meta_bytes = serde_json::to_vec(meta)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, crate::error_text::json(&e)))?;
    write_atomically(&dir.join(MANIFEST_CACHE_META), &meta_bytes)
}

/// One request's outcome.
enum Fetched {
    /// 304 to a conditional request: the copy here is current.
    NotModified { fresh_for_secs: u64 },
    /// 404.
    Missing,
    /// A full body, with the validators to revalidate it next time.
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
        fresh_for_secs: u64,
    },
}

/// GET one file, conditionally when `validators` (etag, last-modified) are
/// given.
async fn fetch_if_changed(
    client: &reqwest::Client,
    url: &str,
    validators: Option<(Option<&str>, Option<&str>)>,
) -> Result<Fetched, MobileError> {
    use reqwest::header::{AGE, CACHE_CONTROL, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};

    let mut request = client.get(url);
    if let Some((etag, last_modified)) = validators {
        if let Some(etag) = etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        if let Some(last_modified) = last_modified {
            request = request.header(IF_MODIFIED_SINCE, last_modified);
        }
    }
    let resp = request
        .send()
        .await
        .map_err(|e| MobileError::NetworkError(crate::error_text::net(e)))?;

    let header = |name: reqwest::header::HeaderName| {
        resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
    };
    let fresh_for_secs = manifest_fresh_secs(header(CACHE_CONTROL).as_deref(), header(AGE).as_deref());

    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        if validators.is_none() {
            return Err(MobileError::NetworkError(
                "HTTP 304 to an unconditional request".to_string(),
            ));
        }
        return Ok(Fetched::NotModified { fresh_for_secs });
    }
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Fetched::Missing);
    }
    if !resp.status().is_success() {
        return Err(MobileError::NetworkError(format!("HTTP {}", resp.status())));
    }
    let etag = header(ETAG);
    let last_modified = header(LAST_MODIFIED);
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| MobileError::NetworkError(crate::error_text::net(e)))?
        .to_vec();
    Ok(Fetched::Body { bytes, etag, last_modified, fresh_for_secs })
}

/// How long a search waits for the new build of a shard it has an older copy
/// of, and how long after a failure it goes without asking again.
const SHARD_REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const SHARD_REFRESH_PAUSE: std::time::Duration = std::time::Duration::from_secs(600);

/// Area and place files come as compact cells (compact.rs) when the compact files
/// were built from the version of them the app has; otherwise, and on any failure,
/// the files themselves. Off by default; an app turns it on with
/// `set_compact_files`, for example on a metered network.
pub(crate) const COMPACT_FILES_ENABLED: bool = false;
const COMPACT_MANIFEST: &str = "compact-v1/manifest-compact-v1.json";
/// How long a compact manifest is used before it is asked for again, and how long
/// after it could not be had.
const COMPACT_MANIFEST_TTL: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
const COMPACT_MANIFEST_RETRY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// A pack's directory by (family, region), with the hash of the pack it was read from.
type CompactDirectories = HashMap<(String, String), (String, Arc<Vec<crate::compact::Entry>>)>;

/// The compact files as far as this geocoder has asked: their manifest, and the
/// directories of the packs read so far.
#[derive(Default)]
struct CompactState {
    enabled: bool,
    manifest: Option<Arc<crate::compact::Manifest>>,
    checked: Option<std::time::Instant>,
    directories: CompactDirectories,
}

/// The worldwide name index (`name_index`), off until the apps try it (`set_name_index`).
pub(crate) const NAME_INDEX_ENABLED: bool = false;

/// The name index as far as this geocoder has asked: its manifest, the pack headers read so
/// far (by version and pack), and the sorted cell list of the tile manifest it numbers.
#[derive(Default)]
struct NameIndexState {
    enabled: bool,
    manifest: Option<Arc<NamesManifest>>,
    checked: Option<std::time::Instant>,
    headers: HashMap<(String, u32), Arc<Vec<u8>>>,
    cells: Option<(String, Arc<Vec<String>>)>,
}

/// `names-v1/manifest-names-v1.json`, what this reads of it.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct NamesManifest {
    pub format: u32,
    pub version: String,
    #[serde(default)]
    pub tiles_version: String,
    pub path: String,
}

/// Tile-based geocoder that auto-downloads tiles on demand from CDN.
///
/// Tiles are small (~40km x 20km) and cached locally, so geocoding costs no
/// large up-front download.
#[derive(uniffi::Object)]
pub struct TileGeocoder {
    base_url: String,
    storage_path: String,
    manifest: Arc<Mutex<Option<TileManifest>>>,
    /// Loaded tile DBs. Each entry carries a monotonic `last_used`
    /// tick used by the LRU cap below: when the map exceeds
    /// `MAX_LOADED_TILES`, the entry with the smallest tick gets
    /// evicted. Without the cap, long sessions across many cities
    /// would accumulate dozens of decompressed SQLite handles
    /// (~3 MB each) until the process gets memory-killed.
    loaded_tiles: Arc<Mutex<HashMap<String, (Connection, u64)>>>,
    /// Loaded POI tile DBs (the enriched `pois/` family: Overture+OSM,
    /// deduped). Parallel to `loaded_tiles`, keyed by the same tile id, same
    /// LRU-tick eviction. Forward search reads POIs from here where present.
    loaded_pois: Arc<Mutex<HashMap<String, (Connection, u64)>>>,
    /// Monotonic counter that stamps each tile-access as it happens.
    /// Sub-second clock resolution would let two ops collide; this
    /// is just a tick.
    tile_lru_tick: Arc<Mutex<u64>>,
    /// Shared HTTP client: reuses connection pool and TLS sessions across requests
    client: reqwest::Client,
    /// Shards whose newer build could not be had, and when that was tried.
    shard_refresh_failed: Mutex<HashMap<i64, std::time::Instant>>,
    /// Shards whose names could not be folded (`fold_kept_shard`), and when
    /// that was tried.
    shard_fold_failed: Mutex<HashMap<i64, std::time::Instant>>,
    compact: Mutex<CompactState>,
    names: Mutex<NameIndexState>,
    /// One load of a tile at a time, and one read of a compact region's
    /// directory: a second caller waits for the first, then finds it done. Keyed
    /// "tile:<id>", "poi:<id>", "dir:<family>:<region>" (`with_gate`).
    gates: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

/// A town a postcode's addresses are in: (city, state, country).
type PostcodeTown = (String, String, String);
/// Its addresses with the postcode: how many, the sum of their latitudes and of their
/// longitudes, and the postcode as written.
type PostcodeRows = (i64, f64, f64, String);

/// `TileGeocoder::name_index_cells` without the network: the index is used only when it was built
/// from the tiles `cells` lists (`tiles_version`), in format 1; then the keys of `query` are
/// read through `fetch` and their cells ranked.
#[allow(clippy::too_many_arguments)]
fn names_for(
    query: &str,
    at: Option<(f64, f64)>,
    home: Option<&str>,
    limit: usize,
    manifest: &NamesManifest,
    tiles_version: &str,
    cells: &[String],
    fetch: impl FnMut(crate::name_index::Read) -> Result<Arc<Vec<u8>>, String>,
) -> Vec<String> {
    if manifest.format != 1 || manifest.tiles_version.is_empty() || manifest.tiles_version != tiles_version {
        return Vec::new();
    }
    let found = crate::name_index::lookup(query, home, cells, fetch);
    crate::name_index::rank(&found, at, limit)
}

/// SQL `ORDER BY` that sorts rows by distance from a focus point, or empty
/// when there is none.
///
/// Longitude is scaled by cos(latitude) so a degree of longitude is weighted
/// the way it actually measures; without it the ordering skews east-west the
/// further you are from the equator. Coordinates are formatted rather than
/// bound because they are f64 we produced, and threading two more binds
/// through every caller's parameter list is where an off-by-one would live.
fn order_by_distance(focus: Option<(f64, f64)>) -> String {
    match focus {
        None => String::new(),
        Some((lat, lng)) => {
            let coslat = lat.to_radians().cos().abs().max(0.01);
            format!(
                " ORDER BY ((lat - {lat:.6}) * (lat - {lat:.6}) \
                   + ((lng - {lng:.6}) * {coslat:.6}) * ((lng - {lng:.6}) * {coslat:.6}))"
            )
        }
    }
}

/// Run one POI SELECT shape and push its rows. Returns false when the tile's
/// schema does not support that shape, so the caller can try an older one.
///
/// Every variant must expose the same nine columns in the same order; the
/// older ones pad with NULL literals.
fn run_poi_query(
    conn: &Connection,
    sql: &str,
    binds: &[&dyn rusqlite::ToSql],
    results: &mut Vec<GeocodingResult>,
    seen: &mut std::collections::HashSet<String>,
) -> bool {
    let Ok(mut stmt) = conn.prepare(sql) else { return false };
    let Ok(rows) = stmt.query_map(binds, |row| {
        let hn: Option<String> = row.get::<_, Option<String>>(6).unwrap_or(None);
        let st: Option<String> = row.get::<_, Option<String>>(7).unwrap_or(None);
        Ok(build_poi_row(
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get::<_, Option<String>>(3).unwrap_or(None),
            row.get::<_, Option<String>>(4).unwrap_or(None),
            row.get::<_, Option<String>>(5).unwrap_or(None),
            join_street(hn, st),
            row.get::<_, Option<String>>(8).unwrap_or(None),
        ))
    }) else { return false };
    for row in rows.flatten() {
        let key = row_dedup_key(&row);
        if seen.insert(key) {
            results.push(row);
        }
    }
    true
}

/// Run one POI lookup against a combined tile or a `pois/` tile and push its
/// deduped rows. Shared by `forward_near`'s combined-tile pass and its
/// enriched `pois/` pass.
fn query_pois_table(
    conn: &Connection,
    poi_where: &str,
    poi_bind_refs: &[&dyn rusqlite::ToSql],
    results: &mut Vec<GeocodingResult>,
    seen: &mut std::collections::HashSet<String>,
    focus: Option<(f64, f64)>,
) {
    // Newer tiles carry the POI's own housenumber/street for Overture-sourced
    // rows. A row that comes back without one (OSM-sourced, or anything from
    // the oldest generation) leaves `address` as None, which is what
    // forward_near()'s post-pass keys off to fill it from the cell's nearest
    // address.
    let order = order_by_distance(focus);
    // Three tile generations are in the wild and all must work. They differ
    // only in which POI columns exist (numbered as in `tile_generation_tests`):
    //   generation 3: housenumber/street + postcode  (widest, tried first)
    //   generation 2: housenumber/street, no postcode
    //   generation 1: neither
    //
    // Naming a column a tile lacks makes `prepare` fail, and a failed prepare
    // here is swallowed, which silently drops every POI for that tile. So
    // try the widest shape and step down. The NULL literals keep the column
    // positions identical so one mapper serves all three.
    let poi_sql_full = format!(
        "SELECT name, lat, lng, city, state, country, housenumber, street, postcode \
         FROM pois WHERE {}{} LIMIT ?",
        poi_where, order
    );
    let poi_sql_mid = format!(
        "SELECT name, lat, lng, city, state, country, housenumber, street, NULL \
         FROM pois WHERE {}{} LIMIT ?",
        poi_where, order
    );
    let loaded = if let Ok(mut stmt) = conn.prepare(&poi_sql_full) {
        if let Ok(rows) = stmt.query_map(poi_bind_refs, |row| {
            let hn: Option<String> = row.get::<_, Option<String>>(6).unwrap_or(None);
            let st: Option<String> = row.get::<_, Option<String>>(7).unwrap_or(None);
            Ok(build_poi_row(
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, Option<String>>(3).unwrap_or(None),
                row.get::<_, Option<String>>(4).unwrap_or(None),
                row.get::<_, Option<String>>(5).unwrap_or(None),
                join_street(hn, st),
                row.get::<_, Option<String>>(8).unwrap_or(None),
            ))
        }) {
            for row in rows.flatten() {
                let key = row_dedup_key(&row);
                if seen.insert(key) {
                    results.push(row);
                }
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    if loaded {
        return;
    }
    // Generation 2: has the street columns but no postcode.
    if run_poi_query(conn, &poi_sql_mid, poi_bind_refs, results, seen) {
        return;
    }

    // Generation 1: no street columns at all. A tile may also lack the `pois`
    // table or the city/state columns entirely; that prepare error is
    // swallowed too and POIs are skipped for the DB.
    let poi_sql = format!(
        "SELECT name, lat, lng, city, state, country FROM pois WHERE {}{} LIMIT ?",
        poi_where, order
    );
    if let Ok(mut stmt) = conn.prepare(&poi_sql) {
        if let Ok(rows) = stmt.query_map(poi_bind_refs, |row| {
            Ok(build_poi_row(
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, Option<String>>(3).unwrap_or(None),
                row.get::<_, Option<String>>(4).unwrap_or(None),
                row.get::<_, Option<String>>(5).unwrap_or(None),
                None,
                None,
            ))
        }) {
            for row in rows.flatten() {
                let key = row_dedup_key(&row);
                if seen.insert(key) {
                    results.push(row);
                }
            }
        }
    }
}

/// A tile opened for searching, read-only, with its full-text index (`fts`):
/// one written without it gets it first, once (`compact::ensure_full_text`). If
/// that fails it is searched without, with like.
fn open_indexed(path: &str, fts: &str) -> Result<Connection, MobileError> {
    let open = || Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| MobileError::StorageError(crate::error_text::sql(&e)));
    let conn = open()?;
    if crate::tile_search::has_table(&conn, fts) {
        return Ok(conn);
    }
    drop(conn);
    match crate::compact::ensure_full_text(Path::new(path)) {
        Ok(true) => tracing::info!("Tile indexed for searching"),
        Ok(false) => {}
        Err(e) => tracing::warn!("Tile not indexed, searched without: {}", e),
    }
    open()
}

/// Close the least recently used of `tiles` until they fit [`TileGeocoder::MAX_LOADED_TILES`].
fn evict_oldest(tiles: &mut HashMap<String, (Connection, u64)>) {
    while tiles.len() > TileGeocoder::MAX_LOADED_TILES {
        let oldest = tiles.iter().min_by_key(|(_, (_, tick))| *tick).map(|(id, _)| id.clone());
        match oldest {
            Some(id) => {
                tiles.remove(&id);
            }
            None => break,
        }
    }
}

/// Whether the full-text query `expr` runs on `table` of this tile: a tile
/// without the index, or a query the index refuses, is searched with like.
fn fts_runs(conn: &Connection, table: &str, expr: &str) -> bool {
    crate::tile_search::has_table(conn, table)
        && conn
            .prepare(&format!("SELECT 1 FROM {table} WHERE {table} MATCH ?1 LIMIT 1"))
            .and_then(|mut s| s.query_row([expr], |_| Ok(())).or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(()),
                e => Err(e),
            }))
            .is_ok()
}

/// The condition and binds that find `tokens` in `column` of `table` (`text`
/// of `addresses`, `name` of `pois`): through its full-text index, else like.
fn match_condition(conn: &Connection, table: &str, column: &str, tokens: &[crate::tile_search::Token], more: &[Vec<String>]) -> (String, Vec<String>) {
    let fts = format!("{table}_fts");
    let expr = crate::tile_search::fts_query(column, tokens, more);
    if fts_runs(conn, &fts, &expr) {
        (format!("id IN (SELECT rowid FROM {fts} WHERE {fts} MATCH ?)"), vec![expr])
    } else {
        crate::tile_search::like_condition(&crate::tile_search::like_column(column), tokens, more, false)
    }
}

/// `condition` for the rows that carry `postcode` as well, when one was typed:
/// a tile's LIMIT then counts those rows only. If the nearest rows to the focus
/// were taken first and those with the postcode kept, "starbucks 95354" with
/// the map on Sacramento would keep none of Modesto's. A schema without the
/// column fails to prepare and is passed over, as its rows carry no postcode.
fn with_postcode(condition: String, binds: &mut Vec<String>, postcode: Option<&str>) -> String {
    match postcode {
        Some(postcode) => {
            binds.push(postcode.to_string());
            format!("({condition}) AND postcode = ?")
        }
        None => condition,
    }
}

/// The addresses of one tile that match `tokens` (and carry `postcode`),
/// nearest first (`order`).
#[allow(clippy::too_many_arguments)]
fn search_addresses(
    conn: &Connection,
    tokens: &[crate::tile_search::Token],
    more: &[Vec<String>],
    postcode: Option<&str>,
    order: &str,
    limit: u32,
    results: &mut Vec<GeocodingResult>,
    seen: &mut std::collections::HashSet<String>,
) {
    let (condition, mut binds) = match_condition(conn, "addresses", "text", tokens, more);
    let condition = with_postcode(condition, &mut binds, postcode);
    binds.push(limit.to_string());
    let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
    // The wider schema first (locality columns, for two-line rows), then the
    // oldest tiles' text-only one.
    let shapes = [
        format!("SELECT text, lat, lng, city, state, postcode, country FROM addresses WHERE {condition}{order} LIMIT ?"),
        format!("SELECT text, lat, lng, NULL, NULL, NULL, NULL FROM addresses WHERE {condition}{order} LIMIT ?"),
    ];
    for sql in &shapes {
        let Ok(mut stmt) = conn.prepare(sql) else { continue };
        let Ok(rows) = stmt.query_map(&refs[..], |row| {
            let text = |i: usize| -> Option<String> { row.get::<_, Option<String>>(i).unwrap_or(None).filter(|s| !s.is_empty()) };
            Ok(GeocodingResult {
                text: row.get(0)?,
                lat: row.get(1)?,
                lng: row.get(2)?,
                result_type: "address".to_string(),
                confidence: 0.8,
                name: None,
                city: text(3),
                state: text(4),
                postcode: text(5),
                country: text(6),
                address: None,
            })
        }) else { continue };
        for row in rows.flatten() {
            if seen.insert(row_dedup_key(&row)) {
                results.push(row);
            }
        }
        return;
    }
}

/// The places of one tile (a combined tile's `pois`, or a `pois/` tile) that
/// match `tokens` (and carry `postcode`), nearest first.
#[allow(clippy::too_many_arguments)]
fn search_places(
    conn: &Connection,
    tokens: &[crate::tile_search::Token],
    more: &[Vec<String>],
    postcode: Option<&str>,
    focus: Option<(f64, f64)>,
    limit: u32,
    results: &mut Vec<GeocodingResult>,
    seen: &mut std::collections::HashSet<String>,
) {
    let (condition, mut binds) = match_condition(conn, "pois", "name", tokens, more);
    let condition = with_postcode(condition, &mut binds, postcode);
    binds.push(limit.to_string());
    let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
    query_pois_table(conn, &condition, &refs, results, seen, focus);
}

/// Zero-result fallback for POI names in one tile.
///
/// Same contract as the city version: only reached when the
/// normal query found nothing, so it can never displace a
/// real match. A tile holds ~10k POIs, so a bounded OSA pass
/// over the names costs microseconds and needs no index,
/// which is why this is worth doing without a tile rebuild.
fn fuzzy_pois_in_tile(
    conn: &Connection,
    query: &str,
    limit: u32,
    results: &mut Vec<GeocodingResult>,
    seen: &mut std::collections::HashSet<String>,
    focus: Option<(f64, f64)>,
) {
    let q = query.trim().to_lowercase();
    let budget = typo_budget(q.chars().count());
    if budget == 0 {
        return;
    }
    // A number typed is never nearly another: "1311 union street" is not the place
    // called 1901 Union Street, nor "pier 93" Pier 39.
    let typed_numbers = crate::tile_search::numbers(&q);
    let mut stmt = match conn.prepare(
        "SELECT id, name FROM pois WHERE name IS NOT NULL AND name <> ''",
    ) {
        Ok(s) => s,
        Err(_) => return,
    };
    let rows = match stmt.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    }) {
        Ok(it) => it,
        Err(_) => return,
    };
    // Compare against the same normalisation the exact path uses (apostrophes
    // deleted, not split), so "togos" is one edit from "Togo's", not three.
    let mut hits: Vec<(usize, i64)> = Vec::new();
    for row in rows.flatten() {
        let (id, name) = row;
        let norm = name.to_lowercase().replace('\'', "").replace('\u{2019}', "");
        if crate::tile_search::numbers(&norm) != typed_numbers {
            continue;
        }
        if let Some(d) = osa_distance_within(&q, &norm, budget) {
            hits.push((d, id));
        }
    }
    if hits.is_empty() {
        return;
    }
    hits.sort_by_key(|(d, _)| *d);
    hits.truncate(limit as usize);
    let ids: Vec<String> = hits.iter().map(|(_, id)| id.to_string()).collect();
    // Order by distance, not by edit distance alone. Without this the fallback
    // returns an arbitrary slice of equally-close spellings and the caller's
    // viewport clamp can delete all of them, leaving a far-away match while a
    // nearby branch goes unmentioned.
    let sql = format!(
        "SELECT name, lat, lng, city, state, country FROM pois WHERE id IN ({}){}",
        ids.join(","),
        order_by_distance(focus)
    );
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(_) => return,
    };
    let rows = match stmt.query_map([], |row| {
        Ok(build_poi_row(
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get::<_, Option<String>>(3).unwrap_or(None),
            row.get::<_, Option<String>>(4).unwrap_or(None),
            row.get::<_, Option<String>>(5).unwrap_or(None),
            None,
            None,
        ))
    }) {
        Ok(it) => it,
        Err(_) => return,
    };
    {
        for mut r in rows.flatten() {
            // Rank below anything exact. Nothing exact exists here, but
            // these rows are merged with server rows upstream, which may.
            r.confidence = 0.4;
            if seen.insert(row_dedup_key(&r)) {
                results.push(r);
            }
        }
    }
}

/// Bounded optimal-string-alignment distance, abandoned once it exceeds `max`.
///
/// OSA rather than plain Levenshtein because a transposition is one of the most
/// common typos and plain Levenshtein charges two for it: "modseto" -> "modesto"
/// scores 2, which would need a budget loose enough to also match unrelated
/// words. OSA scores it 1.
///
/// Returns None as soon as the distance is known to exceed `max`, so the common
/// case (two unrelated words) costs a length check and one row of the matrix.
pub(crate) fn osa_distance_within(a: &str, b: &str, max: usize) -> Option<usize> {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (n, m) = (a.len(), b.len());
    if n.abs_diff(m) > max {
        return None;
    }
    if n == 0 {
        return (m <= max).then_some(m);
    }
    if m == 0 {
        return (n <= max).then_some(n);
    }
    let mut prev2: Vec<usize> = vec![0; m + 1];
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur: Vec<usize> = vec![0; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            // adjacent transposition
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(prev2[j - 2] + 1);
            }
            cur[j] = v;
            row_min = row_min.min(v);
        }
        // Every remaining path goes through this row; if all of it already
        // exceeds the budget the answer cannot come back under it.
        if row_min > max {
            return None;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    let d = prev[m];
    (d <= max).then_some(d)
}

/// How many edits to forgive for a query of this length.
///
/// Zero below four characters: at that length almost everything is within one
/// edit of something ("mart" -> "cart", "mars", "part"), and a fallback that
/// fires on short input would answer noise instead of nothing.
pub(crate) fn typo_budget(len: usize) -> usize {
    match len {
        0..=3 => 0,
        4..=6 => 1,
        _ => 2,
    }
}

/// Shortest token that still gets a trailing `*` in the cities MATCH.
///
/// Four, because that is where [`typo_budget`] already draws the same line and
/// for the same reason: below it, almost everything is close to something.
const CITY_PREFIX_MIN_LEN: usize = 4;

/// One FTS5 term for one word of a city query.
///
/// A prefix wildcard is what makes typeahead work ("san fran" → San Francisco),
/// but on a short token it stops discriminating. The cities FTS indexes
/// `alt_names`, which is full of transliterations and exonyms, so a three-letter
/// prefix reaches deep into names the user never sees, and the caller then sorts
/// by population, which guarantees the biggest city carrying such an alt name wins.
///
/// Examples from the tier-1 index:
///
/// | query | as `tok*` | as `"tok"` |
/// |-------|-----------|------------|
/// | `hot` | **Hohhot**, pop 2,350,000 (via the alt name "hoter"; neither `name` nor `ascii_name` contains "hot") | Ulanhot |
/// | `ely` | Zielona Góra | **Ely** |
/// | `rye` | Lleida | **Rye** |
///
/// "hot" is a realistic case: the caller's smart-fallback peels the
/// second-to-last token of "pinks hot dogs" as a city hint, so a prefix match
/// resolves Hohhot, downloads its tiles and heads the results "In Hohhot, 20".
///
/// Tokens of four characters or more keep the wildcard, so typeahead is untouched.
///
/// Every term is quoted, so no user text can form FTS5 syntax: not `AND`, `OR`,
/// `NOT` or `NEAR`, not a column filter, not a stray `-` or `.`. `word` holds
/// letters, digits and combining accents only (`city_query_words`), never a `"`,
/// so the quotes need no escaping. A prefix term is the quoted word with `*`.
///
/// A word ending in "s" may be a possessive typed without its apostrophe:
/// "Johns" for "John's", which unicode61 indexes as john + s. It also matches as
/// that pair.
fn city_match_term(word: &str) -> String {
    if word.chars().count() < CITY_PREFIX_MIN_LEN {
        // Exact term.
        return format!("\"{}\"", word);
    }
    let prefix = format!("\"{}\"*", word);
    match word.strip_suffix('s') {
        Some(stem) if !stem.is_empty() => format!("({} OR \"{} s\")", prefix, stem),
        _ => prefix,
    }
}

/// The words of a city query: letters, digits and combining accents only,
/// lower-cased.
///
/// Everything else becomes a space first. An apostrophe, a period, a comma or a
/// hyphen sits inside the names people type ("St. John's", "Coeur d'Alene",
/// "Winston-Salem", "Austin, TX"), and unicode61 indexes those names as separate
/// tokens (john + s, winston + salem). Dropped, the apostrophe would glue
/// "John's" into "johns", a token nothing indexed starts with; kept, the
/// period, comma and hyphen would make bare terms ("st.*", "austin,*",
/// "winston-salem*") that FTS5 rejects as a syntax error, and the whole town
/// search would come back empty.
///
/// A combining accent stays in its word: a decomposed "Zürich" is z u U+0308 r
/// i c h, and unicode61 folds the accent away inside the token, so as a space it
/// would split the word into "zu" + "rich" and find nothing. A word with no
/// letter or digit (a stray accent) is dropped: as a term it holds no token, and
/// an empty term matches no row.
fn city_query_words(query: &str) -> Vec<String> {
    query
        .chars()
        .map(|c| if c.is_alphanumeric() || is_combining_accent(c) { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .map(str::to_lowercase)
        .collect()
}

/// The Combining Diacritical Marks block, which holds every accent unicode61
/// keeps inside a token.
fn is_combining_accent(c: char) -> bool {
    ('\u{0300}'..='\u{036F}').contains(&c)
}

/// The MATCH expression for a city query, or `None` when it holds no word. The
/// terms are joined with an explicit `AND`: FTS5 does not take a bare phrase
/// next to a parenthesised group, which `city_match_term` can produce.
fn city_match_expr(query: &str) -> Option<String> {
    let words = city_query_words(query);
    if words.is_empty() {
        return None;
    }
    Some(words.iter().map(|w| city_match_term(w)).collect::<Vec<_>>().join(" AND "))
}

/// Dedup key for a result row: its display text plus its position.
///
/// Keying on `text` alone collapses every branch of a chain within one city to
/// a single row, because `text` is "{name}, {city}, {state}" and is therefore
/// identical for all of them. The Modesto tile, for one, holds 36 "Starbucks",
/// and a text-keyed search returns exactly one; widening the scope still
/// returns one per city. The street that would tell them apart is computed
/// and then thrown away with the row.
///
/// Address rows have the same exposure for the same reason: their `text` is
/// the street line alone, so "100 Main St" in two different towns collides.
///
/// Coordinates are what actually distinguish two rows, so they belong in the
/// key. Rounded to 4 decimal places (~11 m) so that the case the dedup exists
/// for (the same place reached through two sources, e.g. two overlapping
/// tiles, or a combined tile and the enriched `pois/` family) still
/// collapses, since both carry the same coordinates from the same upstream
/// data.
///
/// An address that names its town is keyed by the town instead, as the web
/// keys it: street line, city, state and postcode. OpenAddresses gathers one
/// address from several sources, each with its own point 5 to 50 m from the
/// others: Modesto's tile holds "1010 10th Street, Modesto, CA 95354" three
/// times, up to 25 m apart, and all three were shown. Without a town, state
/// or postcode the point stays in the key, so the same street line in two
/// towns is never one row.
/// `zst` decompressed into the file at `path`: streamed into a file beside it and
/// then moved in place, so that a reader never meets half a tile and the whole
/// tile is never in memory (six downloads run at once). Its size.
fn write_decompressed(zst: &[u8], path: &Path) -> Result<u64, MobileError> {
    let part = path.with_extension("sqlite.part");
    let written = (|| -> std::io::Result<u64> {
        let mut out = std::io::BufWriter::new(std::fs::File::create(&part)?);
        zstd::stream::copy_decode(zst, &mut out)?;
        out.into_inner().map_err(|e| e.into_error())?;
        Ok(std::fs::metadata(&part)?.len())
    })();
    match written {
        Ok(n) => {
            std::fs::rename(&part, path).map_err(|e| MobileError::StorageError(e.to_string()))?;
            Ok(n)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(MobileError::StorageError(format!("Decompression failed: {}", e)))
        }
    }
}

fn row_dedup_key(r: &GeocodingResult) -> String {
    let text = r.text.trim().to_lowercase();
    let said = |field: &Option<String>| field.as_deref().is_some_and(|v| !v.trim().is_empty());
    if r.result_type == "address" && (said(&r.city) || said(&r.state) || said(&r.postcode)) {
        let low = |field: &Option<String>| field.as_deref().unwrap_or_default().to_lowercase();
        return format!("{text}|{}|{}|{}", low(&r.city), low(&r.state), r.postcode.as_deref().unwrap_or_default());
    }
    format!("{text}|{:.4}|{:.4}", r.lat, r.lng)
}

/// "709" + "N La Brea Ave" -> "709 N La Brea Ave".
///
/// A blank street discards the number with it: a bare house number is not an
/// address line, and the build never emits one (its splitter only yields a
/// number when a street follows it).
fn join_street(housenumber: Option<String>, street: Option<String>) -> Option<String> {
    let st = street.filter(|s| !s.trim().is_empty())?;
    match housenumber.filter(|h| !h.trim().is_empty()) {
        Some(h) => Some(format!("{} {}", h.trim(), st.trim())),
        None => Some(st.trim().to_string()),
    }
}

/// Shared row builder for both POI schemas, so the two paths can't drift.
#[allow(clippy::too_many_arguments)]
fn build_poi_row(
    name: String,
    lat: f64,
    lng: f64,
    city: Option<String>,
    state: Option<String>,
    country: Option<String>,
    address: Option<String>,
    postcode: Option<String>,
) -> GeocodingResult {
    // Single-line `text` is "Name, City, State" for callers that render it
    // directly (see `GeocodingResult::text`).
    let locality = match (city.as_deref(), state.as_deref()) {
        (Some(c), Some(s)) if !c.is_empty() && !s.is_empty() => format!(", {}, {}", c, s),
        (Some(c), _) if !c.is_empty() => format!(", {}", c),
        _ => String::new(),
    };
    GeocodingResult {
        text: format!("{}{}", name, locality),
        lat,
        lng,
        result_type: "poi".to_string(),
        // Boost POIs above address matches with the same query.
        confidence: 1.5,
        name: Some(name),
        city: city.filter(|s| !s.is_empty()),
        state: state.filter(|s| !s.is_empty()),
        // Older tiles have no postcode column; those rows pass None.
        postcode: postcode.filter(|s| !s.is_empty()),
        country: country.filter(|s| !s.is_empty()),
        // None here means "not known from the tile"; forward()'s post-pass
        // then derives it from the cell's combined-tile addresses.
        address,
    }
}

/// Nearest address street line to (lat,lng), from a combined tile's `addresses`
/// table. Used to attach a street to POI rows that carry none of their own, so
/// the UI can show a POI's address + disambiguate same-named places. ~165 m cap
/// so a POI in a mapped area gets its building's street without grabbing a far
/// one in sparse areas (None then → the UI hides the line). Returns `text`.
fn nearest_address_text(conn: &Connection, lat: f64, lng: f64) -> Option<String> {
    let delta = 0.0015_f64; // ~165 m
    conn.query_row(
        "SELECT text FROM addresses \
         WHERE lat BETWEEN ?1 - ?3 AND ?1 + ?3 AND lng BETWEEN ?2 - ?3 AND ?2 + ?3 \
         ORDER BY ((lat - ?1) * (lat - ?1) + (lng - ?2) * (lng - ?2)) LIMIT 1",
        rusqlite::params![lat, lng, delta],
        |row| row.get::<_, String>(0),
    )
    .ok()
}

// Private implementation methods (not exported via UniFFI)
impl TileGeocoder {
    /// Materialise a parsed manifest into the in-memory shape (HashSets for
    /// O(1) membership) and make it the current one.
    fn install_manifest(&self, parsed: ManifestV3) {
        let tile_set: std::collections::HashSet<String> = parsed.tiles.into_iter().collect();
        let poi_set: std::collections::HashSet<String> = parsed.pois.into_iter().collect();
        let manifest = TileManifest {
            version: parsed.version,
            updated_at: parsed.updated_at,
            precision: parsed.precision,
            tiles: tile_set,
            pois: poi_set,
            pois_version: parsed.pois_version,
            tiles_version: parsed.tiles_version,
            addr_version: parsed.addr_version,
            cities_version: parsed.cities_version,
        };
        tracing::info!(
            "Loaded tile manifest: {} address tiles, {} poi tiles, precision={}",
            manifest.tiles.len(),
            manifest.pois.len(),
            manifest.precision
        );

        *self.manifest.lock().unwrap_or_else(|e| e.into_inner()) = Some(manifest);
    }

    /// Find tile ID for coordinates using geohash
    fn find_tile_for_coords(&self, lat: f64, lng: f64) -> Option<String> {
        let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
        let manifest = manifest.as_ref()?;

        Self::resolve_tile_id(manifest, lat, lng)
    }

    /// The manifest's tile id covering (lat,lng), at whatever precision it is
    /// held at. `None` when no tile covers the point.
    ///
    /// The manifest is variable-precision and all three cases are real:
    ///
    /// * base: the ordinary case.
    /// * base + 1: a dense cell the export subdivided. A precision-4 cell is
    ///   ~40x20 km and in a metro reached 746 MB raw, which no phone can
    ///   inflate; the pipeline re-exports any tile over 20 MB as its 32
    ///   children and deletes the parent, so the parent id is absent.
    /// * base - 1: a sparse region collapsed into its parent. 64.8% of tiles
    ///   are exactly the 77,824-byte empty schema, so merging a rural parent's
    ///   children removes 31 redundant copies of that floor (-72.3% raw,
    ///   32 objects to 1).
    ///
    /// Most specific first. The cases are mutually exclusive in practice, so
    /// the order only affects how many lookups a miss costs.
    fn resolve_tile_id(manifest: &TileManifest, lat: f64, lng: f64) -> Option<String> {
        let base = manifest.precision as i64;
        for p in [base, base + 1, base - 1] {
            if p < 1 {
                continue;
            }
            let id = encode_geohash(lat, lng, p as usize);
            if manifest.tiles.contains(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Tile IDs for `(lat, lng)` plus its 8 geohash neighbors that exist
    /// in the manifest. Used by the smart-fallback address-search path:
    /// a city centroid often sits far from the user's actual street, so
    /// loading just the centroid tile leaves "900 East 11th Street in
    /// Austin" undiscoverable when 11th Street happens to fall in the
    /// neighbor tile. Mirrors the web client's centroid+neighbors
    /// fallback for when the per-city addr+POI shard isn't available.
    fn find_tile_and_neighbors_for_coords(&self, lat: f64, lng: f64) -> Vec<String> {
        let manifest_guard = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
        let Some(manifest) = manifest_guard.as_ref() else {
            return Vec::new();
        };
        let precision = manifest.precision as usize;

        // Geohash interleaves lng then lat per pair of bits. For total
        // bits = 5*precision, lng gets ceil(5p/2) and lat gets floor(5p/2).
        // Cell sizes follow from that: lat_cell = 180/2^lat_bits,
        // lng_cell = 360/2^lng_bits.
        let total_bits = (precision as u32) * 5;
        let lng_bits = (total_bits + 1) / 2;
        let lat_bits = total_bits / 2;
        let lat_cell = 180.0_f64 / (1u64 << lat_bits) as f64;
        let lng_cell = 360.0_f64 / (1u64 << lng_bits) as f64;

        let mut out: Vec<String> = Vec::with_capacity(9);
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for dlat in [-1i32, 0, 1] {
            for dlng in [-1i32, 0, 1] {
                let n_lat = (lat + dlat as f64 * lat_cell).clamp(-90.0, 90.0);
                let raw_lng = lng + dlng as f64 * lng_cell;
                let n_lng = if raw_lng > 180.0 {
                    raw_lng - 360.0
                } else if raw_lng < -180.0 {
                    raw_lng + 360.0
                } else {
                    raw_lng
                };
                // Same variable-precision lookup as the centre tile, so a
                // neighbour that was split (no entry at base precision, 32
                // children instead) or collapsed (held by its parent) still
                // resolves. Trying base and base+1 only would silently drop
                // a collapsed neighbour from the fan-out.
                if let Some(id) = Self::resolve_tile_id(manifest, n_lat, n_lng) {
                    if seen.insert(id.clone()) {
                        out.push(id);
                    }
                }
            }
        }
        out
    }

    /// Ensure a tile is loaded, downloading if necessary.
    ///
    /// The on-disk copy is valid only while its `tile_<id>.meta` sidecar,
    /// written at download time, still matches the manifest's `updated_at`;
    /// anything else is stale and re-downloaded. Coarse (a pipeline rerun
    /// bumps that timestamp, so even unchanged tiles are refetched), but it
    /// keeps the manifest slim (no per-tile fingerprint over the wire).
    /// The search of `forward_near` and `forward_near_in` (`scope`: the cells).
    fn search_tiles(
        &self,
        query: &str,
        limit: u32,
        focus: Option<(f64, f64)>,
        scope: Option<&[String]>,
    ) -> Vec<GeocodingResult> {
        // Prewarm: pulls in any tile_*.sqlite under storage_path that isn't
        // already loaded. Idempotent and free after the first call.
        self.load_all_cached_tiles();

        // Per-search diagnostics for the "the city resolved but nothing was
        // found in it" failure: how many tiles were actually searchable is the
        // state nobody can reconstruct afterwards. The query text is
        // deliberately NOT logged: it is user content. See the no-match log
        // at the end of this function for why the level matters.
        tracing::debug!(
            addr_tiles = self.loaded_tiles.lock().map(|m| m.len()).unwrap_or(0),
            poi_tiles = self.loaded_pois.lock().map(|m| m.len()).unwrap_or(0),
            tokens = query.split_whitespace().count(),
            "forward_near: searching"
        );

        // Tile precision (usually 4), used to map a POI back to its cell when
        // attaching a street address below.
        let precision = self
            .manifest
            .lock()
            .ok()
            .and_then(|m| m.as_ref().map(|mm| mm.precision))
            .unwrap_or(4);

        let words = crate::tile_search::words(query);
        if words.tokens.is_empty() {
            return Vec::new();
        }
        let in_scope = |tile_id: &str| {
            scope.is_none_or(|cells| cells.iter().any(|c| !c.is_empty() && (tile_id.starts_with(c.as_str()) || c.starts_with(tile_id))))
        };

        // Bump LRU recency on every tile we're about to search, which keeps
        // tiles the user is actively querying out of the eviction
        // path. Done outside the inner lock to avoid contention.
        let new_tick = self.next_lru_tick();
        // The enriched pois/ family takes precedence over a combined tile's own
        // pois for the same cell (it is the deduped superset).
        let mut pois = self.loaded_pois.lock().unwrap_or_else(|e| e.into_inner());
        for (id, entry) in pois.iter_mut() {
            if in_scope(id) {
                entry.1 = new_tick;
            }
        }
        let pois_keys: std::collections::HashSet<String> = pois.keys().cloned().collect();
        let mut tiles = self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner());
        for (id, entry) in tiles.iter_mut() {
            if in_scope(id) {
                entry.1 = new_tick;
            }
        }

        let order = order_by_distance(focus);
        let search = |more_addresses: &[Vec<String>], more_places: &[Vec<String>]| -> Vec<GeocodingResult> {
            let mut results = Vec::new();
            // Dedup key is the trimmed lowercased text plus the locality or
            // coordinates (see `row_dedup_key`).
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for (tile_id, (conn, _)) in tiles.iter().filter(|(id, _)| in_scope(id)) {
                let postcode = words.postcode.as_deref();
                search_addresses(conn, &words.tokens, more_addresses, postcode, &order, limit, &mut results, &mut seen);
                if !pois_keys.contains(tile_id) {
                    search_places(conn, &words.tokens, more_places, postcode, focus, limit, &mut results, &mut seen);
                }
            }
            for (_, (conn, _)) in pois.iter().filter(|(id, _)| in_scope(id)) {
                search_places(conn, &words.tokens, more_places, words.postcode.as_deref(), focus, limit, &mut results, &mut seen);
            }
            if let Some(postcode) = &words.postcode {
                results.retain(|r| r.postcode.as_deref() == Some(postcode.as_str()));
            }
            results
        };
        let mut results = search(&[], &[]);

        // Nothing matched: each word as what it may also be (`corrections`), a
        // typo of a street type, compass point or ordinal ("stret", "forth"),
        // or, where the indexes hold nothing like it, the nearest words they do
        // hold ("colefax" Colfax, "pensylvania").
        if results.is_empty() {
            let address_tiles: Vec<&Connection> = tiles.iter().filter(|(id, _)| in_scope(id)).map(|(_, (c, _))| c).collect();
            let place_tiles: Vec<&Connection> = pois
                .iter()
                .filter(|(id, _)| in_scope(id))
                .chain(tiles.iter().filter(|(id, _)| in_scope(id) && !pois_keys.contains(*id)))
                .map(|(_, (c, _))| c)
                .collect();
            let addresses = crate::tile_search::correction_groups(&address_tiles, "addresses_fts", &words.tokens);
            let places = crate::tile_search::correction_groups(&place_tiles, "pois_fts", &words.tokens);
            // The likeliest reading of each word first ("cosco" as Costco, not
            // also as Coco and Cosmo), then all of them.
            if addresses.iter().chain(&places).any(|g| !g.is_empty()) {
                use crate::tile_search::alternatives;
                results = search(&alternatives(&addresses, true), &alternatives(&places, true));
                if results.is_empty() {
                    results = search(&alternatives(&addresses, false), &alternatives(&places, false));
                }
            }
        }

        // A POI row that brought no street of its own gets one from the
        // combined tile covering its cell, so the UI can show an address per
        // POI and disambiguate same-named places. Falls back to precision+1
        // for the dense cells that ship at higher precision.
        for r in results.iter_mut() {
            if r.result_type == "poi" && r.address.is_none() {
                let conn = tiles.get(&encode_geohash(r.lat, r.lng, precision as usize)).or_else(|| {
                    tiles.get(&encode_geohash(r.lat, r.lng, (precision + 1) as usize))
                });
                if let Some((c, _)) = conn {
                    r.address = nearest_address_text(c, r.lat, r.lng);
                }
            }
        }

        // A name a typo away, as a whole ("starbcks"): only when nothing else
        // matched, so a real match is never displaced.
        if results.is_empty() {
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for (_, (conn, _)) in pois.iter().filter(|(id, _)| in_scope(id)) {
                fuzzy_pois_in_tile(conn, query, limit, &mut results, &mut seen, focus);
            }
            if results.is_empty() {
                for (_, (conn, _)) in tiles.iter().filter(|(id, _)| in_scope(id)) {
                    fuzzy_pois_in_tile(conn, query, limit, &mut results, &mut seen, focus);
                }
            }
        }

        // An address that starts with the house number typed first comes before
        // places (which otherwise rank above addresses), so "1 market st" heads
        // with 1 Market Street rather than a place whose name holds the words.
        if let Some(number) = words.tokens.first().filter(|t| t.kind == crate::tile_search::Kind::Number) {
            let head = format!("{} ", number.text);
            for r in results.iter_mut() {
                if r.result_type == "address" && r.text.starts_with(&head) {
                    r.confidence = 1.6;
                }
            }
        }
        // No house number, and words that name a street: the street. Rows on it
        // come first, places and addresses alike, so "champs elysees" heads with
        // the avenue's, not a clinic named after it nearer the town's centre.
        if !words.tokens.iter().any(|t| t.kind == crate::tile_search::Kind::Number) {
            for r in results.iter_mut() {
                let street = if r.result_type == "address" { Some(r.text.as_str()) } else { r.address.as_deref() };
                if street.is_some_and(|s| crate::tile_search::names_street(s, &words.tokens)) {
                    r.confidence = r.confidence.max(1.55);
                }
            }
        }
        let distance = |r: &GeocodingResult| -> f64 {
            focus.map_or(0.0, |(lat, lng)| {
                let k = lat.to_radians().cos().abs().max(0.01);
                (r.lat - lat).powi(2) + ((r.lng - lng) * k).powi(2)
            })
        };
        results.sort_by(|a, b| {
            b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal)
                .then(distance(a).partial_cmp(&distance(b)).unwrap_or(std::cmp::Ordering::Equal))
        });
        results.truncate(limit as usize);

        // A search that found nothing logs at INFO and a productive one
        // does not (`release_max_level_info` compiles `debug!` out of the
        // shipped builds, and this runs per keystroke). The query text is
        // user content and is left out. Counted through the guards held
        // above: re-locking `loaded_tiles` here would deadlock, since a
        // `std::sync::Mutex` is not reentrant (pinned by
        // `a_search_that_matches_nothing_returns_instead_of_deadlocking`).
        if results.is_empty() {
            tracing::info!(
                addr_tiles = tiles.len(),
                poi_tiles = pois.len(),
                tokens = query.split_whitespace().count(),
                "forward_near: no matches"
            );
        }
        results
    }

    /// Run `f` holding the gate for `key`, so that no two threads load the same
    /// tile, or read the same directory, at once. The gate goes once nobody holds
    /// it or waits for it.
    fn with_gate<T>(&self, key: &str, f: impl FnOnce() -> T) -> T {
        let gate = self.gates.lock().unwrap_or_else(|e| e.into_inner()).entry(key.to_string()).or_default().clone();
        let out = {
            let _held = gate.lock().unwrap_or_else(|e| e.into_inner());
            f()
        };
        let mut gates = self.gates.lock().unwrap_or_else(|e| e.into_inner());
        // The map's and this one: nobody else holds it or waits for it.
        if Arc::strong_count(&gate) == 2 {
            gates.remove(key);
        }
        out
    }

    fn ensure_tile_loaded(&self, tile_id: &str, rt: &tokio::runtime::Runtime) -> Result<(), MobileError> {
        self.ensure_tile_within(tile_id, rt, None)
    }

    /// `ensure_tile_loaded`, downloading no part larger than `cap` bytes: the
    /// address part then fails (`is_over_cap`), and the POI part is left.
    fn ensure_tile_within(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) -> Result<(), MobileError> {
        self.ensure_address_tile_loaded(tile_id, rt, cap)?;
        // The address tile is resident, but its enriched POI tile may not be:
        // e.g. the address tile came from a cache written before the pois/
        // family existed. Ensure the POI tile before returning, or the enriched
        // POIs never load.
        self.ensure_pois_best_effort(tile_id, rt, cap);
        Ok(())
    }

    /// The address tile alone, loaded (ensure_tile_loaded without its POI tile),
    /// downloading no more than `cap` bytes.
    fn ensure_address_tile_loaded(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) -> Result<(), MobileError> {
        // Open already: now the most recently used, or the next tile opened could close it before the
        // caller's search (San Francisco's 9q8zn, asked for again by "311 union street").
        if self.touch_tile(tile_id) {
            return Ok(());
        }
        self.with_gate(&format!("tile:{tile_id}"), || self.load_tile(tile_id, rt, cap))
    }

    /// The address tile `tile_id`, loaded: from disk when the copy there is
    /// current, else downloaded first (no more than `cap` bytes). Under the
    /// tile's gate (ensure_tile_loaded).
    fn load_tile(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) -> Result<(), MobileError> {
        // Loaded while this caller waited for the gate.
        if self.touch_tile(tile_id) {
            return Ok(());
        }
        let storage_dir = Path::new(&self.storage_path);
        let tile_path = storage_dir.join(format!("tile_{}.sqlite", tile_id));
        let meta_path = storage_dir.join(format!("tile_{}.meta", tile_id));

        if tile_path.exists() {
            let expected = {
                let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
                manifest.as_ref().map(|m| m.updated_at.clone())
            };
            let cached_version = std::fs::read_to_string(&meta_path)
                .ok()
                .map(|s| s.trim().to_string());
            match (&expected, &cached_version) {
                (Some(exp), Some(c)) if !exp.is_empty() && exp == c => {
                    return self.load_tile_from_disk(tile_id, tile_path.to_str().unwrap_or_default());
                }
                _ => {
                    tracing::debug!(
                        "Tile {} cache invalid (manifest.updated_at={:?}, cached.updated_at={:?}), re-downloading",
                        tile_id, expected, cached_version
                    );
                    let _ = std::fs::remove_file(&tile_path);
                    let _ = std::fs::remove_file(&meta_path);
                }
            }
        }

        self.download_tile_within(tile_id, rt, cap)?;
        self.load_tile_from_disk(tile_id, tile_path.to_str().unwrap_or_default())
    }

    /// The compact files' manifest: kept for COMPACT_MANIFEST_TTL, asked again
    /// after that, and not again for COMPACT_MANIFEST_RETRY when it could not be
    /// had. None while the compact files are off.
    fn compact_manifest(&self, rt: &tokio::runtime::Runtime) -> Option<Arc<crate::compact::Manifest>> {
        if let Some(kept) = self.kept_compact_manifest() {
            return kept;
        }
        // Asked for once, however many tiles are loading at the time.
        self.with_gate("compact-manifest", || {
            if let Some(kept) = self.kept_compact_manifest() {
                return kept;
            }
            let url = format!("{}/{}", self.base_url, COMPACT_MANIFEST);
            let fetched = rt.block_on(async {
                let resp = self.client.get(&url).send().await.map_err(crate::error_text::net)?;
                let resp = resp.error_for_status().map_err(crate::error_text::net)?;
                resp.json::<crate::compact::Manifest>().await.map_err(crate::error_text::net)
            });
            let mut st = self.compact.lock().unwrap_or_else(|e| e.into_inner());
            st.checked = Some(std::time::Instant::now());
            match fetched {
                Ok(m) => {
                    tracing::info!("Compact files: manifest read ({})",
                        m.families.iter().map(|(k, f)| format!("{k} {}", f.version)).collect::<Vec<_>>().join(", "));
                    st.manifest = Some(Arc::new(m))
                }
                // A manifest read before stays in use: its packs are still there.
                Err(e) => tracing::debug!("Compact manifest not read: {}", e),
            }
            st.manifest.clone()
        })
    }

    /// The compact manifest when it is not to be asked for now: Some(None) while
    /// the compact files are off, Some(what is kept) inside COMPACT_MANIFEST_TTL or,
    /// after a failure, COMPACT_MANIFEST_RETRY. None when it is due.
    fn kept_compact_manifest(&self) -> Option<Option<Arc<crate::compact::Manifest>>> {
        let st = self.compact.lock().unwrap_or_else(|e| e.into_inner());
        if !st.enabled {
            return Some(None);
        }
        let checked = st.checked?;
        let wait = if st.manifest.is_some() { COMPACT_MANIFEST_TTL } else { COMPACT_MANIFEST_RETRY };
        (checked.elapsed() < wait).then(|| st.manifest.clone())
    }

    /// The tile manifest's cells, sorted (how the name index numbers them), with its tiles_version.
    fn names_cells(&self) -> Option<(String, Arc<Vec<String>>)> {
        let (version, tiles) = {
            let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            let m = manifest.as_ref()?;
            {
                let st = self.names.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((v, cells)) = &st.cells {
                    if *v == m.tiles_version {
                        return Some((v.clone(), cells.clone()));
                    }
                }
            }
            (m.tiles_version.clone(), m.tiles.iter().cloned().collect::<Vec<String>>())
        };
        let mut sorted = tiles;
        sorted.sort_unstable();
        let cells = Arc::new(sorted);
        self.names.lock().unwrap_or_else(|e| e.into_inner()).cells = Some((version.clone(), cells.clone()));
        Some((version, cells))
    }

    /// The name index's manifest: kept for COMPACT_MANIFEST_TTL, asked again after that, and not
    /// again for COMPACT_MANIFEST_RETRY when it could not be had.
    fn names_manifest(&self, rt: &tokio::runtime::Runtime) -> Option<Arc<NamesManifest>> {
        let kept = || -> Option<Option<Arc<NamesManifest>>> {
            let st = self.names.lock().unwrap_or_else(|e| e.into_inner());
            let checked = st.checked?;
            let wait = if st.manifest.is_some() { COMPACT_MANIFEST_TTL } else { COMPACT_MANIFEST_RETRY };
            (checked.elapsed() < wait).then(|| st.manifest.clone())
        };
        if let Some(k) = kept() {
            return k;
        }
        self.with_gate("names-manifest", || {
            if let Some(k) = kept() {
                return k;
            }
            let url = format!("{}/{}", self.base_url, crate::name_index::MANIFEST);
            let fetched = rt.block_on(async {
                let resp = self.client.get(&url).send().await.map_err(crate::error_text::net)?;
                let resp = resp.error_for_status().map_err(crate::error_text::net)?;
                resp.json::<NamesManifest>().await.map_err(crate::error_text::net)
            });
            let mut st = self.names.lock().unwrap_or_else(|e| e.into_inner());
            st.checked = Some(std::time::Instant::now());
            match fetched {
                Ok(m) => {
                    if st.manifest.as_ref().is_some_and(|old| old.version != m.version) {
                        st.headers.clear();
                    }
                    st.manifest = Some(Arc::new(m));
                }
                // A manifest read before stays in use: its packs are never overwritten.
                Err(e) => tracing::debug!("Name index manifest not read: {}", e),
            }
            st.manifest.clone()
        })
    }

    /// `ensure_tiles_loaded_by_ids` with an optional cap a part: ids the manifest
    /// doesn't hold are soft misses, and an id given twice is loaded once.
    fn tiles_by_ids(&self, tile_ids: Vec<String>, cap: Option<u64>) -> Result<u32, MobileError> {
        if !self.has_manifest() {
            return Err(MobileError::StorageError(
                "Tile manifest not loaded".to_string(),
            ));
        }
        let known: Vec<String> = {
            let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            let Some(manifest) = manifest.as_ref() else {
                return Ok(0);
            };
            let mut seen = std::collections::HashSet::new();
            tile_ids.into_iter().filter(|id| manifest.tiles.contains(id) && seen.insert(id.clone())).collect()
        };
        Ok(self.load_tiles(&known, crate::location::get_shared_runtime(), cap))
    }

    /// A pack's header and directory (8 KB), read once a version.
    fn names_header(&self, rt: &tokio::runtime::Runtime, manifest: &NamesManifest, base: &str, pack: u32) -> Result<Arc<Vec<u8>>, String> {
        let key = (manifest.version.clone(), pack);
        let kept = || self.names.lock().unwrap_or_else(|e| e.into_inner()).headers.get(&key).cloned();
        if let Some(h) = kept() {
            return Ok(h);
        }
        self.with_gate(&format!("names:{}:{pack}", manifest.version), || {
            if let Some(h) = kept() {
                return Ok(h);
            }
            let url = format!("{base}{pack:02x}.bin");
            let header = rt.block_on(crate::compact::fetch_range(&self.client, &url, 0, crate::name_index::HEADER_BYTES as u64 - 1))?;
            crate::name_index::slot_range(&header, 0)?;
            let header = Arc::new(header);
            self.names.lock().unwrap_or_else(|e| e.into_inner()).headers.insert(key.clone(), header.clone());
            Ok(header)
        })
    }

    /// A compact cell of `family` ("areas" or "places") for `cell_id`, when the
    /// compact files are on, were built from `source_version` (the version of the
    /// published files the app has), hold the cell, and it is no larger than
    /// `cap`. Missing otherwise and on any failure: the caller downloads the file
    /// itself, unless the cell was too large.
    fn compact_cell(
        &self,
        family: &str,
        kind: u8,
        cell_id: &str,
        source_version: &str,
        rt: &tokio::runtime::Runtime,
        cap: Option<u64>,
    ) -> CompactCell {
        if cell_id.len() < 4 || !cell_id.is_char_boundary(3) || source_version.is_empty() {
            return CompactCell::Missing;
        }
        let Some(manifest) = self.compact_manifest(rt) else {
            return CompactCell::Missing;
        };
        let Some(fam) = manifest.families.get(family) else {
            return CompactCell::Missing;
        };
        if fam.source_version != source_version {
            tracing::debug!("Compact {} built from {:?}, the app has {:?}", family, fam.source_version, source_version);
            return CompactCell::Missing;
        }
        let region_id = &cell_id[..3];
        let Some(region) = fam.regions.get(region_id) else {
            return CompactCell::Missing;
        };
        let url = versioned(format!("{}/{}{}.bin", self.base_url, fam.path, region_id), &fam.version);
        let key = (family.to_string(), region_id.to_string());
        // Tiles loaded side by side are mostly in one region: its directory is read once.
        let entries = self.with_gate(&format!("dir:{family}:{region_id}"), || {
            let cached = {
                let st = self.compact.lock().unwrap_or_else(|e| e.into_inner());
                st.directories.get(&key).filter(|(sha, _)| sha == &region.sha256).map(|(_, e)| e.clone())
            };
            match cached {
                Some(e) => Some(e),
                None => match rt.block_on(crate::compact::fetch_directory(&self.client, &url, region)) {
                    Ok(e) => {
                        let e = Arc::new(e);
                        let mut st = self.compact.lock().unwrap_or_else(|e| e.into_inner());
                        st.directories.insert(key, (region.sha256.clone(), e.clone()));
                        Some(e)
                    }
                    Err(e) => {
                        tracing::warn!("A region's compact {} not read: {}", family, e);
                        None
                    }
                },
            }
        });
        let Some(entry) = entries.as_ref().and_then(|entries| entries.iter().find(|e| e.cell == cell_id)) else {
            return CompactCell::Missing;
        };
        if cap.is_some_and(|cap| u64::from(entry.length) > cap) {
            return CompactCell::TooLarge(entry.length);
        }
        match rt.block_on(crate::compact::fetch_cell(&self.client, &url, entry)) {
            Ok(payload) if payload.get(5) == Some(&kind) => CompactCell::Fetched(payload, entry.length),
            Ok(payload) => {
                tracing::warn!("A compact cell of the {} is of kind {:?}", family, payload.get(5));
                CompactCell::Missing
            }
            Err(e) => {
                tracing::warn!("A compact cell of the {} not read: {}", family, e);
                CompactCell::Missing
            }
        }
    }

    /// Download a tile from CDN
    #[cfg(test)]
    fn download_tile(&self, tile_id: &str, rt: &tokio::runtime::Runtime) -> Result<(), MobileError> {
        self.download_tile_within(tile_id, rt, None)
    }

    /// `download_tile`, of no more than `cap` bytes.
    fn download_tile_within(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) -> Result<(), MobileError> {
        // The URL, and the `updated_at` it belongs to, before any async
        // operations to avoid holding the lock across an await.
        let (url, manifest_version, tiles_version) = {
            let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            let manifest = manifest.as_ref().ok_or_else(|| {
                MobileError::StorageError("Tile manifest not loaded".to_string())
            })?;

            if !manifest.tiles.contains(tile_id) {
                return Err(MobileError::StorageError("a tile the manifest does not hold".to_string()));
            }

            // Tile URL is always `<base>/tiles/<tile_id>.sqlite.zst`;
            // no per-tile filename map needed.
            let version = if manifest.tiles_version.is_empty() {
                &manifest.updated_at
            } else {
                &manifest.tiles_version
            };
            (
                versioned(format!("{}/tiles/{}.sqlite.zst", self.base_url, tile_id), version),
                manifest.updated_at.clone(),
                manifest.tiles_version.clone(),
            )
        }; // Lock is released here

        tracing::debug!("Downloading tile {} from {}", tile_id, url);

        let storage_dir = Path::new(&self.storage_path);
        if !storage_dir.exists() {
            std::fs::create_dir_all(storage_dir)
                .map_err(|e| MobileError::StorageError(e.to_string()))?;
        }

        // The same file built from its compact cell: an eighth of the bytes.
        let compact = self.compact_cell("areas", crate::compact::KIND_AREA, tile_id, &tiles_version, rt, cap);
        if let CompactCell::TooLarge(n) = compact {
            return Err(over_cap("an address tile's compact cell", n.into(), cap));
        }
        if let CompactCell::Fetched(cell, fetched) = compact {
            let tile_path = storage_dir.join(format!("tile_{}.sqlite", tile_id));
            let started = std::time::Instant::now();
            match crate::compact::write_db(&tile_path, &cell) {
                Ok((addresses, places)) => {
                    let meta_path = storage_dir.join(format!("tile_{}.meta", tile_id));
                    if let Err(e) = std::fs::write(&meta_path, &manifest_version) {
                        tracing::debug!("Failed to write meta sidecar for tile {}: {}", tile_id, e);
                    }
                    // While the compact files are being tried: what a cell costs here.
                    tracing::debug!("Tile {} from its compact cell: {} bytes fetched, {} addresses and {} places written in {} ms",
                        tile_id, fetched, addresses, places, started.elapsed().as_millis());
                    return Ok(());
                }
                Err(e) => tracing::warn!("An address tile not written from its compact cell: {}", e),
            }
        }

        let client = &self.client;
        let mut last_err = None;
        let bytes = rt.block_on(async {
            for attempt in 1..=3 {
                match client.get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        match body_within(resp, cap).await {
                            Body::Read(b) => return Ok(b),
                            Body::TooLarge(n) => return Err(over_cap("an address tile", n, cap)),
                            Body::Failed(e) => {
                                tracing::debug!(
                                    "Tile {} attempt {}/3: body read failed: {}",
                                    tile_id, attempt, e
                                );
                                last_err = Some(e);
                            }
                        }
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        tracing::debug!(
                            "Tile {} attempt {}/3: HTTP {}",
                            tile_id, attempt, status
                        );
                        last_err = Some(format!("HTTP {}", status));
                    }
                    Err(e) => {
                        let e = crate::error_text::net(e);
                        tracing::debug!(
                            "Tile {} attempt {}/3: request failed: {}",
                            tile_id, attempt, e
                        );
                        last_err = Some(e);
                    }
                }
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64)).await;
                }
            }
            Err(MobileError::NetworkError(
                last_err.unwrap_or_else(|| "unknown error".to_string()),
            ))
        })?;

        let tile_path = storage_dir.join(format!("tile_{}.sqlite", tile_id));
        let decompressed = write_decompressed(bytes.as_ref(), &tile_path)?;

        // Cache-validation sidecar: holds the manifest's `updated_at`
        // value at the time of download. `ensure_tile_loaded` and the
        // prewarm path compare it to the current manifest's value;
        // a mismatch flags the tile as stale and forces a re-download.
        let meta_path = storage_dir.join(format!("tile_{}.meta", tile_id));
        if let Err(e) = std::fs::write(&meta_path, &manifest_version) {
            tracing::debug!("Failed to write meta sidecar for tile {}: {}", tile_id, e);
        }

        tracing::debug!(
            "Downloaded tile {} ({} bytes compressed, {} bytes decompressed)",
            tile_id,
            bytes.len(),
            decompressed
        );

        Ok(())
    }

    /// Tiles loaded at once by `load_tiles`. On a slow phone over Wi-Fi, four
    /// areas of nine tiles from compact cells took 3.0 to 3.4 s with six, 3.7
    /// to 3.9 s with four: much of a cell's time is now its request. A cell
    /// being written holds its payload, about 8 MB at the largest.
    const LOAD_WORKERS: usize = 6;

    /// Load `tile_ids` and their POI tiles, up to [`Self::LOAD_WORKERS`] at a
    /// time: each address tile, then each POI tile, a job of its own, so that a
    /// worker done with a small cell takes the next one, whichever it is. How many
    /// address tiles loaded. With `cap`, no part larger than that is downloaded
    /// (an address part over it is not loaded, and not counted).
    fn load_tiles(&self, tile_ids: &[String], rt: &tokio::runtime::Runtime, cap: Option<u64>) -> u32 {
        use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
        let with_pois: Vec<&String> = {
            let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            manifest.as_ref().map(|m| tile_ids.iter().filter(|id| m.pois.contains(*id)).collect()).unwrap_or_default()
        };
        let jobs: Vec<(&String, bool)> =
            tile_ids.iter().map(|id| (id, false)).chain(with_pois.into_iter().map(|id| (id, true))).collect();
        let run = |&(tile_id, pois): &(&String, bool)| -> bool {
            if pois {
                if let Err(e) = self.ensure_pois_tile_within(tile_id, rt, cap) {
                    tracing::warn!("POI tile load failed: {}", e);
                }
                return false;
            }
            match self.ensure_address_tile_loaded(tile_id, rt, cap) {
                Ok(()) => true,
                Err(e) if is_over_cap(&e) => {
                    tracing::debug!("Tile {} left: {}", tile_id, e);
                    false
                }
                Err(e) => {
                    tracing::warn!("Skipping an address tile: {}", e);
                    false
                }
            }
        };
        let workers = jobs.len().min(Self::LOAD_WORKERS);
        if workers <= 1 {
            return jobs.iter().filter(|job| run(job)).count() as u32;
        }
        let next = AtomicUsize::new(0);
        let loaded = AtomicU32::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while let Some(job) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if run(job) {
                            loaded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        loaded.into_inner()
    }

    /// Load the place files of `ids` in their order, [`Self::LOAD_WORKERS`] at a
    /// time (four when only `total` limits them), no part over `part_cap` and no
    /// more than `total` downloaded in all. Each load reserves what it may
    /// download before it starts and gives back what it did not use, so the
    /// loads in flight never add up past `total`; a part too large for its share
    /// is tried again at the end, alone, with what is left (not with `part_cap`,
    /// which a part never passes). The bytes downloaded.
    fn load_places_within(&self, ids: &[String], part_cap: Option<u64>, total: Option<u64>, rt: &tokio::runtime::Runtime) -> u64 {
        use std::sync::atomic::{AtomicUsize, Ordering};
        if ids.is_empty() {
            return 0;
        }
        // A share: the part cap, else a quarter of the total, so that four loads run at once.
        let share = match (part_cap, total) {
            (Some(p), Some(t)) => p.min(t),
            (Some(p), None) => p,
            (None, Some(t)) => (t / 4).max(1),
            (None, None) => u64::MAX,
        };
        let workers = match (part_cap, total) {
            (None, Some(_)) => 4,
            _ => Self::LOAD_WORKERS,
        }
        .min(ids.len());
        // What the loads done have downloaded plus what the loads in flight may.
        let committed = Mutex::new(0u64);
        let spent = Mutex::new(0u64);
        let left_over: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        let next = AtomicUsize::new(0);
        let run = |i: usize| {
            let allow = {
                let mut c = committed.lock().unwrap_or_else(|e| e.into_inner());
                let a = total.map_or(share, |t| share.min(t.saturating_sub(*c)));
                *c += if total.is_some() { a } else { 0 };
                a
            };
            if allow == 0 {
                left_over.lock().unwrap_or_else(|e| e.into_inner()).push(i);
                return;
            }
            let cap = (allow != u64::MAX).then_some(allow);
            let got = self.ensure_pois_tile_within(&ids[i], rt, cap);
            if total.is_some() {
                let used = *got.as_ref().unwrap_or(&0);
                *committed.lock().unwrap_or_else(|e| e.into_inner()) -= allow - used.min(allow);
            }
            match got {
                Ok(used) => *spent.lock().unwrap_or_else(|e| e.into_inner()) += used,
                Err(e) if is_over_cap(&e) => {
                    tracing::debug!("place file {} left for now: {}", ids[i], e);
                    left_over.lock().unwrap_or_else(|e| e.into_inner()).push(i);
                }
                Err(e) => tracing::warn!("a place file not loaded: {}", e),
            }
        };
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= ids.len() {
                        break;
                    }
                    run(i);
                });
            }
        });
        let mut spent = spent.into_inner().unwrap_or_else(|e| e.into_inner());
        // Only a total leaves anything worth trying again: a part over `part_cap` stays over it.
        let (Some(t), None) = (total, part_cap) else { return spent };
        let mut again = left_over.into_inner().unwrap_or_else(|e| e.into_inner());
        again.sort_unstable();
        for i in again {
            let left = t.saturating_sub(spent);
            if left == 0 {
                break;
            }
            match self.ensure_pois_tile_within(&ids[i], rt, Some(left)) {
                Ok(used) => spent += used,
                Err(e) => tracing::debug!("place file {} left: {}", ids[i], e),
            }
        }
        spent
    }

    /// Soft cap on tile DB handles kept in memory. Each ~3 MB
    /// decompressed; a long cross-city session can otherwise grow
    /// unbounded. 30 covers ~90 MB worst case which both phones and
    /// browser workers can handle without GC pressure.
    const MAX_LOADED_TILES: usize = 30;

    /// Bump and return the next LRU tick.
    fn next_lru_tick(&self) -> u64 {
        let mut t = self.tile_lru_tick.lock().unwrap_or_else(|e| e.into_inner());
        *t = t.wrapping_add(1);
        *t
    }

    /// Evict tile DBs with the smallest last-used tick until the map
    /// is under [`Self::MAX_LOADED_TILES`]. Must be called with no
    /// outer lock on `loaded_tiles` held.
    fn evict_excess_tiles(&self) {
        evict_oldest(&mut self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Mark the open address tile `tile_id` as just used, so the next eviction
    /// closes another; false when it is not open.
    fn touch_tile(&self, tile_id: &str) -> bool {
        let tick = self.next_lru_tick();
        match self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner()).get_mut(tile_id) {
            Some(entry) => {
                entry.1 = tick;
                true
            }
            None => false,
        }
    }

    /// [`Self::touch_tile`] for a POI tile.
    fn touch_pois(&self, tile_id: &str) -> bool {
        let tick = self.next_lru_tick();
        match self.loaded_pois.lock().unwrap_or_else(|e| e.into_inner()).get_mut(tile_id) {
            Some(entry) => {
                entry.1 = tick;
                true
            }
            None => false,
        }
    }

    /// Load a tile from disk into memory.
    fn load_tile_from_disk(&self, tile_id: &str, path: &str) -> Result<(), MobileError> {
        let conn = open_indexed(path, "addresses_fts")?;

        let tick = self.next_lru_tick();
        self.loaded_tiles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tile_id.to_string(), (conn, tick));
        // Drop the outer lock before evict (it locks too).
        self.evict_excess_tiles();

        tracing::debug!("Loaded tile {} from disk", tile_id);
        Ok(())
    }

    /// Shared download core: GET (3× retry) → zstd-decompress → write the
    /// sqlite file + a `.meta` sidecar holding `version` for cache validation.
    /// No more than `cap` bytes.
    #[allow(clippy::too_many_arguments)]
    fn fetch_decompress_to(
        &self,
        url: &str,
        sqlite_path: &Path,
        meta_path: &Path,
        version: &str,
        label: &str,
        rt: &tokio::runtime::Runtime,
        cap: Option<u64>,
    ) -> Result<u64, MobileError> {
        let storage_dir = Path::new(&self.storage_path);
        if !storage_dir.exists() {
            std::fs::create_dir_all(storage_dir)
                .map_err(|e| MobileError::StorageError(e.to_string()))?;
        }
        let client = &self.client;
        let mut last_err = None;
        let bytes = rt.block_on(async {
            for attempt in 1..=3 {
                match client.get(url).send().await {
                    Ok(resp) if resp.status().is_success() => match body_within(resp, cap).await {
                        Body::Read(b) => return Ok(b),
                        Body::TooLarge(n) => return Err(over_cap("a place file", n, cap)),
                        Body::Failed(e) => last_err = Some(e),
                    },
                    Ok(resp) => last_err = Some(format!("HTTP {}", resp.status())),
                    Err(e) => last_err = Some(crate::error_text::net(e)),
                }
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64)).await;
                }
            }
            Err(MobileError::NetworkError(
                last_err.unwrap_or_else(|| "unknown error".to_string()),
            ))
        })?;
        let decompressed = write_decompressed(bytes.as_ref(), sqlite_path)?;
        if let Err(e) = std::fs::write(meta_path, version) {
            tracing::debug!("Failed to write meta sidecar for {}: {}", label, e);
        }
        tracing::debug!(
            "Downloaded {} ({} bytes compressed, {} bytes decompressed)",
            label, bytes.len(), decompressed
        );
        Ok(bytes.len() as u64)
    }

    /// Ensure the enriched POI tile (`pois/<id>`) is loaded, downloading if the
    /// on-disk copy is missing or stale vs the manifest's `pois_version`, no more
    /// than `cap` bytes. Parallel to `ensure_tile_loaded` but keyed off the pois
    /// family, so a POI refresh never invalidates cached address tiles.
    fn ensure_pois_tile_within(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) -> Result<u64, MobileError> {
        if self.touch_pois(tile_id) {
            return Ok(0);
        }
        self.with_gate(&format!("poi:{tile_id}"), || self.load_pois_tile(tile_id, rt, cap))
    }

    /// The POI tile `tile_id`, loaded, downloading no more than `cap` bytes; how
    /// many it downloaded (0 from the phone). Under the tile's gate
    /// (ensure_pois_tile_within).
    fn load_pois_tile(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) -> Result<u64, MobileError> {
        // Loaded while this caller waited for the gate.
        if self.touch_pois(tile_id) {
            return Ok(0);
        }
        let storage_dir = Path::new(&self.storage_path);
        let tile_path = storage_dir.join(format!("poi_{}.sqlite", tile_id));
        let meta_path = storage_dir.join(format!("poi_{}.meta", tile_id));

        if tile_path.exists() {
            let expected = { self.manifest.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|m| m.pois_version.clone()) };
            let cached = std::fs::read_to_string(&meta_path).ok().map(|s| s.trim().to_string());
            match (&expected, &cached) {
                (Some(exp), Some(c)) if !exp.is_empty() && exp == c => {
                    return self.load_pois_from_disk(tile_id, tile_path.to_str().unwrap_or_default()).map(|()| 0);
                }
                _ => {
                    let _ = std::fs::remove_file(&tile_path);
                    let _ = std::fs::remove_file(&meta_path);
                }
            }
        }

        // Resolve URL + version under the lock, then download outside it.
        let (url, version) = {
            let m = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            let m = m.as_ref().ok_or_else(|| {
                MobileError::StorageError("Tile manifest not loaded".to_string())
            })?;
            if !m.pois.contains(tile_id) {
                return Err(MobileError::StorageError("no place file for this tile".to_string()));
            }
            (
                versioned(format!("{}/pois/{}.sqlite.zst", self.base_url, tile_id), &m.pois_version),
                m.pois_version.clone(),
            )
        };
        let compact = self.compact_cell("places", crate::compact::KIND_PLACES, tile_id, &version, rt, cap);
        if let CompactCell::TooLarge(n) = compact {
            return Err(over_cap("a place file's compact cell", n.into(), cap));
        }
        if let CompactCell::Fetched(cell, fetched) = compact {
            let started = std::time::Instant::now();
            match crate::compact::write_db(&tile_path, &cell) {
                Ok((_, places)) => {
                    let _ = std::fs::write(&meta_path, &version);
                    tracing::debug!("POI tile {} from its compact cell: {} bytes fetched, {} places written in {} ms",
                        tile_id, fetched, places, started.elapsed().as_millis());
                    return self.load_pois_from_disk(tile_id, tile_path.to_str().unwrap_or_default()).map(|()| u64::from(fetched));
                }
                Err(e) => tracing::warn!("A place file not written from its compact cell: {}", e),
            }
        }
        let fetched = self.fetch_decompress_to(&url, &tile_path, &meta_path, &version, &format!("poi tile {}", tile_id), rt, cap)?;
        self.load_pois_from_disk(tile_id, tile_path.to_str().unwrap_or_default()).map(|()| fetched)
    }

    /// Load a POI tile from disk into the `loaded_pois` map (LRU-capped).
    fn load_pois_from_disk(&self, tile_id: &str, path: &str) -> Result<(), MobileError> {
        let conn = open_indexed(path, "pois_fts")?;
        let tick = self.next_lru_tick();
        self.loaded_pois
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tile_id.to_string(), (conn, tick));
        self.evict_excess_pois();
        Ok(())
    }

    /// LRU eviction for the POI tile map (mirrors `evict_excess_tiles`).
    fn evict_excess_pois(&self) {
        evict_oldest(&mut self.loaded_pois.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Best-effort: load the enriched POI tile alongside the address tile when
    /// the manifest advertises one for this cell. Failures are logged, not
    /// fatal: the combined tile's own (OSM) pois remain a fallback.
    fn ensure_pois_best_effort(&self, tile_id: &str, rt: &tokio::runtime::Runtime, cap: Option<u64>) {
        let has = self
            .manifest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|m| m.pois.contains(tile_id))
            .unwrap_or(false);
        if has {
            match self.ensure_pois_tile_within(tile_id, rt, cap) {
                Err(e) if is_over_cap(&e) => tracing::info!("POI tile left: {}", e),
                Err(e) => tracing::warn!("POI tile load failed: {}", e),
                Ok(_) => {}
            }
        }
    }

    /// Disk path for a per-city shard, regardless of whether it's
    /// downloaded yet.
    fn city_shard_path(&self, geoname_id: i64) -> std::path::PathBuf {
        Path::new(&self.storage_path)
            .join("addr")
            .join(format!("{}.sqlite", geoname_id))
    }

    /// Ensure a per-city addr+POI shard exists on disk; download +
    /// decompress on first use. Returns the on-disk path on success,
    /// `Ok(None)` on a 404 (city has no shard: small cities without
    /// OpenAddresses coverage) so the caller can soft-fall-back.
    ///
    /// A shard names tiles, so one of an earlier build can name tiles that are
    /// gone (a dense cell is split into its children). One that is not of the
    /// manifest's `addr_version` is downloaded again, and used as it is while
    /// that fails.
    ///
    /// A shard is only read where it is, and put in place whole, by rename (a
    /// download here, a folded copy in `fold_kept_shard`). One writer of a
    /// town's shard at a time (the gate "shard:<id>").
    fn ensure_city_shard_on_disk(
        &self,
        geoname_id: i64,
    ) -> Result<Option<std::path::PathBuf>, MobileError> {
        let path = self.city_shard_path(geoname_id);
        let meta_path = path.with_extension("meta");
        let version = self
            .manifest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|m| m.addr_version.clone())
            .unwrap_or_default();

        let gate = format!("shard:{geoname_id}");
        // A journal beside a shard was left by a build that folded shards in
        // place and stopped mid-write: the shard may be half written, and the
        // journal would refuse every read. Both go, and the shard is downloaded
        // again.
        let journal = path.with_extension("sqlite-journal");
        if journal.exists() {
            self.with_gate(&gate, || {
                for file in [&path, &journal, &meta_path] {
                    let _ = std::fs::remove_file(file);
                }
            });
        }

        let kept = path.exists();
        if kept {
            let current = version.is_empty()
                || std::fs::read_to_string(&meta_path).is_ok_and(|v| v.trim() == version);
            let just_failed = self
                .shard_refresh_failed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&geoname_id)
                .is_some_and(|at| at.elapsed() < SHARD_REFRESH_PAUSE);
            if current || just_failed {
                return Ok(Some(path));
            }
        }

        let url = versioned(format!("{}/addr/{}.sqlite.zst", self.base_url, geoname_id), &version);
        match self.download_city_shard(geoname_id, &url, kept) {
            Ok(Some(data)) => {
                let io = |e: std::io::Error| MobileError::StorageError(e.to_string());
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir).map_err(io)?;
                }
                self.with_gate(&gate, || -> Result<(), MobileError> {
                    let tmp = path.with_extension("sqlite.tmp");
                    std::fs::write(&tmp, &data).map_err(io)?;
                    std::fs::rename(&tmp, &path).map_err(io)?;
                    if let Err(e) = std::fs::write(&meta_path, &version) {
                        tracing::debug!("Failed to write meta sidecar for shard {}: {}", geoname_id, e);
                    }
                    Ok(())
                })?;
                tracing::debug!(
                    "Downloaded city shard {} ({} bytes decompressed)",
                    geoname_id,
                    data.len()
                );
                Ok(Some(path))
            }
            Ok(None) => {
                if kept {
                    self.with_gate(&gate, || {
                        let _ = std::fs::remove_file(&path);
                        let _ = std::fs::remove_file(&meta_path);
                    });
                }
                Ok(None)
            }
            Err(e) if kept => {
                tracing::debug!("city shard {} not refreshed: {}", geoname_id, e);
                self.shard_refresh_failed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(geoname_id, std::time::Instant::now());
                Ok(Some(path))
            }
            Err(e) => Err(e),
        }
    }

    /// Folds a shard's names (tile_search::fold_index) the first time it is
    /// read: a copy is folded and put in its place. One writer of a town's shard
    /// at a time, and after a failure not again for a while: every lookup would
    /// copy the file and fail again.
    fn fold_kept_shard(&self, geoname_id: i64, path: &Path) {
        let failed = self
            .shard_fold_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&geoname_id)
            .is_some_and(|at| at.elapsed() < SHARD_REFRESH_PAUSE);
        if failed {
            return;
        }
        self.with_gate(&format!("shard:{geoname_id}"), || {
            // Another lookup may have put a folded one in place meanwhile.
            let folded = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map(|c| crate::tile_search::is_folded(&c))
                .unwrap_or(true);
            if folded {
                return;
            }
            let tmp = path.with_extension("sqlite.fold");
            let done = std::fs::copy(path, &tmp)
                .map_err(|e| e.to_string())
                .and_then(|_| fold_shard_file(&tmp))
                .and_then(|_| std::fs::rename(&tmp, path).map_err(|e| e.to_string()));
            if let Err(e) = done {
                let _ = std::fs::remove_file(&tmp);
                tracing::warn!("a town's shard not folded: {}", e);
                self.shard_fold_failed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(geoname_id, std::time::Instant::now());
            }
        });
    }

    /// GET and decompress one shard. `Ok(None)` on a 404. With a copy already
    /// on disk (`kept`) one short attempt is enough: a search is waiting.
    fn download_city_shard(
        &self,
        geoname_id: i64,
        url: &str,
        kept: bool,
    ) -> Result<Option<Vec<u8>>, MobileError> {
        tracing::debug!("Downloading city shard {} from {}", geoname_id, url);
        let rt = crate::location::get_shared_runtime();
        let client = &self.client;
        let attempts = if kept { 1 } else { 3 };

        let mut last_err: Option<String> = None;
        let bytes_or_404: Option<Vec<u8>> = rt.block_on(async {
            for attempt in 1..=attempts {
                let mut request = client.get(url);
                if kept {
                    request = request.timeout(SHARD_REFRESH_TIMEOUT);
                }
                match request.send().await {
                    Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                        // Soft miss: not every city in the cities tiers has
                        // OpenAddresses coverage.
                        tracing::debug!(
                            "city shard {} returned 404, treating as soft miss",
                            geoname_id
                        );
                        return Ok::<Option<Vec<u8>>, MobileError>(None);
                    }
                    Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                        Ok(b) => return Ok(Some(b.to_vec())),
                        Err(e) => {
                            let e = crate::error_text::net(e);
                            tracing::debug!(
                                "city shard {} attempt {}/{}: body read failed: {}",
                                geoname_id,
                                attempt,
                                attempts,
                                e
                            );
                            last_err = Some(e);
                        }
                    },
                    Ok(resp) => {
                        let status = resp.status();
                        tracing::debug!(
                            "city shard {} attempt {}/{}: HTTP {}",
                            geoname_id,
                            attempt,
                            attempts,
                            status
                        );
                        last_err = Some(format!("HTTP {}", status));
                    }
                    Err(e) => {
                        let e = crate::error_text::net(e);
                        tracing::debug!(
                            "city shard {} attempt {}/{}: request failed: {}",
                            geoname_id,
                            attempt,
                            attempts,
                            e
                        );
                        last_err = Some(e);
                    }
                }
                if attempt < attempts {
                    tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64))
                        .await;
                }
            }
            Err(MobileError::NetworkError(
                last_err.unwrap_or_else(|| "unknown error".to_string()),
            ))
        })?;

        let Some(bytes) = bytes_or_404 else {
            return Ok(None);
        };
        zstd::decode_all(bytes.as_slice())
            .map(Some)
            .map_err(|e| MobileError::StorageError(format!("Decompression failed: {}", e)))
    }

    /// Open every tile_*.sqlite under storage_path that isn't already in
    /// `loaded_tiles`. Idempotent and cheap to call repeatedly.
    ///
    /// Forward search iterates over `loaded_tiles.values()` only, so without
    /// this every app launch starts with an empty in-memory map and forward
    /// queries return nothing until reverse-geocoding repopulates it. Calling
    /// this from `forward()` (and exposing `prewarm_tile_cache()` for explicit
    /// warmup) makes forward search "free" across everywhere the user has
    /// ever reverse-geocoded.
    fn load_all_cached_tiles(&self) {
        let storage_dir = Path::new(&self.storage_path);
        if !storage_dir.exists() {
            return;
        }

        // Snapshot the already-loaded set so we don't hold the mutex across IO.
        let already_loaded: std::collections::HashSet<String> = self
            .loaded_tiles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        let already_loaded_pois: std::collections::HashSet<String> = self
            .loaded_pois
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();

        let entries = match std::fs::read_dir(storage_dir) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("Could not list tile cache dir: {}", e);
                return;
            }
        };

        // When the manifest is loaded, we can validate each on-disk
        // tile's `tile_<id>.meta` sidecar against the manifest's
        // `updated_at`. A stale tile from a prior pipeline run gets
        // skipped here (and will be replaced on the next
        // ensure_tile_loaded call). Without a manifest (cold start
        // before fetch), we trust the cache and let ensure_tile_loaded
        // validate later.
        let manifest_version: Option<String> = self
            .manifest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|m| m.updated_at.clone())
            .filter(|s| !s.is_empty());
        let pois_version: Option<String> = self
            .manifest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|m| m.pois_version.clone())
            .filter(|s| !s.is_empty());

        let mut loaded = 0usize;
        let mut failed = 0usize;
        let mut stale = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            let Some(path_str) = path.to_str() else { continue };
            // Address tiles `tile_<id>.sqlite`, POI tiles `poi_<id>.sqlite`
            // (see download_tile / ensure_pois_tile_within). Each validates its
            // own `.meta` sidecar against the matching manifest version.
            if let Some(tile_id) = name.strip_prefix("tile_").and_then(|s| s.strip_suffix(".sqlite")) {
                if already_loaded.contains(tile_id) {
                    continue;
                }
                // Stop at the cap instead of churning through it.
                //
                // Every load inserts with a fresh (higher) LRU tick and then
                // evicts the smallest, so a scan of N > MAX_LOADED_TILES files
                // does not "load N": it loads N and throws away all but the last
                // MAX_LOADED_TILES it happened to touch, in readdir order.
                //
                // Without the stop that silently destroys the smart-fallback:
                // it resolves a city, deliberately loads that city's tile, then
                // searches; `forward_near` opens by calling this function, which
                // evicts the tile it was just handed: its tick is lower than
                // everything the scan touches afterwards. With more tiles cached
                // than the cap (say 140 against 30), the search then reports no
                // match for an address that sits on disk, in a tile the app had
                // just loaded for exactly that query.
                //
                // Stopping here keeps the memory bound and makes an explicit
                // load stick: whatever the caller asked for stays resident, and
                // a bulk scan arriving afterwards cannot displace it.
                if self
                    .loaded_tiles
                    .lock()
                    .map(|t| t.len() >= Self::MAX_LOADED_TILES)
                    .unwrap_or(false)
                {
                    continue;
                }
                if let Some(ref expected) = manifest_version {
                    let meta_path = path.with_file_name(format!("tile_{}.meta", tile_id));
                    let cached = std::fs::read_to_string(&meta_path).ok().map(|s| s.trim().to_string());
                    if cached.as_deref() != Some(expected.as_str()) {
                        stale += 1;
                        continue;
                    }
                }
                match self.load_tile_from_disk(tile_id, path_str) {
                    Ok(()) => loaded += 1,
                    Err(e) => {
                        failed += 1;
                        tracing::warn!("Skipping unreadable tile: {}", e);
                    }
                }
            } else if let Some(tile_id) = name.strip_prefix("poi_").and_then(|s| s.strip_suffix(".sqlite")) {
                if already_loaded_pois.contains(tile_id) {
                    continue;
                }
                // The address tiles' stop, for the place files: past the cap each
                // load would close the oldest, and the place files a caller loaded
                // for this very search (a ring of the farther-away step, the area's)
                // are the oldest by then.
                if self
                    .loaded_pois
                    .lock()
                    .map(|t| t.len() >= Self::MAX_LOADED_TILES)
                    .unwrap_or(false)
                {
                    continue;
                }
                if let Some(ref expected) = pois_version {
                    let meta_path = path.with_file_name(format!("poi_{}.meta", tile_id));
                    let cached = std::fs::read_to_string(&meta_path).ok().map(|s| s.trim().to_string());
                    if cached.as_deref() != Some(expected.as_str()) {
                        stale += 1;
                        continue;
                    }
                }
                match self.load_pois_from_disk(tile_id, path_str) {
                    Ok(()) => loaded += 1,
                    Err(e) => {
                        failed += 1;
                        tracing::warn!("Skipping unreadable poi tile: {}", e);
                    }
                }
            }
        }

        if loaded > 0 || failed > 0 || stale > 0 {
            tracing::info!(
                "Tile cache prewarm: {} loaded, {} stale (skipped), {} unreadable",
                loaded, stale, failed
            );
        }
    }
}

#[uniffi::export]
impl TileGeocoder {
    /// Create a new tile geocoder with the default CDN URL
    #[uniffi::constructor]
    pub fn new(storage_path: String) -> Self {
        Self::with_base_url(storage_path, CDN_URL.to_string())
    }

    /// Create a new tile geocoder with a custom base URL
    #[uniffi::constructor]
    pub fn with_base_url(storage_path: String, base_url: String) -> Self {
        Self {
            base_url,
            storage_path,
            manifest: Arc::new(Mutex::new(None)),
            loaded_tiles: Arc::new(Mutex::new(HashMap::new())),
            loaded_pois: Arc::new(Mutex::new(HashMap::new())),
            tile_lru_tick: Arc::new(Mutex::new(0)),
            client: crate::tls::http_client_builder()
                .timeout(std::time::Duration::from_secs(60))
                .connect_timeout(std::time::Duration::from_secs(15))
                .build()
                .unwrap_or_default(),
            shard_refresh_failed: Mutex::new(HashMap::new()),
            shard_fold_failed: Mutex::new(HashMap::new()),
            compact: Mutex::new(CompactState { enabled: COMPACT_FILES_ENABLED, ..Default::default() }),
            names: Mutex::new(NameIndexState { enabled: NAME_INDEX_ENABLED, ..Default::default() }),
            gates: Mutex::new(HashMap::new()),
        }
    }

    /// Take area and place files as compact cells where they can be had (smaller
    /// downloads, the same files on disk), or not. Off by default.
    pub fn set_compact_files(&self, enabled: bool) {
        self.compact.lock().unwrap_or_else(|e| e.into_inner()).enabled = enabled;
    }

    /// Ask the worldwide name index for a search that names no town and finds nothing on the
    /// map, or not. Off by default.
    pub fn set_name_index(&self, enabled: bool) {
        self.names.lock().unwrap_or_else(|e| e.into_inner()).enabled = enabled;
    }

    /// The cells to load and search for `query`, best first (at most `limit`): those the
    /// worldwide name index names for what was typed ("zuni cafe", "1 infinite loop",
    /// "94133"), the cells holding more of its keys first, then the nearer to the focus.
    /// `home_country`: the person's ISO alpha-2 country, for a postcode. Empty while the index
    /// is off, could not be read, was built from other files than this geocoder's manifest
    /// names, or holds none of it. Reads at most a pack header (8 KB, kept) and a chunk (a few
    /// KB) per key.
    pub fn name_index_cells(&self, query: String, focus_lat: Option<f64>, focus_lng: Option<f64>, home_country: Option<String>, limit: u32) -> Vec<String> {
        if !self.names.lock().unwrap_or_else(|e| e.into_inner()).enabled {
            return Vec::new();
        }
        let rt = crate::location::get_shared_runtime();
        let Some((tiles_version, cells)) = self.names_cells() else { return Vec::new() };
        let Some(manifest) = self.names_manifest(rt) else { return Vec::new() };
        let base = format!("{}/{}", self.base_url, manifest.path);
        let fetch = |read: crate::name_index::Read| -> Result<Arc<Vec<u8>>, String> {
            match read {
                crate::name_index::Read::Header(pack) => self.names_header(rt, &manifest, &base, pack),
                crate::name_index::Read::Chunk(pack, offset, length) => rt
                    .block_on(crate::compact::fetch_range(&self.client, &format!("{base}{pack:02x}.bin"), offset, offset + u64::from(length) - 1))
                    .map(Arc::new),
            }
        };
        names_for(&query, focus_lat.zip(focus_lng), home_country.as_deref(), limit as usize, &manifest, &tiles_version, &cells, fetch)
    }

    /// A postcode searched for alone ("94133", "sw1a 2aa"), placed from the open cells `cells`
    /// (the name index's, loaded): the middle of the addresses that carry it, in the town most
    /// of them are in. The typed and the written postcode are compared without spaces, dashes
    /// or capitals. None when no open cell holds it. The row's `text` and `name` are the
    /// postcode as written and its `postcode` is empty, so that a client's locality line
    /// ("San Francisco, CA") does not repeat it; its `result_type` is "postcode".
    pub fn postcode_area(&self, postcode: String, cells: Vec<String>) -> Option<GeocodingResult> {
        let typed: String = postcode.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_uppercase();
        if typed.is_empty() {
            return None;
        }
        let mut towns: HashMap<PostcodeTown, PostcodeRows> = HashMap::new();
        let tiles = self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner());
        for cell in &cells {
            let Some((conn, _)) = tiles.get(cell) else { continue };
            let Ok(mut stmt) = conn.prepare(
                "SELECT COALESCE(city, ''), COALESCE(state, ''), COALESCE(country, ''), COUNT(*), SUM(lat), SUM(lng), MIN(postcode) \
                 FROM addresses WHERE replace(replace(upper(postcode), ' ', ''), '-', '') = ?1 GROUP BY 1, 2, 3",
            ) else {
                continue;
            };
            let rows = stmt.query_map([&typed], |r| {
                Ok(((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?), r.get::<_, i64>(3)?, r.get::<_, f64>(4)?, r.get::<_, f64>(5)?, r.get::<_, String>(6)?))
            });
            for (town, n, lat, lng, written) in rows.into_iter().flatten().flatten() {
                let e = towns.entry(town).or_insert((0, 0.0, 0.0, written));
                e.0 += n;
                e.1 += lat;
                e.2 += lng;
            }
        }
        let ((city, state, country), (n, lat, lng, written)) = towns.into_iter().max_by(|a, b| a.1 .0.cmp(&b.1 .0).then(b.0.cmp(&a.0)))?;
        let some = |v: String| (!v.is_empty()).then_some(v);
        Some(GeocodingResult {
            text: written.clone(),
            lat: lat / n as f64,
            lng: lng / n as f64,
            result_type: "postcode".to_string(),
            confidence: 1.0,
            name: Some(written),
            city: some(city),
            state: some(state),
            postcode: None,
            country: some(country),
            address: None,
        })
    }

    /// Fetch the tile manifest from CDN. Call this once at startup.
    pub fn fetch_manifest(&self) -> Result<bool, MobileError> {
        // Served from the on-disk cache when it is inside its max-age,
        // revalidated with its ETag / Last-Modified when it is not, and used
        // stale when the CDN cannot be reached at all (see the manifest
        // cache section above for why).
        let dir = Path::new(&self.storage_path);
        let now_ms = chrono::Utc::now().timestamp_millis();
        let cached = load_cached_manifest(dir);

        if let Some((meta, manifest)) = &cached {
            if meta.is_fresh(now_ms) {
                tracing::info!("Using the cached tile manifest ({}), still inside its max-age", meta.source);
                self.install_manifest(manifest.clone());
                return Ok(true);
            }
        }

        let rt = crate::location::get_shared_runtime();
        let client = &self.client;

        // Prefer manifest-v4.json (per-family versioning + the pois/ family);
        // fall back to manifest-v3.json so this client still works against a
        // CDN that only publishes v3. The same struct parses both: v4
        // fields default to empty under v3.
        let mut parsed: Option<ManifestV3> = None;
        for fname in ["manifest-v4.json", "manifest-v3.json"] {
            let url = format!("{}/{}", self.base_url, fname);
            // Validators belong to the URL they came from.
            let validators = cached
                .as_ref()
                .filter(|(meta, _)| meta.source == fname)
                .map(|(meta, _)| (meta.etag.as_deref(), meta.last_modified.as_deref()));
            tracing::info!(
                "fetch_manifest trying {}{}",
                url,
                if validators.is_some() { " (revalidating the cached copy)" } else { "" }
            );
            match rt.block_on(fetch_if_changed(client, &url, validators)) {
                Ok(Fetched::Missing) => tracing::warn!("{} unavailable: not found", fname),
                Ok(Fetched::NotModified { fresh_for_secs }) => {
                    // A 304 only ever answers a request that carried this
                    // file's validators, so the cached copy is this file.
                    if let Some((meta, manifest)) = &cached {
                        let meta = ManifestCacheMeta {
                            confirmed_at_ms: now_ms,
                            fresh_for_secs,
                            ..meta.clone()
                        };
                        if let Err(e) = store_cached_manifest(dir, &meta, None) {
                            tracing::warn!("Could not update the manifest cache: {}", e);
                        }
                        tracing::info!("{} not modified; reusing the cached copy", fname);
                        parsed = Some(manifest.clone());
                        break;
                    }
                }
                Ok(Fetched::Body { bytes, etag, last_modified, fresh_for_secs }) => {
                    match serde_json::from_slice::<ManifestV3>(&bytes) {
                        Ok(manifest) => {
                            let meta = ManifestCacheMeta {
                                source: fname.to_string(),
                                etag,
                                last_modified,
                                confirmed_at_ms: now_ms,
                                fresh_for_secs,
                            };
                            if let Err(e) = store_cached_manifest(dir, &meta, Some(&bytes)) {
                                tracing::warn!("Could not write the manifest cache: {}", e);
                            }
                            parsed = Some(manifest);
                            break;
                        }
                        Err(e) => tracing::warn!("{} did not parse: {}", fname, crate::error_text::json(&e)),
                    }
                }
                Err(e) => tracing::warn!("{} unavailable: {}", fname, e),
            }
        }

        let parsed = match parsed {
            Some(parsed) => parsed,
            // Offline, or the CDN is failing. An out-of-date manifest still
            // names every tile this device has cached, which beats none.
            None => match cached {
                Some((_, manifest)) => {
                    tracing::warn!("Tile manifest unreachable; using the cached copy");
                    manifest
                }
                None => {
                    return Err(MobileError::NetworkError(
                        "no manifest (v4 or v3) available".to_string(),
                    ))
                }
            },
        };

        self.install_manifest(parsed);
        Ok(true)
    }

    /// The town lists' version in the manifest, empty without one: what
    /// `CityIndex::follow_lists_version` takes.
    pub fn cities_version(&self) -> String {
        self.manifest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|m| m.cities_version.clone())
            .unwrap_or_default()
    }

    /// Check if the manifest is loaded
    pub fn has_manifest(&self) -> bool {
        self.manifest.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Reverse geocoding: coordinates -> nearest address
    /// Automatically downloads required tiles on demand.
    pub fn reverse(&self, lat: f64, lng: f64) -> Option<GeocodingResult> {
        tracing::debug!("TileGeocoder.reverse called for ({}, {})", lat, lng);

        if !self.has_manifest() {
            tracing::warn!("TileGeocoder: No manifest loaded, cannot reverse geocode");
            return None;
        }

        let tile_id = match self.find_tile_for_coords(lat, lng) {
            Some(id) => {
                tracing::debug!("Found tile {} for coordinates ({}, {})", id, lat, lng);
                id
            }
            None => {
                tracing::warn!("No tile available for reverse-geocode request");
                return None;
            }
        };

        // Any tile download runs on the SDK's shared runtime. A fresh
        // multi-thread runtime per call would also kill the pooled connections
        // of `self.client` with each one, so every call would pay a new TLS
        // handshake.
        let rt = crate::location::get_shared_runtime();

        // Ensure tile is loaded (this also best-effort loads the cell's
        // enriched POI tile via the ensure_tile_loaded hook).
        if let Err(e) = self.ensure_tile_loaded(&tile_id, rt) {
            tracing::error!("Failed to load tile: {}", e);
            return None;
        }

        // Prefer a POI when the point lands essentially on one (≤ ~44 m): the
        // "tap a place, get the place" behavior. Reads the enriched pois/ family
        // loaded alongside the address tile, falling back to the combined tile's
        // own pois. Outside that tight radius we return the nearest address.
        {
            let poi_delta = 0.0004_f64; // ~44 m
            let pois = self.loaded_pois.lock().unwrap_or_else(|e| e.into_inner());
            let tiles = self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner());
            let poi_conn = pois
                .get(&tile_id)
                .map(|e| &e.0)
                .or_else(|| tiles.get(&tile_id).map(|e| &e.0));
            // The combined tile always carries the addresses table; use it to
            // attach a street to any POI the pois tile has none for.
            let addr_conn = tiles.get(&tile_id).map(|e| &e.0);
            if let Some(conn) = poi_conn {
                // Two spellings of the same query: newer tiles carry the POI's
                // own street, older ones do not and would fail to prepare.
                // Column order matches so one mapper serves both.
                let q_full = r#"
                    SELECT name, lat, lng, COALESCE(city, ''), COALESCE(state, ''), COALESCE(country, ''),
                           housenumber, street
                    FROM pois
                    WHERE lat BETWEEN ?1 - ?3 AND ?1 + ?3
                      AND lng BETWEEN ?2 - ?3 AND ?2 + ?3
                    ORDER BY ((lat - ?1) * (lat - ?1) + (lng - ?2) * (lng - ?2))
                    LIMIT 1
                "#;
                let q_old = r#"
                    SELECT name, lat, lng, COALESCE(city, ''), COALESCE(state, ''), COALESCE(country, ''),
                           NULL, NULL
                    FROM pois
                    WHERE lat BETWEEN ?1 - ?3 AND ?1 + ?3
                      AND lng BETWEEN ?2 - ?3 AND ?2 + ?3
                    ORDER BY ((lat - ?1) * (lat - ?1) + (lng - ?2) * (lng - ?2))
                    LIMIT 1
                "#;
                let map_row = |row: &rusqlite::Row| -> rusqlite::Result<GeocodingResult> {
                    let name: String = row.get(0)?;
                    let city: String = row.get(3)?;
                    let state: String = row.get(4)?;
                    let country: String = row.get(5)?;
                    let hn: Option<String> = row.get::<_, Option<String>>(6).unwrap_or(None);
                    let st: Option<String> = row.get::<_, Option<String>>(7).unwrap_or(None);
                    let locality = match (city.is_empty(), state.is_empty()) {
                        (false, false) => format!(", {}, {}", city, state),
                        (false, true) => format!(", {}", city),
                        _ => String::new(),
                    };
                    Ok(GeocodingResult {
                        text: format!("{}{}", name, locality),
                        lat: row.get(1)?,
                        lng: row.get(2)?,
                        result_type: "poi".to_string(),
                        confidence: 1.0,
                        name: Some(name),
                        city: if city.is_empty() { None } else { Some(city) },
                        state: if state.is_empty() { None } else { Some(state) },
                        postcode: None,
                        country: if country.is_empty() { None } else { Some(country) },
                        // Falls back to the cell's addresses below when absent.
                        address: join_street(hn, st),
                    })
                };
                let found = conn
                    .query_row(q_full, rusqlite::params![lat, lng, poi_delta], map_row)
                    .or_else(|_| conn.query_row(q_old, rusqlite::params![lat, lng, poi_delta], map_row));
                if let Ok(mut r) = found {
                    if r.address.is_none() {
                        if let Some(ac) = addr_conn {
                            r.address = nearest_address_text(ac, r.lat, r.lng);
                        }
                    }
                    return Some(r);
                }
            }
        }

        // Query the tile. Bump the LRU tick on access so this entry
        // doesn't become eviction bait just because some other tile
        // was loaded after it.
        let new_tick = self.next_lru_tick();
        let mut tiles = self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = tiles.get_mut(&tile_id) {
            entry.1 = new_tick;
        }
        let conn = &tiles.get(&tile_id)?.0;

        let columns: Vec<String> = conn
            .prepare("PRAGMA table_info(addresses)")
            .ok()
            .and_then(|mut stmt| {
                stmt.query_map([], |row| row.get::<_, String>(1))
                    .ok()
                    .map(|rows| rows.filter_map(|r| r.ok()).collect())
            })
            .unwrap_or_default();
        tracing::debug!("Tile {} addresses columns: {:?}", tile_id, columns);

        // Try expanding radius: 500m, 1km, 2km
        for delta in [0.005, 0.01, 0.02] {
            let has_city = columns.iter().any(|c| c == "city");
            let has_state = columns.iter().any(|c| c == "state");

            let query = if has_city && has_state {
                r#"
                SELECT text, lat, lng,
                       COALESCE(city, ''), COALESCE(state, ''),
                       COALESCE(postcode, ''), COALESCE(country, '')
                FROM addresses
                WHERE lat BETWEEN ?1 - ?3 AND ?1 + ?3
                  AND lng BETWEEN ?2 - ?3 AND ?2 + ?3
                ORDER BY ((lat - ?1) * (lat - ?1) + (lng - ?2) * (lng - ?2))
                LIMIT 1
                "#
            } else {
                // Fallback for tiles without city/state columns
                r#"
                SELECT text, lat, lng, '', '', '', ''
                FROM addresses
                WHERE lat BETWEEN ?1 - ?3 AND ?1 + ?3
                  AND lng BETWEEN ?2 - ?3 AND ?2 + ?3
                ORDER BY ((lat - ?1) * (lat - ?1) + (lng - ?2) * (lng - ?2))
                LIMIT 1
                "#
            };

            if let Ok(result) = conn.query_row(
                query,
                rusqlite::params![lat, lng, delta],
                |row| {
                    let text: String = row.get(0)?;
                    let city: String = row.get(3)?;
                    let state: String = row.get(4)?;
                    let postcode: String = row.get(5).unwrap_or_default();
                    let country: String = row.get(6).unwrap_or_default();

                    tracing::debug!(
                        "Geocoding result - text: '{}', city: '{}', state: '{}'",
                        text, city, state
                    );

                    // Single-line `text` for callers that render it directly
                    // (see `GeocodingResult::text`).
                    let mut formatted = text.clone();
                    if !city.is_empty() && !formatted.contains(&city) {
                        formatted = format!("{}, {}", formatted, city);
                    }
                    if !state.is_empty() && !formatted.contains(&state) {
                        formatted = format!("{}, {}", formatted, state);
                    }

                    Ok(GeocodingResult {
                        text: formatted,
                        lat: row.get(1)?,
                        lng: row.get(2)?,
                        result_type: "address".to_string(),
                        confidence: 1.0 - (delta * 10.0), // Higher confidence at smaller radius
                        name: None,
                        city: if city.is_empty() { None } else { Some(city) },
                        state: if state.is_empty() { None } else { Some(state) },
                        postcode: if postcode.is_empty() { None } else { Some(postcode) },
                        country: if country.is_empty() { None } else { Some(country) },
                        address: None,
                    })
                },
            ) {
                return Some(result);
            }
        }

        None
    }

    /// Forward geocoding with no proximity context: text query -> locations.
    /// Prefer [`Self::forward_near`], which can order matches by distance.
    ///
    /// Searches every tile cached on disk. Auto-loads any disk-cached tiles
    /// not yet in memory before searching, so forward results cover
    /// everywhere the user has ever reverse-geocoded, not just tiles
    /// touched in the current app session.
    pub fn forward(&self, query: &str, limit: u32) -> Vec<GeocodingResult> {
        self.forward_near(query, limit, None, None)
    }

    /// Forward search that knows where the user is looking: every loaded tile,
    /// the nearest matches first when there is a focus point. What the words
    /// match is `tile_search`'s: each in one of its written forms ("n" for North,
    /// "st" for Street, "ss" for ß), a house number whole, a postcode as one.
    pub fn forward_near(
        &self,
        query: &str,
        limit: u32,
        focus_lat: Option<f64>,
        focus_lng: Option<f64>,
    ) -> Vec<GeocodingResult> {
        self.search_tiles(query, limit, focus_lat.zip(focus_lng), None)
    }

    /// `forward_near` over the tiles of `cells` only (tile ids at any precision:
    /// a tile is searched when its id and a cell's begin alike): what a town's
    /// search needs, without the rest of what is loaded. A typo is looked for
    /// when nothing in those cells matches, whatever matches elsewhere.
    pub fn forward_near_in(
        &self,
        query: String,
        limit: u32,
        focus_lat: Option<f64>,
        focus_lng: Option<f64>,
        cells: Vec<String>,
    ) -> Vec<GeocodingResult> {
        self.search_tiles(&query, limit, focus_lat.zip(focus_lng), Some(&cells))
    }

    /// Open every disk-cached tile into memory so the very first forward
    /// search returns results without paying for an implicit prewarm. Safe
    /// to call from app startup; idempotent if called more than once.
    pub fn prewarm_tile_cache(&self) {
        self.load_all_cached_tiles();
    }

    /// Download + load the tile containing `(lat, lng)` *plus* its 8
    /// geohash neighbors. Used as the *fallback* path of the smart-
    /// fallback address-search when a per-city shard isn't available
    /// or didn't match the term. Per-neighbor failures are logged but
    /// don't fail the whole call.
    pub fn ensure_tile_and_neighbors_loaded(
        &self,
        lat: f64,
        lng: f64,
    ) -> Result<u32, MobileError> {
        if !self.has_manifest() {
            return Err(MobileError::StorageError(
                "Tile manifest not loaded".to_string(),
            ));
        }
        let tile_ids = self.find_tile_and_neighbors_for_coords(lat, lng);
        if tile_ids.is_empty() {
            return Ok(0);
        }
        Ok(self.load_tiles(&tile_ids, crate::location::get_shared_runtime(), None))
    }

    /// Download + load ONLY the single tile containing `(lat, lng)`, no
    /// neighbor fan-out. Surgical primitive for the "default the search scope
    /// to the current city/viewport" path: one precision-4 tile (~760 km²)
    /// covers the user's whole city, so this makes cross-town addresses in
    /// their own city searchable while downloading exactly one tile instead of
    /// the 9 that `ensure_tile_and_neighbors_loaded` pulls (each tile can be
    /// tens of MB in a dense metro). Returns true if a tile was loaded, false
    /// if the coordinates map to no tile in the manifest.
    pub fn ensure_tile_for_coords_loaded(&self, lat: f64, lng: f64) -> Result<bool, MobileError> {
        if !self.has_manifest() {
            return Err(MobileError::StorageError(
                "Tile manifest not loaded".to_string(),
            ));
        }
        let tile_id = match self.find_tile_for_coords(lat, lng) {
            Some(t) => t,
            None => return Ok(false),
        };
        let rt = crate::location::get_shared_runtime();
        self.ensure_tile_loaded(&tile_id, rt)?;
        Ok(true)
    }

    /// `ensure_tile_for_coords_loaded`, downloading no part larger than
    /// `max_bytes`: for a search on mobile data, which looks at the area on the
    /// map only when that costs little. A compact cell (`set_compact_files`) is
    /// far smaller than its file, so most fit. False, with nothing loaded, when
    /// the address part does not fit; the places part is loaded when it fits.
    pub fn ensure_tile_for_coords_loaded_within(&self, lat: f64, lng: f64, max_bytes: u32) -> Result<bool, MobileError> {
        if !self.has_manifest() {
            return Err(MobileError::StorageError("Tile manifest not loaded".to_string()));
        }
        let Some(tile_id) = self.find_tile_for_coords(lat, lng) else {
            return Ok(false);
        };
        let rt = crate::location::get_shared_runtime();
        match self.ensure_tile_within(&tile_id, rt, Some(u64::from(max_bytes))) {
            Ok(()) => Ok(true),
            Err(e) if is_over_cap(&e) => {
                tracing::debug!("Tile {} left: {}", tile_id, e);
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Download + load a single tile by its manifest tile ID. Public
    /// counterpart of the private `ensure_tile_loaded`, used by the
    /// city-shard surgical path: the shard returns exact tile IDs that
    /// contain the user's term, the caller loads only those (often 1).
    /// Returns true if the tile is loaded into memory after the call.
    pub fn ensure_tile_loaded_by_id(&self, tile_id: String) -> Result<bool, MobileError> {
        if !self.has_manifest() {
            return Err(MobileError::StorageError(
                "Tile manifest not loaded".to_string(),
            ));
        }
        // Tile not in the manifest → soft miss rather than an error, matching
        // the web client.
        {
            let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            let Some(manifest) = manifest.as_ref() else {
                return Ok(false);
            };
            if !manifest.tiles.contains(&tile_id) {
                tracing::warn!("Tile not in manifest, skipping");
                return Ok(false);
            }
        }
        let rt = crate::location::get_shared_runtime();
        match self.ensure_tile_loaded(&tile_id, rt) {
            Ok(()) => Ok(true),
            Err(e) => {
                tracing::warn!("ensure_tile_loaded failed: {}", e);
                Ok(false)
            }
        }
    }

    /// Download and load several tiles by manifest id, each with its POI tile, up
    /// to six at a time: what a town's search needs at once (its index tiles, a
    /// shard's tiles). Ids the manifest doesn't hold are soft misses, as in
    /// `ensure_tile_loaded_by_id`, and an id given twice is loaded once. How many
    /// are loaded after the call.
    pub fn ensure_tiles_loaded_by_ids(&self, tile_ids: Vec<String>) -> Result<u32, MobileError> {
        self.tiles_by_ids(tile_ids, None)
    }

    /// `ensure_tiles_loaded_by_ids`, downloading no part larger than `max_bytes`:
    /// the cells the name index names, for a search on mobile data (as
    /// `ensure_tile_for_coords_loaded_within` for the area on the map). How many
    /// address tiles are loaded after the call.
    pub fn ensure_tiles_loaded_by_ids_within(&self, tile_ids: Vec<String>, max_bytes: u32) -> Result<u32, MobileError> {
        self.tiles_by_ids(tile_ids, Some(u64::from(max_bytes)))
    }

    /// The tiles a place search reads when it found nothing near the map: those
    /// of rings 2 and 3 around (`lat`, `lng`) that have a place file, each ring
    /// nearest first. Two empty rings while no manifest is loaded, or where no
    /// tile is under the point.
    pub fn farther_rings(&self, lat: f64, lng: f64) -> Vec<Vec<String>> {
        let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
        let Some(m) = manifest.as_ref() else {
            return vec![Vec::new(); crate::farther::RINGS.len()];
        };
        crate::farther::rings((lat, lng), &|t| m.tiles.contains(t), &|t| m.pois.contains(t))
    }

    /// The place files of `tile_ids` (never their area files), loaded in the
    /// order given, several at a time: the farther-away step of a place
    /// search. No part over `part_cap` bytes when given (a metered network, once
    /// the person asked), and no more than `total` bytes downloaded in all when
    /// given (8 MB by itself on an unmetered one). A place file already loaded
    /// costs nothing. The ids whose places are loaded after the call, in the
    /// order given, and the bytes downloaded: the next ring is given what is left of the total.
    pub fn ensure_place_tiles_loaded_within(&self, tile_ids: Vec<String>, part_cap: Option<u32>, total: Option<u32>) -> PlaceFilesLoaded {
        let ids: Vec<String> = {
            let manifest = self.manifest.lock().unwrap_or_else(|e| e.into_inner());
            let Some(m) = manifest.as_ref() else { return PlaceFilesLoaded { ids: Vec::new(), bytes: 0 } };
            let mut seen = std::collections::HashSet::new();
            tile_ids.into_iter().filter(|id| m.pois.contains(id) && seen.insert(id.clone())).collect()
        };
        let bytes = self.load_places_within(&ids, part_cap.map(u64::from), total.map(u64::from), crate::location::get_shared_runtime());
        let open = self.loaded_pois.lock().unwrap_or_else(|e| e.into_inner());
        PlaceFilesLoaded { ids: ids.into_iter().filter(|id| open.contains_key(id)).collect(), bytes }
    }

    /// Per-city addr+POI shard lookup, the same shape the web client uses:
    /// fetches the shard (`<base_url>/addr/<geoname_id>.sqlite.zst`) on first
    /// use, disk-caches it, then asks it for the words
    /// (`tile_search::shard_tiles`: `addr_index(street_norm, tile_id)` and
    /// `poi_index(poi_norm, tile_id)`). Returns the deduplicated tile IDs that contain the
    /// term, or empty vec on:
    ///   - empty term
    ///   - shard missing on CDN (404: small cities w/o OA coverage)
    ///   - shard query returned no rows
    ///   - any I/O failure (logged, not raised)
    /// Caller treats all four cases identically and falls back to the
    /// neighbors-load path.
    pub fn lookup_city_shard_tiles(&self, geoname_id: i64, term: String) -> Vec<String> {
        let term = term.trim().to_string();
        tracing::debug!(geoname_id, term_tokens = term.split_whitespace().count(),
                        "lookup_city_shard_tiles: begin");
        if term.is_empty() {
            return Vec::new();
        }

        // The search's own reading of the words (tile_search::shard_tiles: a
        // street without its house number, accents no matter).
        let words = crate::tile_search::words(&term);
        if words.tokens.is_empty() {
            return Vec::new();
        }
        let path = match self.ensure_city_shard_on_disk(geoname_id) {
            Ok(Some(p)) => p,
            Ok(None) => return Vec::new(),
            Err(e) => {
                tracing::warn!("city shard ensure failed: {}", e);
                return Vec::new();
            }
        };

        // A transient connection: the open is cheap, and the same (geoname,
        // term) rarely repeats. Read only (ensure_city_shard_on_disk); a shard
        // not folded yet is folded once (fold_kept_shard).
        let open = || match Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!("city shard open failed: {}", crate::error_text::sql(&e));
                None
            }
        };
        let Some(mut conn) = open() else {
            return Vec::new();
        };
        if !crate::tile_search::is_folded(&conn) {
            drop(conn);
            self.fold_kept_shard(geoname_id, &path);
            let Some(again) = open() else {
                return Vec::new();
            };
            conn = again;
        }

        let tile_ids = crate::tile_search::shard_tiles(&conn, &words.tokens);
        let token_texts: Vec<&str> = words.tokens.iter().map(|t| t.text.as_str()).collect();
        tracing::debug!(
            "city shard geoname={} term={:?} tokens={:?} → {} tile(s)",
            geoname_id,
            term,
            token_texts,
            tile_ids.len()
        );
        tile_ids
    }

    /// Get count of cached tiles
    pub fn cached_tile_count(&self) -> u32 {
        let storage_dir = Path::new(&self.storage_path);
        if !storage_dir.exists() {
            return 0;
        }

        std::fs::read_dir(storage_dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| {
                        entry
                            .path()
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("tile_") && n.ends_with(".sqlite"))
                            .unwrap_or(false)
                    })
                    .count() as u32
            })
            .unwrap_or(0)
    }

    /// Clear every cached tile: the address tiles (`tile_*`), the enriched POI
    /// tiles (`poi_*`) and the per-city addr+POI shards under `addr/`, from
    /// both the in-memory maps and disk.
    pub fn clear_cache(&self) -> Result<(), MobileError> {
        self.loaded_tiles.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.loaded_pois.lock().unwrap_or_else(|e| e.into_inner()).clear();

        let storage_dir = Path::new(&self.storage_path);
        if storage_dir.exists() {
            for entry in std::fs::read_dir(storage_dir).map_err(|e| MobileError::StorageError(e.to_string()))? {
                if let Ok(entry) = entry {
                    let path = entry.path();
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        // The .sqlite blobs, the .meta cache-validation
                        // sidecars, and the .size sidecars that older builds
                        // wrote when the manifest still carried per-tile sizes.
                        // Both tile families live flat in the root: address
                        // tiles as `tile_<id>`, POI tiles as `poi_<id>`.
                        if (name.starts_with("tile_") || name.starts_with("poi_"))
                            && (name.ends_with(".sqlite")
                                || name.ends_with(".meta")
                                || name.ends_with(".size")
                                || name.ends_with(".sqlite.part"))
                        {
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                }
            }

            // Per-city shards are `addr/<geoname_id>.sqlite`, one level down,
            // so the flat scan above never reaches them.
            let shard_dir = storage_dir.join("addr");
            if shard_dir.exists() {
                let _ = std::fs::remove_dir_all(&shard_dir);
            }
        }

        tracing::info!("Cleared tile cache");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    // Variable-precision tile resolution: a manifest may hold a region at the
    // base precision, split into base+1 children (dense metros), or collapsed
    // into a base-1 parent (sparse countryside). All three must resolve.
    #[test]
    fn resolve_tile_id_handles_split_and_collapsed_regions() {
        use super::{encode_geohash, TileGeocoder, TileManifest};
        use std::collections::HashSet;

        let mk = |ids: &[&str]| TileManifest {
            version: "4".into(),
            updated_at: "t".into(),
            precision: 4,
            tiles: ids.iter().map(|s| s.to_string()).collect::<HashSet<_>>(),
            pois: HashSet::new(),
            pois_version: "p".into(),
            tiles_version: "t".into(),
            addr_version: "a".into(),
            cities_version: "c".into(),
        };

        // A point whose ids at precision 3/4/5 we derive rather than hardcode,
        // so the test cannot drift from the encoder.
        let (lat, lng) = (37.77, -122.42);
        let p3 = encode_geohash(lat, lng, 3);
        let p4 = encode_geohash(lat, lng, 4);
        let p5 = encode_geohash(lat, lng, 5);
        assert!(p4.starts_with(&p3) && p5.starts_with(&p4), "encoder is prefix-consistent");

        // ordinary: held at base precision
        assert_eq!(
            TileGeocoder::resolve_tile_id(&mk(&[&p4]), lat, lng),
            Some(p4.clone())
        );
        // Split: parent absent, child present
        assert_eq!(
            TileGeocoder::resolve_tile_id(&mk(&[&p5]), lat, lng),
            Some(p5.clone())
        );
        // Collapsed: only the parent is published
        assert_eq!(
            TileGeocoder::resolve_tile_id(&mk(&[&p3]), lat, lng),
            Some(p3.clone())
        );
        // nothing covers the point
        assert_eq!(TileGeocoder::resolve_tile_id(&mk(&["zzzz"]), lat, lng), None);
        // most specific wins when several are somehow present
        assert_eq!(
            TileGeocoder::resolve_tile_id(&mk(&[&p3, &p4, &p5]), lat, lng),
            Some(p4.clone())
        );
    }

    use super::*;

    /// A tile's file name and address say where someone looked: neither the
    /// error of a file that doesn't open nor that of a request names them.
    #[test]
    fn an_error_names_no_tile() {
        let dir = std::env::temp_dir().join("pgn-no-such-folder");
        let path = dir.join("tile_u33d.sqlite");
        for e in [
            open_indexed(path.to_str().unwrap(), "addresses_fts").unwrap_err(),
            open_city_list(&path).unwrap_err(),
        ] {
            let said = format!("{e} {e:?}");
            assert!(!said.contains("u33d"), "{said}");
            assert!(said.contains("unable to open") || said.contains("Unable to open"), "{said}");
        }
        assert!(!fold_shard_file(&path).unwrap_err().contains("u33d"));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // Nothing listens on port 1.
        let url = "http://127.0.0.1:1/tiles/u33d.sqlite.zst";
        let Err(e) = rt.block_on(fetch_if_changed(&crate::tls::http_client_builder().build().unwrap(), url, None)) else {
            panic!("answered")
        };
        let said = format!("{e} {e:?}");
        assert!(!said.contains("u33d"), "{said}");
        assert!(said.contains("Connect"), "the cause is still told: {said}");
    }

    /// Builds a one-row pois table in memory, with or without the
    /// housenumber/street columns, and runs the real query path over it.
    fn poi_tile(with_street_columns: bool) -> Vec<GeocodingResult> {
        let conn = Connection::open_in_memory().expect("open");
        if with_street_columns {
            conn.execute_batch(
                "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
                   city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
                   source TEXT, housenumber TEXT, street TEXT);
                 INSERT INTO pois(name,city,state,country,lat,lng,source,housenumber,street)
                   VALUES('Pinks Hot Dogs','Los Angeles','CA','USA',34.0836,-118.3444,
                          'overture','709','N La Brea Ave');
                 INSERT INTO pois(name,city,state,country,lat,lng,source,housenumber,street)
                   VALUES('Some OSM Place','Los Angeles','CA','USA',34.09,-118.35,'osm',NULL,NULL);",
            )
            .expect("create new-schema tile");
        } else {
            conn.execute_batch(
                "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
                   city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
                   source TEXT);
                 INSERT INTO pois(name,city,state,country,lat,lng,source)
                   VALUES('Pinks Hot Dogs','Los Angeles','CA','USA',34.0836,-118.3444,'overture');",
            )
            .expect("create old-schema tile");
        }
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let limit: i64 = 10;
        let binds: Vec<&dyn rusqlite::ToSql> = vec![&limit];
        query_pois_table(&conn, "1=1", &binds, &mut results, &mut seen, None);
        results
    }

    /// A POI must use its own street when the tile carries one.
    #[test]
    fn poi_rows_use_their_own_street_when_the_tile_has_one() {
        let rows = poi_tile(true);
        let pinks = rows
            .iter()
            .find(|r| r.name.as_deref() == Some("Pinks Hot Dogs"))
            .expect("Pinks row");
        assert_eq!(pinks.address.as_deref(), Some("709 N La Brea Ave"));
    }

    /// OSM rows have no street in the tile; they must stay None so forward()'s
    /// post-pass still fills them from the cell's nearest address.
    #[test]
    fn poi_rows_without_a_street_stay_none_for_the_fallback() {
        let rows = poi_tile(true);
        let osm = rows
            .iter()
            .find(|r| r.name.as_deref() == Some("Some OSM Place"))
            .expect("OSM row");
        assert!(osm.address.is_none(), "must fall through to the derivation");
    }

    /// The compatibility guarantee. Older tiles have no housenumber/street
    /// columns; querying them must still return POIs rather than failing to
    /// prepare and silently dropping every result.
    #[test]
    fn an_old_schema_tile_without_the_street_columns_still_returns_pois() {
        let rows = poi_tile(false);
        assert_eq!(rows.len(), 1, "old-schema tile must still yield its POI");
        assert_eq!(rows[0].name.as_deref(), Some("Pinks Hot Dogs"));
        assert!(rows[0].address.is_none());
        // `text` is the single-line wire format; it must stay "Name, City, State".
        assert_eq!(rows[0].text, "Pinks Hot Dogs, Los Angeles, CA");
    }

    /// Builds N same-named POIs at distinct coordinates in one city: the
    /// Starbucks-in-Modesto shape.
    fn same_name_tile(n: usize) -> Vec<GeocodingResult> {
        let conn = Connection::open_in_memory().expect("open");
        conn.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
               city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
               source TEXT, housenumber TEXT, street TEXT);",
        )
        .expect("create");
        for i in 0..n {
            conn.execute(
                "INSERT INTO pois(name,city,state,country,lat,lng,source) \
                 VALUES('Starbucks','Modesto','CA','USA',?1,?2,'osm')",
                rusqlite::params![37.60 + (i as f64) * 0.01, -121.00 + (i as f64) * 0.01],
            )
            .expect("insert");
        }
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let limit: i64 = 50;
        let binds: Vec<&dyn rusqlite::ToSql> = vec![&limit];
        query_pois_table(&conn, "1=1", &binds, &mut results, &mut seen, None);
        results
    }

    /// A tile holding 36 "Starbucks, Modesto, CA" must return all 36: keying
    /// dedup on the display string alone collapses them to one.
    #[test]
    fn same_named_branches_in_one_city_are_all_returned() {
        assert_eq!(same_name_tile(36).len(), 36);
    }

    /// The case the dedup exists for must still work: the same place reached
    /// through two sources carries the same coordinates from both.
    #[test]
    fn the_same_place_seen_twice_still_collapses() {
        let a = GeocodingResult {
            text: "Starbucks, Modesto, CA".into(),
            lat: 37.6391,
            lng: -120.9969,
            result_type: "poi".into(),
            confidence: 1.5,
            name: Some("Starbucks".into()),
            city: Some("Modesto".into()),
            state: Some("CA".into()),
            postcode: None,
            country: Some("USA".into()),
            address: None,
        };
        let b = GeocodingResult { ..a.clone() };
        assert_eq!(row_dedup_key(&a), row_dedup_key(&b));

        // ...while a branch 1.5 km away is a different row.
        let far = GeocodingResult { lat: 37.6521, ..a.clone() };
        assert_ne!(row_dedup_key(&a), row_dedup_key(&far));
    }

    /// Jitter below the rounding step must NOT split one place into two.
    #[test]
    fn sub_11m_coordinate_jitter_still_collapses() {
        let a = GeocodingResult {
            text: "Togo's, Modesto, CA".into(),
            lat: 37.639100,
            lng: -120.996900,
            result_type: "poi".into(),
            confidence: 1.5,
            name: Some("Togo's".into()),
            city: None,
            state: None,
            postcode: None,
            country: None,
            address: None,
        };
        let jittered = GeocodingResult { lat: 37.639104, lng: -120.996903, ..a.clone() };
        assert_eq!(row_dedup_key(&a), row_dedup_key(&jittered));
    }

    /// Address rows need the same protection: `text` is the street line alone,
    /// so the same street name in two towns must not collapse to one row.
    #[test]
    fn the_same_street_line_in_two_towns_is_two_rows() {
        let modesto = GeocodingResult {
            text: "100 Main St".into(),
            lat: 37.6391,
            lng: -120.9969,
            result_type: "address".into(),
            confidence: 0.8,
            name: None,
            city: Some("Modesto".into()),
            state: Some("CA".into()),
            postcode: None,
            country: Some("USA".into()),
            address: None,
        };
        let turlock = GeocodingResult {
            lat: 37.4947,
            lng: -120.8466,
            city: Some("Turlock".into()),
            ..modesto.clone()
        };
        assert_ne!(row_dedup_key(&modesto), row_dedup_key(&turlock));
    }

    /// OpenAddresses gathers one address from several sources, each with its
    /// own point: Modesto's tile holds "1010 10th Street" three times, up to
    /// 25 m apart (these three). One address in one town is one row.
    #[test]
    fn one_address_from_several_sources_is_one_row() {
        let first = GeocodingResult {
            text: "1010 10th Street".into(),
            lat: 37.6411,
            lng: -121.000273,
            result_type: "address".into(),
            confidence: 0.8,
            name: None,
            city: Some("Modesto".into()),
            state: Some("CA".into()),
            postcode: Some("95354".into()),
            country: Some("USA".into()),
            address: None,
        };
        let second = GeocodingResult { lat: 37.641183, lng: -121.000017, ..first.clone() };
        let third = GeocodingResult { text: "1010 10th street ".into(), lat: 37.641114, lng: -121.000133, ..first.clone() };
        assert_eq!(row_dedup_key(&first), row_dedup_key(&second));
        assert_eq!(row_dedup_key(&first), row_dedup_key(&third));
        // Another number, postcode, state or town is another address.
        for other in [
            GeocodingResult { text: "1012 10th Street".into(), ..first.clone() },
            GeocodingResult { postcode: Some("95350".into()), ..first.clone() },
            GeocodingResult { state: Some("OR".into()), ..first.clone() },
            GeocodingResult { city: Some("Turlock".into()), ..first.clone() },
        ] {
            assert_ne!(row_dedup_key(&first), row_dedup_key(&other), "{other:?}");
        }
        // Naming only its postcode is naming where it is.
        let postcode_only = GeocodingResult { city: None, state: None, ..first.clone() };
        assert_eq!(row_dedup_key(&postcode_only), row_dedup_key(&GeocodingResult { lat: 37.641183, ..postcode_only.clone() }));
        // An address that names nowhere keeps its point in its key.
        let nowhere = GeocodingResult { city: Some(" ".into()), state: None, postcode: Some(String::new()), ..first.clone() };
        assert_ne!(row_dedup_key(&nowhere), row_dedup_key(&GeocodingResult { lat: 37.6521, ..nowhere.clone() }));
        // A place is still its point: two branches of a chain in one town stay two.
        let branch = GeocodingResult { result_type: "poi".into(), ..first.clone() };
        assert_ne!(row_dedup_key(&branch), row_dedup_key(&GeocodingResult { lat: 37.6521, ..branch.clone() }));
    }

    #[test]
    fn join_street_composes_and_drops_the_bare_number() {
        assert_eq!(
            join_street(Some("709".into()), Some("N La Brea Ave".into())).as_deref(),
            Some("709 N La Brea Ave")
        );
        // Non-US order: the number is already inside the street line.
        assert_eq!(
            join_street(None, Some("Dominicusstrasse 44".into())).as_deref(),
            Some("Dominicusstrasse 44")
        );
        // A number with no street is not an address line.
        assert_eq!(join_street(Some("709".into()), None), None);
        assert_eq!(join_street(Some("709".into()), Some("  ".into())), None);
        assert_eq!(join_street(None, None), None);
    }

    /// Whole-region databases from earlier versions sit flat in the geocoding
    /// root, so the purge has to tell them from tiles by name alone.
    #[test]
    fn the_region_purge_takes_regions_and_spares_everything_else() {
        let dir = std::env::temp_dir().join(format!("pgn_purge_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str| std::fs::write(dir.join(n), b"x").unwrap();
        // regions: must go
        for n in ["us-ca.sqlite", "de.sqlite", "gb.sqlite", "us-tx.sqlite.zst"] { mk(n); }
        // everything else: must stay
        for n in ["tile_9q9y.sqlite", "cities-tier1.sqlite", "manifest.json", "notes.sqlite"] { mk(n); }
        std::fs::create_dir_all(dir.join("tiles")).unwrap();
        std::fs::write(dir.join("tiles").join("us-ca.sqlite"), b"x").unwrap();

        purge_retired_region_files(dir.to_str().unwrap());

        let left: std::collections::HashSet<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert!(!left.contains("us-ca.sqlite"), "region must be purged");
        assert!(!left.contains("us-tx.sqlite.zst"), "region archive must be purged");
        assert!(left.contains("tile_9q9y.sqlite"), "tiles must survive");
        assert!(left.contains("cities-tier1.sqlite"), "cities must survive");
        assert!(left.contains("notes.sqlite"), "unrelated data must survive");
        // A region-shaped name inside tiles/ is not top-level and must survive.
        assert!(dir.join("tiles").join("us-ca.sqlite").exists(),
                "the purge must not recurse into subdirectories");
        let _ = std::fs::remove_dir_all(&dir);
    }





    /// Build an in-memory cities tier holding `rows` of
    /// (geoname_id, name, country_code, population).
    fn city_tier(rows: &[(i64, &str, &str, i64)]) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cities (
                 geoname_id INTEGER PRIMARY KEY, name TEXT, ascii_name TEXT,
                 country_code TEXT, admin1 TEXT, population INTEGER,
                 lat REAL, lng REAL, tile_id TEXT, tile_ids TEXT, has_shard INTEGER);
             CREATE VIRTUAL TABLE cities_fts USING fts5(name, ascii_name);",
        )
        .unwrap();
        for (id, name, cc, pop) in rows {
            conn.execute(
                "INSERT INTO cities (geoname_id, name, ascii_name, country_code, admin1,
                                     population, lat, lng, tile_id, tile_ids, has_shard)
                 VALUES (?1, ?2, ?2, ?3, '', ?4, 0.0, 0.0, 'aaaa', '', 0)",
                rusqlite::params![id, name, cc, pop],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cities_fts (rowid, name, ascii_name) VALUES (?1, ?2, ?2)",
                rusqlite::params![id, name],
            )
            .unwrap();
        }
        conn
    }

    /// Clearing the cache must take every tile family, not only `tile_*`:
    /// the enriched POI tiles and the per-city `addr/` shards are between
    /// them the bulk of the cached bytes, and must not survive a clear that
    /// reports success.
    #[test]
    fn clear_cache_takes_poi_tiles_and_city_shards_too() {
        let dir = std::env::temp_dir().join(format!("pgn_clear_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("addr")).unwrap();
        let mk = |p: std::path::PathBuf| std::fs::write(p, b"x").unwrap();
        // every tile family: must go
        mk(dir.join("tile_9q9y.sqlite"));
        mk(dir.join("tile_9q9y.meta"));
        mk(dir.join("poi_9q9y.sqlite"));
        mk(dir.join("poi_9q9y.meta"));
        mk(dir.join("addr").join("5325738.sqlite"));
        // not tiles: must stay
        mk(dir.join("manifest-v4.json"));
        mk(dir.join("cities-tier1.sqlite"));

        let geocoder = TileGeocoder::new(dir.to_str().unwrap().to_string());
        geocoder.clear_cache().unwrap();

        assert!(!dir.join("tile_9q9y.sqlite").exists(), "address tile must go");
        assert!(!dir.join("tile_9q9y.meta").exists(), "address tile sidecar must go");
        assert!(!dir.join("poi_9q9y.sqlite").exists(), "POI tile must go");
        assert!(!dir.join("poi_9q9y.meta").exists(), "POI tile sidecar must go");
        assert!(
            !dir.join("addr").join("5325738.sqlite").exists(),
            "per-city shard must go"
        );
        assert!(dir.join("manifest-v4.json").exists(), "the manifest is not a tile");
        assert!(
            dir.join("cities-tier1.sqlite").exists(),
            "city tiers belong to CityIndex::clear_cache, not here"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The country tier is consulted before the global cascade, so leaving it
    /// behind would let a "cleared" index still answer from cached city data:
    /// `clear_cache` takes both its file and its loaded slot.
    #[test]
    fn clear_cache_takes_the_country_tier_too() {
        let dir = std::env::temp_dir().join(format!("pgn_cityclear_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for n in [
            "cities-tier1.sqlite",
            "cities-tier2.sqlite",
            "cities-tier3.sqlite",
            "cities-country.sqlite",
        ] {
            std::fs::write(dir.join(n), b"x").unwrap();
        }

        let idx = CityIndex::new(dir.to_str().unwrap().to_string());
        *idx.country_tier.lock().unwrap() = Some(city_tier(&[(1, "Delhi", "US", 11_000)]));

        idx.clear_cache().unwrap();

        assert!(
            !dir.join("cities-country.sqlite").exists(),
            "the country tier file must go"
        );
        assert!(!dir.join("cities-tier1.sqlite").exists(), "tier 1 must go");
        assert!(!dir.join("cities-tier3.sqlite").exists(), "tier 3 must go");
        assert!(
            idx.country_tier.lock().unwrap().is_none(),
            "the loaded country slot must be dropped, not just its file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Delhi case: a US-locale device loads the US country tier, which
    /// contains Delhi, CA (pop 11k). Delhi, IN (pop 10M) lives in tier 1.
    /// Filling from the country tier first makes the big city unreachable.
    #[test]
    fn search_ranks_across_tiers_not_country_tier_first() {
        let idx = CityIndex::new("/tmp/pingolin-test-cityindex".to_string());
        *idx.country_tier.lock().unwrap() = Some(city_tier(&[(1, "Delhi", "US", 11_000)]));
        *idx.tier1.lock().unwrap() = Some(city_tier(&[(2, "Delhi", "IN", 10_000_000)]));

        let out = idx.search("delhi".to_string(), 3);
        assert_eq!(out.len(), 2, "both tiers must contribute");
        assert_eq!(out[0].country_code, "IN", "the 10M city must outrank the 11k one");
        assert_eq!(out[1].country_code, "US");
    }

    /// Even at limit=1, the shape where the locale tier can take the only
    /// slot, the ranking has to be able to overrule it.
    #[test]
    fn search_at_limit_one_still_prefers_the_larger_city() {
        let idx = CityIndex::new("/tmp/pingolin-test-cityindex".to_string());
        *idx.country_tier.lock().unwrap() = Some(city_tier(&[(1, "Delhi", "US", 11_000)]));
        *idx.tier1.lock().unwrap() = Some(city_tier(&[(2, "Delhi", "IN", 10_000_000)]));

        let out = idx.search("delhi".to_string(), 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].country_code, "IN");
    }

    /// Locale preference survives a genuine tie: equal population keeps
    /// tier order, and the country tier is queried first.
    #[test]
    fn search_keeps_locale_first_on_a_population_tie() {
        let idx = CityIndex::new("/tmp/pingolin-test-cityindex".to_string());
        *idx.country_tier.lock().unwrap() = Some(city_tier(&[(1, "Springfield", "US", 50_000)]));
        *idx.tier1.lock().unwrap() = Some(city_tier(&[(2, "Springfield", "NZ", 50_000)]));

        let out = idx.search("springfield".to_string(), 5);
        assert_eq!(out[0].country_code, "US", "stable sort must keep the locale tier first");
    }

    /// The country tier duplicates rows that also exist in the globals;
    /// the same city must not appear twice.
    #[test]
    fn search_dedupes_the_same_city_across_tiers() {
        let idx = CityIndex::new("/tmp/pingolin-test-cityindex".to_string());
        *idx.country_tier.lock().unwrap() = Some(city_tier(&[(7, "Austin", "US", 960_000)]));
        *idx.tier1.lock().unwrap() = Some(city_tier(&[(7, "Austin", "US", 960_000)]));

        let out = idx.search("austin".to_string(), 5);
        assert_eq!(out.len(), 1, "same geoname_id must collapse");
    }
}

// ============================================================================
// City index for forward-geocoding hints
// ============================================================================
//
// The TileGeocoder can only forward-search inside tiles already on disk:
// good for "nearby" addresses but useless when the user wants to add a Place
// in a city they've never opened on the map. The CityIndex closes that gap
// without leaking the user's query to the server: small SQLite files of
// city names → (centroid lat/lng, tile_id) ship from the same CDN as the
// tiles. The user types a city name; we look it up locally; the matching
// city's centroid tile_id tells the TileGeocoder exactly which 1 tile to
// fetch. Privacy-equivalent to current reverse-geocoding traffic.
//
// Tiered design:
//   tier 1: cities5000 (≥5K population, ~50K rows, ~3 MB compressed).
//           Lazy-fetched on the first forward-geocoding search. Covers the
//           vast majority of place-creation queries.
//   tier 2: cities1000 *delta* over tier 1 (1K-5K population, ~100K rows,
//           ~1 MB compressed). Lazy-fetched only when tier 1 misses on a
//           non-empty query. Stores rows whose geoname_id is NOT in tier 1,
//           so the two databases never overlap.
//   tier 3: cities500 delta over tiers 1 and 2 (unincorporated communities
//           and small towns, ≥500 population). Lazy-fetched only after a
//           tier 2 miss.
//   country: one file holding the tier 1-3 rows of a single country (the
//            user's locale country), loaded ahead of the global cascade.
//
// Any tier may be missing on disk; `search()` queries whichever tiers
// are loaded and returns whatever's there. Callers (Android / iOS) decide
// when to call `ensure_tier1`/`ensure_tier2`/`ensure_tier3`/
// `ensure_country_tier` based on user activity.

/// Result row for a city/town lookup.
///
/// `tile_id` is the geohash of the city's centroid as known to the matching
/// `TileGeocoder` manifest; callers pass it back into the tile geocoder
/// (which auto-downloads the tile) to refine the search to street level.
#[derive(Clone, Debug, uniffi::Record)]
pub struct CityResult {
    /// GeoNames numeric ID. Stable across cities-tier rebuilds and used
    /// to address per-city addr+POI shards on the CDN
    /// (`<base_url>/addr/<geoname_id>.sqlite.zst`).
    pub geoname_id: i64,
    pub name: String,
    pub ascii_name: String,
    pub country_code: String,
    pub admin1: String,
    pub population: i64,
    pub lat: f64,
    pub lng: f64,
    pub tile_id: String,
    /// Tile IDs that overlap this city's extent, ordered by distance
    /// from the centroid and capped at the build-time max. Lets the
    /// smart-fallback load only the tiles the city actually occupies
    /// instead of the full centroid + 8 geohash neighbors fan-out.
    /// Empty when no manifest tiles intersect the extent (fall back
    /// to centroid + 8 neighbors).
    pub tile_ids: Vec<String>,
    /// True when this city has a per-city addr+POI shard at the CDN
    /// (`addr/<geoname_id>.sqlite.zst`). Lets the smart-fallback skip
    /// the shard-fetch round-trip for cities that wouldn't have one
    /// anyway and go straight to the tile_ids fallback.
    pub has_shard: bool,
    /// The town is called what was typed, in its own language, in English or in
    /// one of the person's ("München" for Munich). `CityIndex::search_ranked`
    /// sets it. The default is for constructors in app code only.
    #[uniffi(default = false)]
    pub called: bool,
    /// Where the town stands in the order (`TownOrder::score`): its size against
    /// its distance and the person's own country, less what its match costs. For
    /// a town called what was typed, 1 is a town of as many people as it is
    /// kilometres away at home, or ten times as many abroad. Set by
    /// `CityIndex::search_ranked`, 0 elsewhere.
    #[uniffi(default = 0.0)]
    pub score: f64,
    /// How its names match what was typed (`TownOrder::rank`): 0 it is called
    /// that, 1 it is called the first words of it, 2 a name of it begins with it
    /// or another of its names is it ("nyc"), 3 its own name holds the first word,
    /// 4 anything else. Set by `CityIndex::search_ranked`.
    #[uniffi(default = 4)]
    pub match_rank: u32,
    /// Where the town stands without what its match costs: its size against its
    /// distance and the person's own country, `score` at rank 0. 1 is a town of as
    /// many people as it is kilometres away at home, or ten times as many abroad.
    /// Set by `CityIndex::search_ranked`, 0 elsewhere.
    #[uniffi(default = 0.0)]
    pub standing: f64,
    /// The name of the region `admin1` stands for: "England" for ENG, "Leinster"
    /// for L, "Bavaria" for 02. From the list's `regions` table; empty where the
    /// list has none (lists made before the table existed) or the region has no name.
    /// Set by `CityIndex::search` and `CityIndex::search_ranked`.
    #[uniffi(default = "")]
    pub admin1_name: String,
    /// What a well-known place is, as its list says ("transport,transport:public,
    /// transport:station,transport:rail", "entertainment,recreation"): a station is
    /// named after a place, and is not it. Set by `CityIndex::search_landmarks`;
    /// empty for a town, and in a list without the column.
    #[uniffi(default = "")]
    pub category: String,
}

/// A town a search found, and where it stands.
struct RankedTown {
    score: f64,
    city: CityResult,
}

impl RankedTown {
    /// By score; the other two keep one order between identical searches.
    fn before(&self, other: &Self) -> bool {
        other
            .score
            .total_cmp(&self.score)
            .then(other.city.population.cmp(&self.city.population))
            .then(self.city.geoname_id.cmp(&other.city.geoname_id))
            .is_lt()
    }
}

/// How long a city list is used before the CDN is asked for a newer one. The
/// lists are rebuilt about once a month, and each names the tiles of its build.
const CITY_LIST_RECHECK_MS: i64 = 7 * 86_400_000;
/// Pause after asking, so that without a connection the question is put once an
/// hour and not once a keystroke.
const CITY_LIST_RETRY_MS: i64 = 3_600_000;
/// Beside the town lists: the manifest's `cities_version` they were last asked
/// about under (`follow_lists_version`).
const CITY_LISTS_VERSION_FILE: &str = "lists-version";

/// Beside each city list: where it came from, and when the CDN last confirmed
/// it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct CityListMeta {
    source: String,
    etag: Option<String>,
    last_modified: Option<String>,
    checked_at_ms: i64,
}

impl CityListMeta {
    fn read(list: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(list.with_extension("meta")).ok()?).ok()
    }

    /// Without its sidecar a list is simply asked about again.
    fn write(&self, list: &Path) {
        let written = serde_json::to_vec(self)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(list.with_extension("meta"), b));
        if let Err(e) = written {
            tracing::debug!("Failed to write a city list's meta sidecar: {}", e);
        }
    }

    /// The sidecar of a list kept from a version that wrote none: it is as old
    /// as its file.
    fn of_file(list: &Path, source: String) -> Option<Self> {
        let modified = std::fs::metadata(list).ok()?.modified().ok()?;
        let since_epoch = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(Self {
            source,
            etag: None,
            last_modified: None,
            checked_at_ms: since_epoch.as_millis() as i64,
        })
    }

    /// Whether to ask. A clock that stepped backwards reads as due: the cost is
    /// one conditional request.
    fn is_due(&self, now_ms: i64) -> bool {
        !(0..CITY_LIST_RECHECK_MS).contains(&now_ms.saturating_sub(self.checked_at_ms))
    }
}

/// Open a city list, if it is one.
fn open_city_list(path: &Path) -> Result<Connection, MobileError> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| MobileError::StorageError(crate::error_text::sql(&e)))?;
    conn.prepare("SELECT geoname_id FROM cities LIMIT 1")
        .map_err(|e| MobileError::StorageError(crate::error_text::sql(&e)))?;
    Ok(conn)
}

/// Unpack a downloaded list beside the place it is for. An error if what
/// arrived is not a city list.
fn stage_city_list(
    path: &Path,
    extension: &str,
    compressed: &[u8],
) -> Result<std::path::PathBuf, MobileError> {
    let data = zstd::decode_all(compressed)
        .map_err(|e| MobileError::StorageError(format!("Decompression failed: {}", e)))?;
    let staged = path.with_extension(extension);
    std::fs::write(&staged, &data).map_err(|e| MobileError::StorageError(e.to_string()))?;
    if let Err(e) = open_city_list(&staged) {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    Ok(staged)
}

/// A list's first download. The sidecar goes last: an interrupted write leaves
/// a list that is asked about again, never an old list taken for a new one.
fn store_city_list(
    path: &Path,
    compressed: &[u8],
    meta: &CityListMeta,
) -> Result<Connection, MobileError> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| MobileError::StorageError(e.to_string()))?;
    }
    let staged = stage_city_list(path, "sqlite.tmp", compressed)?;
    std::fs::rename(&staged, path).map_err(|e| MobileError::StorageError(e.to_string()))?;
    meta.write(path);
    open_city_list(path)
}

/// A newer copy of a list in use: the file, the slot and the sidecar. Dropped
/// when the cache was cleared while it was on its way.
fn replace_city_list(
    path: &Path,
    slot: &Mutex<Option<Connection>>,
    compressed: &[u8],
    meta: &CityListMeta,
) -> Result<(), MobileError> {
    let staged = stage_city_list(path, "sqlite.new", compressed)?;
    let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        let _ = std::fs::remove_file(&staged);
        return Ok(());
    }
    std::fs::rename(&staged, path).map_err(|e| MobileError::StorageError(e.to_string()))?;
    meta.write(path);
    *slot = Some(open_city_list(path)?);
    Ok(())
}

/// The slots of the two lists of well-known places, beside town tiers 1 to 3.
const LANDMARKS_1: u8 = 11;
const LANDMARKS_2: u8 = 12;

/// Local city-name → coordinates index, used as a privacy-preserving "where
/// is this address?" hint before pulling a street-level tile.
///
/// Privacy guarantee: the actual address query never touches the network.
/// The only network traffic is static file downloads from the geocoding CDN,
/// indistinguishable across users. Once the tiers are cached, address search
/// works offline; about once a week a search also asks, in the background,
/// whether the CDN has newer ones.
#[derive(uniffi::Object)]
pub struct CityIndex {
    storage_path: String,
    tier1: Arc<Mutex<Option<Connection>>>,
    tier2: Arc<Mutex<Option<Connection>>>,
    /// Tier 3 = unincorporated communities & small towns (≥500 pop)
    /// not in tier 1 or tier 2. Lazy-fetched only after a tier 2 miss.
    /// Lets queries like "Hickman, CA" (pop ~700) resolve to the right
    /// city instead of the larger same-name Hickmans in KY / NE.
    tier3: Arc<Mutex<Option<Connection>>>,
    /// Per-country fast-path slot: contains tier1+2+3 rows for one
    /// country (the user's locale country) in a single SQLite. Loaded
    /// before the global cascade so a typical "user searches their
    /// own country" query resolves with one ~500 KB-2 MB download
    /// instead of cascading through ~15 MB of global tiers.
    country_tier: Arc<Mutex<Option<Connection>>>,
    /// Shared HTTP client: same connection pool across tier downloads.
    client: reqwest::Client,
    /// Where a tier kept from a version without sidecars came from.
    cdn_url: String,
    /// The well-known places: lists in the town lists' layout,
    /// popularity in the population column. Searched apart from the
    /// towns, by `search_landmarks`.
    landmarks1: Arc<Mutex<Option<Connection>>>,
    landmarks2: Arc<Mutex<Option<Connection>>>,
    /// When each list may next be asked about: the country list, the tiers, then
    /// the two lists of well-known places.
    recheck_at_ms: Mutex<[i64; 6]>,
}

// Private impl
impl CityIndex {
    fn tier_filename(tier: u8) -> &'static str {
        match tier {
            1 => "cities-tier1.sqlite",
            2 => "cities-tier2.sqlite",
            3 => "cities-tier3.sqlite",
            LANDMARKS_1 => "landmarks-1.sqlite",
            LANDMARKS_2 => "landmarks-2.sqlite",
            _ => unreachable!("tier must be 1, 2, 3 or a list of well-known places"),
        }
    }

    fn tier_path(&self, tier: u8) -> std::path::PathBuf {
        Path::new(&self.storage_path).join(Self::tier_filename(tier))
    }

    /// Disk path for the per-country fast-path file. It is not part of the
    /// numbered tier family (`tier_path` panics on anything but 1/2/3), so it
    /// needs its own accessor, shared by the loader and the cache clear so the
    /// two can't name different files.
    fn country_tier_path(&self) -> std::path::PathBuf {
        Path::new(&self.storage_path).join("cities-country.sqlite")
    }

    /// Open a tier's SQLite if its file is on disk. Idempotent: if already
    /// loaded into the slot, returns true without reopening.
    fn try_load_tier(&self, tier: u8) -> bool {
        let slot = match tier {
            1 => &self.tier1,
            2 => &self.tier2,
            3 => &self.tier3,
            LANDMARKS_1 => &self.landmarks1,
            LANDMARKS_2 => &self.landmarks2,
            _ => return false,
        };
        if slot.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            return true;
        }
        let path = self.tier_path(tier);
        if !path.exists() {
            return false;
        }
        match open_city_list(&path) {
            Ok(conn) => {
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
                tracing::debug!("CityIndex tier {} loaded from disk", tier);
                true
            }
            Err(e) => {
                tracing::warn!("CityIndex tier {} load failed: {}", tier, e);
                false
            }
        }
    }

    /// Download a tier blob from the given URL and decompress into the on-
    /// disk slot. zstd-compressed to match the tile pipeline.
    fn download_tier(
        &self,
        tier: u8,
        url: &str,
        rt: &tokio::runtime::Runtime,
    ) -> Result<(), MobileError> {
        let client = &self.client;
        let mut last_err = None;
        let (bytes, etag, last_modified) = rt.block_on(async {
            for attempt in 1..=3 {
                match fetch_if_changed(client, url, None).await {
                    Ok(Fetched::Body { bytes, etag, last_modified, .. }) => {
                        return Ok((bytes, etag, last_modified));
                    }
                    Ok(_) => {
                        tracing::warn!("CityIndex tier {} attempt {}/3: HTTP 404", tier, attempt);
                        last_err = Some("HTTP 404 Not Found".to_string());
                    }
                    Err(e) => {
                        tracing::warn!("CityIndex tier {} attempt {}/3: {:?}", tier, attempt, e);
                        last_err = Some(format!("{:?}", e));
                    }
                }
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(500 * attempt as u64))
                        .await;
                }
            }
            Err(MobileError::NetworkError(
                last_err.unwrap_or_else(|| "unknown error".to_string()),
            ))
        })?;

        let meta = CityListMeta {
            source: url.to_string(),
            etag,
            last_modified,
            checked_at_ms: chrono::Utc::now().timestamp_millis(),
        };
        store_city_list(&self.tier_path(tier), &bytes, &meta)?;
        tracing::info!("CityIndex tier {} downloaded: {} bytes", tier, bytes.len());
        Ok(())
    }

    /// Ask the CDN, in the background, for newer copies of the lists in use:
    /// one conditional request per list per [`CITY_LIST_RECHECK_MS`]. Called by
    /// `search`, because the apps call `ensure_tier*` only for a list they do
    /// not have. Without this a list is kept for good once it is on the device.
    fn recheck_lists(&self) {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let lists = [
            (&self.country_tier, self.country_tier_path()),
            (&self.tier1, self.tier_path(1)),
            (&self.tier2, self.tier_path(2)),
            (&self.tier3, self.tier_path(3)),
            (&self.landmarks1, self.tier_path(LANDMARKS_1)),
            (&self.landmarks2, self.tier_path(LANDMARKS_2)),
        ];
        for (i, (slot, path)) in lists.into_iter().enumerate() {
            if slot.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
                continue;
            }
            let mut recheck_at_ms = self.recheck_at_ms.lock().unwrap_or_else(|e| e.into_inner());
            if now_ms < recheck_at_ms[i] {
                continue;
            }
            recheck_at_ms[i] = now_ms + CITY_LIST_RETRY_MS;
            let meta = CityListMeta::read(&path).or_else(|| {
                // `ensure_country_tier` writes the country list's, whose name
                // does not say which country it is.
                let tier = i as u8;
                (1..=3).contains(&tier)
                    .then(|| format!("{}/cities/{}.zst", self.cdn_url, Self::tier_filename(tier)))
                    .and_then(|source| CityListMeta::of_file(&path, source))
            });
            let Some(meta) = meta else { continue };
            if !meta.is_due(now_ms) {
                recheck_at_ms[i] = meta.checked_at_ms + CITY_LIST_RECHECK_MS;
                continue;
            }
            drop(recheck_at_ms);

            let client = self.client.clone();
            let slot = Arc::clone(slot);
            crate::location::get_shared_runtime().spawn(async move {
                let validators = (meta.etag.is_some() || meta.last_modified.is_some())
                    .then_some((meta.etag.as_deref(), meta.last_modified.as_deref()));
                match fetch_if_changed(&client, &meta.source, validators).await {
                    Ok(Fetched::NotModified { .. }) => {
                        CityListMeta { checked_at_ms: now_ms, ..meta }.write(&path);
                    }
                    Ok(Fetched::Body { bytes, etag, last_modified, .. }) => {
                        let meta = CityListMeta { etag, last_modified, checked_at_ms: now_ms, ..meta };
                        let replaced = tokio::task::spawn_blocking(move || {
                            replace_city_list(&path, &slot, &bytes, &meta)
                        })
                        .await;
                        match replaced {
                            Ok(Ok(())) => tracing::info!("City list {} replaced", i),
                            Ok(Err(e)) => tracing::warn!("City list {} not replaced: {}", i, e),
                            Err(e) => tracing::warn!("City list {} not replaced: {}", i, e),
                        }
                    }
                    Ok(Fetched::Missing) => tracing::debug!("City list {} is not published", i),
                    Err(e) => tracing::debug!("City list {} not checked: {}", i, e),
                }
            });
        }
    }

    /// The lists, a person's own country first: where a town is in two, its row
    /// there is the one kept.
    fn lists(&self) -> [&Mutex<Option<Connection>>; 4] {
        [&self.country_tier, &self.tier1, &self.tier2, &self.tier3]
    }

    /// Each town's region by name, from the first list that names it. Every list
    /// takes the names from the one GeoNames file, so any that has a region says
    /// the same of it.
    fn name_regions(&self, towns: &mut [CityResult]) {
        for list in self.lists() {
            if towns.iter().all(|t| !t.admin1_name.is_empty() || t.admin1.is_empty()) {
                return;
            }
            let list = list.lock().unwrap_or_else(|e| e.into_inner());
            let Some(conn) = list.as_ref() else { continue };
            // An older list has no regions table.
            let Ok(mut stmt) = conn.prepare_cached("SELECT name FROM regions WHERE country_code = ?1 AND admin1 = ?2") else {
                continue;
            };
            for town in towns.iter_mut().filter(|t| t.admin1_name.is_empty() && !t.admin1.is_empty()) {
                if let Ok(name) = stmt.query_row(rusqlite::params![town.country_code, town.admin1], |r| r.get::<_, String>(0)) {
                    town.admin1_name = name;
                }
            }
        }
    }

    /// The best `limit` towns of all loaded lists, best first.
    fn landmark_lists(&self) -> [&Mutex<Option<Connection>>; 2] {
        [&self.landmarks1, &self.landmarks2]
    }

    fn ranked(&self, typed: &str, typing: bool, order: &TownOrder, limit: usize) -> Vec<RankedTown> {
        self.ranked_in(&self.lists(), typed, typing, order, limit)
    }

    /// The best `limit` towns of `lists`, best first.
    fn ranked_in(&self, lists: &[&Mutex<Option<Connection>>], typed: &str, typing: bool, order: &TownOrder, limit: usize) -> Vec<RankedTown> {
        let mut best: Vec<RankedTown> = Vec::new();
        for list in lists {
            let list = list.lock().unwrap_or_else(|e| e.into_inner());
            let Some(conn) = list.as_ref() else { continue };
            for town in Self::search_tier_ranked(conn, typed, typing, order, limit) {
                if best.iter().any(|b| b.city.geoname_id == town.city.geoname_id) {
                    continue;
                }
                let at = best.partition_point(|b| b.before(&town));
                best.insert(at, town);
                // Not cut to `limit` yet: a town cut here would be put back by
                // its row in the next list.
            }
        }
        best.truncate(limit);
        best
    }

    /// The towns `query` names before its first comma, when no row holds all of
    /// its words and one of them is bigger than any that the part after the comma
    /// names; see `search`.
    fn qualified(&self, query: &str, options: &CitySearchOptions, limit: usize) -> Vec<RankedTown> {
        let Some((place, qualifier)) = query.split_once(',') else {
            return Vec::new();
        };
        let Some(order) = TownOrder::new(place, options) else {
            return Vec::new();
        };
        let biggest = |words: &str| {
            let of = |list: &Mutex<Option<Connection>>| {
                let list = list.lock().unwrap_or_else(|e| e.into_inner());
                list.as_ref().and_then(|conn| Self::search_tier(conn, words, 1).first().map(|town| town.population))
            };
            self.lists().into_iter().filter_map(of).max()
        };
        if biggest(place) <= biggest(qualifier).or(Some(0)) {
            return Vec::new();
        }
        let mut found = self.ranked(place, false, &order, limit);
        // It is what comes before the comma that the town is called.
        for town in &mut found {
            town.city.called = false;
            town.city.match_rank = town.city.match_rank.max(1);
        }
        found
    }

    /// Towns whose name is nearly `query`. Only ever asked when nothing is found.
    fn misspelled(&self, query: &str, order: &TownOrder, limit: usize) -> Vec<RankedTown> {
        self.misspelled_in(&self.lists(), query, order, limit)
    }

    fn misspelled_in(&self, lists: &[&Mutex<Option<Connection>>], query: &str, order: &TownOrder, limit: usize) -> Vec<RankedTown> {
        // More than are asked for: they come by size, and are put in order here.
        let page = (limit * 5).max(25) as u32;
        let mut best: Vec<RankedTown> = Vec::new();
        for list in lists {
            let list = list.lock().unwrap_or_else(|e| e.into_inner());
            let Some(conn) = list.as_ref() else { continue };
            for city in Self::search_tier_fuzzy(conn, query, page) {
                if best.iter().any(|b| b.city.geoname_id == city.geoname_id) {
                    continue;
                }
                let score = order.score(REST, &city.country_code, city.population, city.lat, city.lng);
                let town = RankedTown { score, city };
                let at = best.partition_point(|b| b.before(&town));
                best.insert(at, town);
            }
        }
        best.truncate(limit);
        best
    }

    fn ensure_tier(&self, tier: u8, url: &str) -> Result<(), MobileError> {
        if self.try_load_tier(tier) {
            return Ok(());
        }
        let rt = crate::location::get_shared_runtime();
        self.download_tier(tier, url, rt)?;
        if !self.try_load_tier(tier) {
            return Err(MobileError::StorageError(format!(
                "Tier {} downloaded but failed to open",
                tier
            )));
        }
        Ok(())
    }

    /// Zero-result fallback: scan a tier's names for close spellings
    /// (`Misspelling`).
    ///
    /// Only ever called when the FTS query returned nothing, so it cannot
    /// displace a real match: it turns "no results" into "probably this".
    /// Compared against `ascii_name` as well as `name`: "Muenchenstien" is nearly
    /// the one of Münchenstein.
    fn search_tier_fuzzy(conn: &Connection, query: &str, limit: u32) -> Vec<CityResult> {
        let Some(typed) = Misspelling::new(query) else {
            return Vec::new();
        };
        let mut stmt = match conn.prepare("SELECT geoname_id, name, ascii_name FROM cities") {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("CityIndex fuzzy prepare failed: {}", crate::error_text::sql(&e));
                return Vec::new();
            }
        };
        let rows = match stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            Ok(it) => it,
            Err(e) => {
                tracing::warn!("CityIndex fuzzy query failed: {}", crate::error_text::sql(&e));
                return Vec::new();
            }
        };
        // (distance, id): keep the closest few, then fetch them in full.
        let mut hits: Vec<(usize, i64)> = Vec::new();
        for row in rows.flatten() {
            let (id, name, ascii) = row;
            let d = typed.slips(&name).into_iter().chain((ascii != name).then(|| typed.slips(&ascii)).flatten()).min();
            if let Some(d) = d {
                hits.push((d, id));
            }
        }
        if hits.is_empty() {
            return Vec::new();
        }
        // Closest first; population breaks ties once the rows are loaded.
        hits.sort_by_key(|(d, _)| *d);
        hits.truncate(limit as usize * 4);
        let ids: Vec<String> = hits.iter().map(|(_, id)| id.to_string()).collect();
        let sql = format!(
            "SELECT c.geoname_id, c.name, c.ascii_name, c.country_code, c.admin1, \
                    c.population, c.lat, c.lng, c.tile_id, COALESCE(c.tile_ids, ''), \
                    COALESCE(c.has_shard, 0) \
             FROM cities c WHERE c.geoname_id IN ({}) \
             ORDER BY c.population DESC LIMIT {}",
            ids.join(","),
            limit
        );
        let mut stmt = match conn.prepare(&sql) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("CityIndex fuzzy fetch failed: {}", crate::error_text::sql(&e));
                return Vec::new();
            }
        };
        let out = stmt.query_map([], |row| {
            let tile_ids_csv: String = row.get(9).unwrap_or_default();
            let has_shard_int: i64 = row.get(10).unwrap_or(0);
            Ok(CityResult {
                geoname_id: row.get(0)?,
                name: row.get(1)?,
                ascii_name: row.get(2)?,
                country_code: row.get(3)?,
                admin1: row.get(4)?,
                population: row.get(5)?,
                lat: row.get(6)?,
                lng: row.get(7)?,
                tile_id: row.get(8)?,
                tile_ids: if tile_ids_csv.is_empty() {
                    Vec::new()
                } else {
                    tile_ids_csv.split(',').map(str::to_string).collect()
                },
                has_shard: has_shard_int != 0,
                called: false,
                score: 0.0,
                match_rank: u32::from(REST),
                standing: 0.0,
                admin1_name: String::new(),
                category: String::new(),
            })
        });
        match out {
            Ok(it) => it.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The best `limit` towns of one list that `typed` finds, best first.
    fn search_tier_ranked(
        conn: &Connection,
        typed: &str,
        typing: bool,
        order: &TownOrder,
        limit: usize,
    ) -> Vec<RankedTown> {
        let Some(match_expr) = match_expression(typed, typing) else {
            return Vec::new();
        };
        // An older list has no names by language.
        let tagged = conn
            .prepare("SELECT own_names, lang_names FROM cities LIMIT 0")
            .is_ok();
        let names = if tagged { "c.own_names, c.lang_names" } else { "'', ''" };
        let mut stmt = match conn.prepare(&format!(
            "SELECT c.geoname_id, c.name, c.ascii_name, c.country_code, c.admin1, c.population, \
                    c.lat, c.lng, c.tile_id, COALESCE(c.tile_ids, ''), COALESCE(c.has_shard, 0), \
                    c.alt_names, {names} \
             FROM cities_fts f JOIN cities c ON c.geoname_id = f.rowid \
             WHERE cities_fts MATCH ?1"
        )) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("CityIndex ranked search prepare failed: {}", crate::error_text::sql(&e));
                return Vec::new();
            }
        };
        let mut rows = match stmt.query(rusqlite::params![match_expr]) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("CityIndex ranked search failed: {}", crate::error_text::sql(&e));
                return Vec::new();
            }
        };
        let mut best: Vec<RankedTown> = Vec::new();
        loop {
            let row = match rows.next() {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!("CityIndex ranked search stopped: {}", crate::error_text::sql(&e));
                    break;
                }
            };
            let text = |i: usize| row.get_ref(i).ok().and_then(|v| v.as_str().ok()).unwrap_or("");
            let town = Town {
                name: text(1),
                ascii_name: text(2),
                alt_names: text(11),
                own_names: text(12),
                lang_names: text(13),
                country_code: text(3),
                lat: row.get(6).unwrap_or(0.0),
                lng: row.get(7).unwrap_or(0.0),
                population: row.get(5).unwrap_or(0),
            };
            let rank = order.rank(&town);
            let ranked = RankedTown {
                score: order.score(rank, town.country_code, town.population, town.lat, town.lng),
                city: CityResult {
                    geoname_id: row.get(0).unwrap_or(0),
                    name: String::new(),
                    ascii_name: String::new(),
                    country_code: String::new(),
                    admin1: String::new(),
                    population: town.population,
                    lat: town.lat,
                    lng: town.lng,
                    tile_id: String::new(),
                    tile_ids: Vec::new(),
                    has_shard: row.get::<_, i64>(10).unwrap_or(0) != 0,
                    called: rank == 0,
                    score: 0.0,
                    match_rank: u32::from(rank),
                    standing: 0.0,
                    admin1_name: String::new(),
                    category: String::new(),
                },
            };
            // Thousands of rows hold "san"; a page of them is kept.
            let at = best.partition_point(|b| b.before(&ranked));
            if at >= limit {
                continue;
            }
            let mut ranked = ranked;
            ranked.city.name = town.name.to_string();
            ranked.city.ascii_name = town.ascii_name.to_string();
            ranked.city.country_code = town.country_code.to_string();
            ranked.city.admin1 = text(4).to_string();
            ranked.city.tile_id = text(8).to_string();
            ranked.city.tile_ids = text(9).split(',').filter(|id| !id.is_empty()).map(str::to_string).collect();
            best.insert(at, ranked);
            best.truncate(limit);
        }
        best
    }

    /// Run a city query against a single tier connection. The FTS5 table is
    /// `cities_fts(name, ascii_name, alt_names, admin1, country_code)`; each
    /// word of the query is one quoted term (`city_match_expr`). Results sort
    /// by population so "Paris, France" beats "Paris, TX" for an unqualified
    /// query.
    fn search_tier(conn: &Connection, query: &str, limit: u32) -> Vec<CityResult> {
        let Some(match_expr) = city_match_expr(query) else {
            return Vec::new();
        };

        let mut stmt = match conn.prepare(
            r#"
            SELECT c.geoname_id, c.name, c.ascii_name, c.country_code,
                   c.admin1, c.population, c.lat, c.lng, c.tile_id,
                   COALESCE(c.tile_ids, ''),
                   COALESCE(c.has_shard, 0)
            FROM cities_fts f
            JOIN cities c ON c.geoname_id = f.rowid
            WHERE cities_fts MATCH ?1
            ORDER BY c.population DESC
            LIMIT ?2
            "#,
        ) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("CityIndex search prepare failed: {}", crate::error_text::sql(&e));
                return Vec::new();
            }
        };

        let rows = stmt.query_map(rusqlite::params![match_expr, limit], |row| {
            let tile_ids_csv: String = row.get(9).unwrap_or_default();
            let has_shard_int: i64 = row.get(10).unwrap_or(0);
            Ok(CityResult {
                geoname_id: row.get(0)?,
                name: row.get(1)?,
                ascii_name: row.get(2)?,
                country_code: row.get(3)?,
                admin1: row.get(4)?,
                population: row.get(5)?,
                lat: row.get(6)?,
                lng: row.get(7)?,
                tile_id: row.get(8)?,
                tile_ids: if tile_ids_csv.is_empty() {
                    Vec::new()
                } else {
                    tile_ids_csv.split(',').map(str::to_string).collect()
                },
                has_shard: has_shard_int != 0,
                called: false,
                score: 0.0,
                match_rank: u32::from(REST),
                standing: 0.0,
                admin1_name: String::new(),
                category: String::new(),
            })
        });

        match rows {
            Ok(it) => it.filter_map(Result::ok).collect(),
            Err(e) => {
                tracing::warn!("CityIndex search failed: {}", crate::error_text::sql(&e));
                Vec::new()
            }
        }
    }
}

#[uniffi::export]
impl CityIndex {
    /// Create a new city index rooted at `storage_path`. Files persist
    /// across launches, so subsequent constructions reuse downloaded data.
    #[uniffi::constructor]
    pub fn new(storage_path: String) -> Self {
        let me = Self {
            storage_path,
            tier1: Arc::new(Mutex::new(None)),
            tier2: Arc::new(Mutex::new(None)),
            tier3: Arc::new(Mutex::new(None)),
            country_tier: Arc::new(Mutex::new(None)),
            client: crate::tls::http_client_builder()
                .timeout(std::time::Duration::from_secs(60))
                .connect_timeout(std::time::Duration::from_secs(15))
                .build()
                .unwrap_or_default(),
            cdn_url: CDN_URL.to_string(),
            landmarks1: Arc::new(Mutex::new(None)),
            landmarks2: Arc::new(Mutex::new(None)),
            recheck_at_ms: Mutex::new([0; 6]),
        };
        // Warm every slot from disk if its file is already cached. Free.
        me.try_load_tier(1);
        me.try_load_tier(2);
        me.try_load_tier(3);
        // Country slot is fed only via ensure_country_tier: its file
        // path is locale-dependent so we can't blind-load it here.
        me
    }

    /// Whether tier 1 (cities5000) is currently available locally.
    pub fn is_tier1_loaded(&self) -> bool {
        self.tier1.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Whether tier 2 (cities1000-delta) is currently available locally.
    pub fn is_tier2_loaded(&self) -> bool {
        self.tier2.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Whether tier 3 (cities500-delta over tier 1+2) is loaded.
    pub fn is_tier3_loaded(&self) -> bool {
        self.tier3.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Ensure tier 1 is on disk and loaded. Downloads from `url` if not.
    /// Call this lazily when the user first opens the address-search UI.
    pub fn ensure_tier1(&self, url: String) -> Result<(), MobileError> {
        self.ensure_tier(1, &url)
    }

    /// Ensure tier 2 is on disk and loaded. Call this only after tier 1
    /// has returned no matches for a non-empty query: paying for tier 2
    /// when most users will never need it would waste bandwidth.
    pub fn ensure_tier2(&self, url: String) -> Result<(), MobileError> {
        self.ensure_tier(2, &url)
    }

    /// Ensure tier 3 is on disk and loaded. Call this only after tier 2
    /// has returned no matches for a non-empty query: small-community
    /// data is the rarest miss path, so the bandwidth cost should land
    /// on the few users who actually type one in.
    pub fn ensure_tier3(&self, url: String) -> Result<(), MobileError> {
        self.ensure_tier(3, &url)
    }

    /// Whether the per-country fast-path tier is loaded.
    pub fn is_country_tier_loaded(&self) -> bool {
        self.country_tier.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Ensure the per-country fast-path file is on disk and loaded.
    /// `url` is `<base>/cities/by-country/<cc>.sqlite.zst`. Returns
    /// `Ok(false)` on a soft miss (404: country has no file) so the
    /// caller can fall through to the global tier cascade. Idempotent.
    pub fn ensure_country_tier(&self, url: String) -> Result<bool, MobileError> {
        if self.is_country_tier_loaded() {
            return Ok(true);
        }
        tracing::info!("ensure_country_tier: not loaded, resolving");
        let path = self.country_tier_path();
        // On disk from a prior session. The file's name does not say which
        // country it is; its sidecar does, and one without a sidecar is taken
        // to be this country's until the next recheck.
        let meta = CityListMeta::read(&path);
        if path.exists() && meta.as_ref().is_none_or(|m| m.source == url) {
            match open_city_list(&path) {
                Ok(conn) => {
                    if meta.is_none() {
                        if let Some(meta) = CityListMeta::of_file(&path, url) {
                            meta.write(&path);
                        }
                    }
                    *self.country_tier.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
                    return Ok(true);
                }
                Err(e) => {
                    tracing::warn!("country tier load failed: {}", e);
                    // Fall through to re-download.
                    let _ = std::fs::remove_file(&path);
                }
            }
        }

        let rt = crate::location::get_shared_runtime();
        let (bytes, etag, last_modified) =
            match rt.block_on(fetch_if_changed(&self.client, &url, None))? {
                Fetched::Body { bytes, etag, last_modified, .. } => (bytes, etag, last_modified),
                _ => {
                    tracing::debug!("country tier 404 at {}, soft miss", url);
                    return Ok(false);
                }
            };
        let meta = CityListMeta {
            source: url,
            etag,
            last_modified,
            checked_at_ms: chrono::Utc::now().timestamp_millis(),
        };
        let conn = store_city_list(&path, &bytes, &meta)?;
        *self.country_tier.lock().unwrap_or_else(|e| e.into_inner()) = Some(conn);
        tracing::debug!("country tier loaded ({} bytes) from {}", bytes.len(), meta.source);
        Ok(true)
    }

    /// Search every loaded tier for cities matching `query`. Returns up
    /// to `limit` results, ranked by population ACROSS tiers. De-duped by
    /// geoname_id (each global tier excludes higher tiers' IDs at build
    /// time, but the country tier's rows overlap with the globals).
    ///
    /// Every loaded tier is queried in full and the union is ranked. The
    /// obvious cheaper shape (fill from the country tier, then top up
    /// from tier 1 only if slots remain) is what makes `"delhi"` from a
    /// US device return Delhi, CA and never Delhi, IN: the locale tier
    /// fills every slot, so the population ordering `search_tier`
    /// carefully applies cannot see across tiers to overrule it.
    ///
    /// The sort is stable, so cities with equal population keep tier
    /// order; the locale's own file still wins a genuine tie.
    pub fn search(&self, query: String, limit: u32) -> Vec<CityResult> {
        let mut combined = Vec::new();
        // Which tiers are actually open. A city hint that resolves nowhere looks
        // identical from the UI whether the index had NO tier loaded or simply
        // held no match, and those are opposite faults (a load/plumbing failure
        // versus a data one). Logged once per city lookup, without the query text.
        let tiers_open = |slot: &Mutex<Option<Connection>>| -> bool {
            slot.lock().map(|g| g.is_some()).unwrap_or(false)
        };
        tracing::info!(
            country = tiers_open(&self.country_tier),
            tier1 = tiers_open(&self.tier1),
            tier2 = tiers_open(&self.tier2),
            tier3 = tiers_open(&self.tier3),
            tokens = query.split_whitespace().count(),
            "CityIndex::search"
        );
        let mut seen_ids: std::collections::HashSet<i64> =
            std::collections::HashSet::new();
        // Country tier first so it wins ties; the others still get asked.
        let slots = [&self.country_tier, &self.tier1, &self.tier2, &self.tier3];
        for slot in slots {
            if let Some(conn) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                // Ask each tier for a full page, not just the shortfall:
                // a tier's best row has to be able to outrank one already
                // collected from an earlier tier.
                for r in Self::search_tier(conn, &query, limit) {
                    if seen_ids.insert(r.geoname_id) {
                        combined.push(r);
                    }
                }
            }
        }
        // A qualifier the index does not hold must not empty the list: "Paris,
        // France" asks for a row carrying "france", and none does (the country
        // is "FR"). Then the part before the first comma is the place, but only
        // when it names a bigger town than the part after it does:
        // - "Portland, Oregon": Portland is bigger than Oregon City, so
        //   "Oregon" qualifies it.
        // - "Hollywood, Los Angeles": Los Angeles is bigger than Hollywood, FL,
        //   so Hollywood is a place IN Los Angeles. The list stays empty and the
        //   apps go on to search Los Angeles's own tiles for it; a town row
        //   would stop them, since their SmartSearch returns as soon as the
        //   town index answers.
        // Decided over all tiers together, so "Paris, TX" found in the country
        // tier is never joined by the Paris, France that tier 1 would fall back
        // to.
        if combined.is_empty() {
            if let Some((place, qualifier)) = query.split_once(',') {
                let mut places = Vec::new();
                let mut qualifier_top = 0;
                for slot in slots {
                    if let Some(conn) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        places.extend(Self::search_tier(conn, place, limit));
                        // Sorted by population: the first row is the biggest.
                        if let Some(top) = Self::search_tier(conn, qualifier, 1).first() {
                            qualifier_top = qualifier_top.max(top.population);
                        }
                    }
                }
                if places.iter().any(|r| r.population > qualifier_top) {
                    for r in places {
                        if seen_ids.insert(r.geoname_id) {
                            combined.push(r);
                        }
                    }
                }
            }
        }
        // Typo fallback, and only that: it runs when the exact pass found
        // nothing at all, so a real match is never displaced by a guess.
        // "modseto" is a transposition away from Modesto and would otherwise
        // return an empty list.
        if combined.is_empty() {
            for slot in slots {
                if let Some(conn) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    for r in Self::search_tier_fuzzy(conn, &query, limit) {
                        if seen_ids.insert(r.geoname_id) {
                            combined.push(r);
                        }
                    }
                }
            }
        }
        combined.sort_by(|a, b| b.population.cmp(&a.population));
        combined.truncate(limit as usize);
        tracing::info!(rows = combined.len(), "CityIndex::search done");
        self.name_regions(&mut combined);
        self.recheck_lists();
        combined
    }

    /// The town lists the manifest names (`TileGeocoder::cities_version`). When
    /// it is not the version the lists here were last checked under, each one
    /// is asked about again at its next search instead of up to a week later
    /// (`CITY_LIST_RECHECK_MS`): lists from before a publish can rank a name
    /// otherwise than the new ones. The web fetches its lists again on the
    /// same field. The lists of well-known places are not in it.
    pub fn follow_lists_version(&self, version: String) {
        if version.is_empty() {
            return;
        }
        let path = Path::new(&self.storage_path).join(CITY_LISTS_VERSION_FILE);
        if std::fs::read_to_string(&path).is_ok_and(|v| v == version) {
            return;
        }
        let lists = [self.country_tier_path(), self.tier_path(1), self.tier_path(2), self.tier_path(3)];
        let mut recheck_at_ms = self.recheck_at_ms.lock().unwrap_or_else(|e| e.into_inner());
        for (i, list) in lists.iter().enumerate() {
            let tier = i as u8;
            let meta = CityListMeta::read(list).or_else(|| {
                (1..=3)
                    .contains(&tier)
                    .then(|| format!("{}/cities/{}.zst", self.cdn_url, Self::tier_filename(tier)))
                    .and_then(|source| CityListMeta::of_file(list, source))
            });
            if let Some(mut meta) = meta {
                meta.checked_at_ms = 0;
                meta.write(list);
            }
            recheck_at_ms[i] = 0;
        }
        drop(recheck_at_ms);
        if let Err(e) = std::fs::write(&path, &version) {
            tracing::debug!("Failed to note the town lists' version: {}", e);
        }
    }

    /// The towns a search finds, best first: how well a name of the town matches
    /// against its size, its distance and the person's own country
    /// (town_search.rs).
    ///
    /// The rows are in the order to show. `search` gives them by size alone, for
    /// a caller that orders them itself.
    /// Ensure a list of well-known places is on disk and open, downloading it from
    /// `url` if not: `tier` 1 holds those of popularity 15,000 and up, 2 those of
    /// 10,000 to 14,999 (compact-v1/landmarks/landmarks-<tier>.sqlite.zst). Kept and
    /// rechecked like the town lists.
    pub fn ensure_landmarks(&self, tier: u8, url: String) -> Result<(), MobileError> {
        match tier {
            1 => self.ensure_tier(LANDMARKS_1, &url),
            2 => self.ensure_tier(LANDMARKS_2, &url),
            _ => Err(MobileError::InvalidInput(format!("no list of well-known places {tier}"))),
        }
    }

    /// Open a list of well-known places (1 or 2) that is already on disk, never
    /// downloading it: true when it is open. On a metered network the apps open
    /// a list fetched on an unmetered one this way, where `ensure_landmarks` would
    /// download a missing one.
    pub fn open_landmarks(&self, tier: u8) -> bool {
        match tier {
            1 => self.try_load_tier(LANDMARKS_1),
            2 => self.try_load_tier(LANDMARKS_2),
            _ => false,
        }
    }

    /// Whether a list of well-known places (1 or 2) is open.
    pub fn is_landmarks_loaded(&self, tier: u8) -> bool {
        match tier {
            1 => self.landmarks1.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            2 => self.landmarks2.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            _ => false,
        }
    }

    /// The well-known places a search finds ("eiffel tower", "tour eiffel"), best
    /// first, by the town search's rule with each place's popularity for a town's
    /// population; with `options.nearly`, those nearly called it when none is. Only
    /// the lists of well-known places are searched, never the towns. A result's
    /// `admin1_name` is where it is: its locality, else its region ("Paris"); its
    /// `tile_id` the area file it stands in.
    pub fn search_landmarks(&self, query: String, limit: u32, options: CitySearchOptions) -> Vec<CityResult> {
        let limit = limit as usize;
        let lists = self.landmark_lists();
        let Some(order) = TownOrder::new(&query, &options) else { return Vec::new() };
        let mut found = self.ranked_in(&lists, &query, options.typing, &order, limit);
        if found.is_empty() && options.nearly {
            found = self.misspelled_in(&lists, &query, &order, limit);
        }
        let mut places: Vec<CityResult> = found
            .into_iter()
            .map(|town| {
                let city = town.city;
                let standing = order.score(0, &city.country_code, city.population, city.lat, city.lng);
                CityResult { score: town.score, standing, ..city }
            })
            .collect();
        for list in lists {
            let list = list.lock().unwrap_or_else(|e| e.into_inner());
            let Some(conn) = list.as_ref() else { continue };
            if let Ok(mut stmt) = conn.prepare_cached("SELECT locality, region FROM cities WHERE geoname_id = ?1") {
                for place in places.iter_mut().filter(|p| p.admin1_name.is_empty()) {
                    if let Ok((locality, region)) = stmt.query_row([place.geoname_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                        place.admin1_name = if locality.is_empty() { region } else { locality };
                    }
                }
            }
            // Apart, so that a list without the column still says where a place is.
            if let Ok(mut stmt) = conn.prepare_cached("SELECT category FROM cities WHERE geoname_id = ?1") {
                for place in places.iter_mut().filter(|p| p.category.is_empty()) {
                    if let Ok(category) = stmt.query_row([place.geoname_id], |r| r.get::<_, Option<String>>(0)) {
                        place.category = category.unwrap_or_default();
                    }
                }
            };
        }
        self.recheck_lists();
        places
    }

    pub fn search_ranked(&self, query: String, limit: u32, options: CitySearchOptions) -> Vec<CityResult> {
        let limit = limit as usize;
        let mut found = Vec::new();
        let order = TownOrder::new(&query, &options);
        if let Some(order) = &order {
            found = self.ranked(&query, options.typing, order, limit);
            if found.is_empty() {
                found = self.qualified(&query, &options, limit);
            }
            // Not while a list still to be fetched may have a town called it.
            if found.is_empty() && options.nearly {
                found = self.misspelled(&query, order, limit);
            }
        }
        tracing::info!(rows = found.len(), "CityIndex::search_ranked done");
        let mut towns: Vec<CityResult> = found
            .into_iter()
            .map(|town| {
                let city = town.city;
                let standing = order
                    .as_ref()
                    .map_or(0.0, |order| order.score(0, &city.country_code, city.population, city.lat, city.lng));
                CityResult { score: town.score, standing, ..city }
            })
            .collect();
        self.name_regions(&mut towns);
        self.recheck_lists();
        towns
    }

    /// Drop every tier file from disk and from memory: the three global tiers
    /// AND the per-country fast-path file. Useful for "Clear cache" in
    /// Settings → Storage.
    pub fn clear_cache(&self) -> Result<(), MobileError> {
        *self.tier1.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.tier2.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.tier3.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // The country slot is loaded ahead of the global cascade, so leaving it
        // behind means a "cleared" cache still answers from cached city data.
        *self.country_tier.lock().unwrap_or_else(|e| e.into_inner()) = None;
        for path in [
            self.tier_path(1),
            self.tier_path(2),
            self.tier_path(3),
            self.country_tier_path(),
        ] {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| MobileError::StorageError(e.to_string()))?;
            }
            for beside in ["meta", "sqlite.tmp", "sqlite.new"] {
                let _ = std::fs::remove_file(path.with_extension(beside));
            }
        }
        Ok(())
    }
}


#[cfg(test)]
mod hyphen_boundary_tests {
    use super::*;

    /// "in n out" finds nothing without the fold: the indexed name separates
    /// its words with hyphens, so the space-delimited word-boundary pattern
    /// for the single-letter token never matches.
    #[test]
    fn a_single_letter_token_matches_across_a_hyphen() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE poi_index (tile_id TEXT, poi_norm TEXT);
             INSERT INTO poi_index VALUES ('9q9y','in-n-out burger');
             INSERT INTO poi_index VALUES ('9q9y','burger king');",
        )
        .unwrap();
        let words = crate::tile_search::words("in n out");
        let (cond, binds) = crate::tile_search::like_condition(&crate::tile_search::like_column("poi_norm"), &words.tokens, &[], false);
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
        let n: i64 = conn.query_row(&format!("SELECT count(*) FROM poi_index WHERE {cond}"), &refs[..], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "in-n-out burger must match the tokens in / n / out");
    }

    /// The fold must not make a boundary token match inside
    /// a word, which is the reason boundaries exist.
    #[test]
    fn folding_hyphens_does_not_match_mid_word() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE poi_index (tile_id TEXT, poi_norm TEXT);
             INSERT INTO poi_index VALUES ('x','antinuclear centre');",
        )
        .unwrap();
        let words = crate::tile_search::words("n");
        let (cond, binds) = crate::tile_search::like_condition(&crate::tile_search::like_column("poi_norm"), &words.tokens, &[], false);
        let refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(|b| b as &dyn rusqlite::ToSql).collect();
        let n: i64 = conn.query_row(&format!("SELECT count(*) FROM poi_index WHERE {cond}"), &refs[..], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "'n' must not match inside 'antinuclear'");
    }
}

#[cfg(test)]
mod typo_tests {
    use super::*;

    /// A dropped letter, the common shape. Nothing else tolerates it, so the
    /// fuzzy pass is the only thing that can match it.
    #[test]
    fn a_dropped_letter_is_one_edit() {
        assert_eq!(osa_distance_within("starbcks", "starbucks", 2), Some(1));
    }

    /// Why OSA and not plain Levenshtein: a transposition is one of the most
    /// common typos, and plain Levenshtein charges two for it.
    #[test]
    fn a_transposition_costs_one_not_two() {
        assert_eq!(osa_distance_within("modseto", "modesto", 2), Some(1));
    }

    #[test]
    fn unrelated_words_are_rejected_within_budget() {
        assert_eq!(osa_distance_within("starbcks", "walmart", 2), None);
        assert_eq!(osa_distance_within("modseto", "stockton", 2), None);
    }

    /// The budget must not fire on short input, where almost everything is
    /// one edit from something else.
    #[test]
    fn short_queries_get_no_typo_budget() {
        assert_eq!(typo_budget(3), 0);
        assert_eq!(typo_budget(4), 1);
        assert_eq!(typo_budget(6), 1);
        assert_eq!(typo_budget(7), 2);
        // "mart" -> "cart" is one edit; the budget allows it only because the
        // fallback runs when nothing matched at all.
        assert_eq!(osa_distance_within("mart", "cart", 1), Some(1));
    }

    /// Apostrophes are deleted, not split, matching the exact path's
    /// normalisation, so "togos" is one edit from "Togo's", not three.
    #[test]
    fn apostrophe_normalisation_keeps_possessives_close() {
        let norm = "Togo's".to_lowercase().replace('\'', "");
        assert_eq!(norm, "togos");
        assert_eq!(osa_distance_within("togo", &norm, 1), Some(1));
    }

    /// Early abandonment must not change the answer, only the cost.
    #[test]
    fn a_too_small_budget_returns_none_not_a_wrong_distance() {
        assert_eq!(osa_distance_within("starbcks", "starbucks", 0), None);
        assert_eq!(osa_distance_within("kitten", "sitting", 2), None);
        assert_eq!(osa_distance_within("kitten", "sitting", 3), Some(3));
    }

    #[test]
    fn empty_and_length_mismatch_are_handled() {
        assert_eq!(osa_distance_within("", "", 0), Some(0));
        assert_eq!(osa_distance_within("abc", "", 2), None);
        assert_eq!(osa_distance_within("abc", "", 3), Some(3));
    }
}

#[cfg(test)]
mod proximity_tests {
    use super::*;

    fn tile_with(rows: &[(&str, f64, f64)]) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
               city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
               source TEXT, housenumber TEXT, street TEXT);",
        )
        .unwrap();
        for (n, la, ln) in rows {
            conn.execute(
                "INSERT INTO pois(name,city,state,country,lat,lng,source) \
                 VALUES(?1,'Modesto','CA','USA',?2,?3,'osm')",
                rusqlite::params![n, la, ln],
            )
            .unwrap();
        }
        conn
    }

    /// The case this exists for: with a LIMIT smaller than the match count and
    /// no ordering, the rows returned are an arbitrary slice, which the
    /// caller's viewport clamp then throws away.
    #[test]
    fn a_limit_returns_the_nearest_rows_not_an_arbitrary_slice() {
        // Inserted far-first so rowid order is the wrong order.
        let conn = tile_with(&[
            ("Starbucks", 45.0, -122.0),   // Portland, ~1000 km
            ("Starbucks", 40.0, -120.0),   // ~270 km
            ("Starbucks", 37.6400, -120.9970), // Modesto, ~10 m
        ]);
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let limit: i64 = 1;
        let binds: Vec<&dyn rusqlite::ToSql> = vec![&limit];
        query_pois_table(&conn, "1=1", &binds, &mut results, &mut seen,
                         Some((37.6391, -120.9969)));
        assert_eq!(results.len(), 1);
        assert!((results[0].lat - 37.6400).abs() < 1e-6,
                "expected the Modesto row, got lat {}", results[0].lat);
    }

    /// No focus means no ORDER BY clause at all, so a caller with no proximity
    /// context pays nothing for it.
    #[test]
    fn no_focus_means_no_ordering_clause() {
        assert_eq!(order_by_distance(None), "");
        assert!(order_by_distance(Some((37.6391, -120.9969))).contains("ORDER BY"));
    }

    /// Longitude must be scaled by cos(lat), or the ordering skews east-west
    /// away from the equator.
    #[test]
    fn longitude_is_weighted_by_latitude() {
        // At 60N a degree of longitude is about half a degree of latitude.
        let far_north = order_by_distance(Some((60.0, 0.0)));
        assert!(far_north.contains("0.500000"), "expected cos(60)=0.5 scaling, got {far_north}");
        // At the equator it is unscaled.
        assert!(order_by_distance(Some((0.0, 0.0))).contains("1.000000"));
    }

    /// A pole must not collapse the longitude term to zero and make every
    /// meridian equidistant.
    #[test]
    fn the_pole_does_not_divide_the_world_into_one_column() {
        let polar = order_by_distance(Some((90.0, 0.0)));
        assert!(polar.contains("0.010000"), "expected the clamp, got {polar}");
    }
}

#[cfg(test)]
mod fuzzy_poi_tests {
    use super::*;

    /// The fallback must return the nearest close-spelling, not an arbitrary
    /// one: unordered, a far-away match can come back while a nearby branch
    /// goes unmentioned, and the caller's viewport clamp then deletes the
    /// lot.
    #[test]
    fn the_typo_fallback_returns_the_nearest_match_first() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
               city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
               source TEXT, housenumber TEXT, street TEXT);",
        )
        .unwrap();
        // Inserted far-first so rowid order is the wrong order.
        for (la, ln) in [(37.7861, -121.2539), (37.7119, -120.9579), (37.6399, -121.0008)] {
            conn.execute(
                "INSERT INTO pois(name,city,state,country,lat,lng,source) \
                 VALUES('Starbucks','Modesto','CA','USA',?1,?2,'osm')",
                rusqlite::params![la, ln],
            )
            .unwrap();
        }
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        fuzzy_pois_in_tile(&conn, "starbcks", 8, &mut results, &mut seen,
                           Some((37.6391, -120.9969)));
        assert!(!results.is_empty(), "typo must still match");
        assert!((results[0].lat - 37.6399).abs() < 1e-6,
                "nearest must lead, got lat {}", results[0].lat);
    }

    #[test]
    fn a_typo_finds_the_poi_when_the_exact_pass_found_nothing() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
               city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
               source TEXT, housenumber TEXT, street TEXT);
             INSERT INTO pois(name,city,state,country,lat,lng,source)
               VALUES('Starbucks','Modesto','CA','USA',37.64,-121.00,'osm');
             INSERT INTO pois(name,city,state,country,lat,lng,source)
               VALUES('Walmart','Modesto','CA','USA',37.65,-121.01,'osm');",
        )
        .unwrap();
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        fuzzy_pois_in_tile(&conn, "starbcks", 8, &mut results, &mut seen, None);
        assert_eq!(results.len(), 1, "expected the Starbucks row, got {:?}",
                   results.iter().map(|r| r.name.clone()).collect::<Vec<_>>());
        assert_eq!(results[0].name.as_deref(), Some("Starbucks"));
    }

    /// A number typed is never nearly another: "1311 union street" offered the
    /// place called 1901 Union Street. A word around the number may still be
    /// misspelt, and the space before it left out.
    #[test]
    fn a_number_typed_is_never_nearly_another() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
               city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
               source TEXT, housenumber TEXT, street TEXT);
             INSERT INTO pois(name,city,state,country,lat,lng,source) VALUES
               ('1901 Union Street','San Francisco','CA','USA',37.7981,-122.4307,'overture'),
               ('Pier 39','San Francisco','CA','USA',37.8087,-122.4098,'overture'),
               ('Studio 54','New York','NY','USA',40.7637,-73.9832,'overture'),
               ('7-Eleven','Modesto','CA','USA',37.64,-121.0,'overture');",
        )
        .unwrap();
        let fuzzy = |q: &str| -> Vec<String> {
            let mut results = Vec::new();
            let mut seen = std::collections::HashSet::new();
            fuzzy_pois_in_tile(&conn, q, 8, &mut results, &mut seen, None);
            results.into_iter().filter_map(|r| r.name).collect()
        };
        assert!(fuzzy("1311 union street").is_empty(), "another house");
        assert!(fuzzy("pier 93").is_empty());
        assert!(fuzzy("studio 45").is_empty());
        assert_eq!(fuzzy("1901 unoin street"), ["1901 Union Street"]);
        assert_eq!(fuzzy("peir 39"), ["Pier 39"]);
        assert_eq!(fuzzy("pier39"), ["Pier 39"]);
        assert_eq!(fuzzy("7 elevn"), ["7-Eleven"]);
    }
}

#[cfg(test)]
mod tile_generation_tests {
    use super::*;

    /// Three tile generations are in the wild simultaneously. Naming a column a
    /// tile lacks makes `prepare` fail, and a failed prepare in this path is
    /// swallowed, which silently drops every POI for that tile. Adding a
    /// column without extending the fallback ladder breaks the generation that
    /// lacks it; these cases pin all three.
    fn tile(gen: u8) -> Vec<GeocodingResult> {
        let conn = Connection::open_in_memory().unwrap();
        let ddl = match gen {
            3 => "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
                    city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
                    source TEXT, housenumber TEXT, street TEXT, postcode TEXT);
                  INSERT INTO pois(name,city,state,country,lat,lng,source,housenumber,street,postcode)
                    VALUES('Starbucks','Modesto','CA','USA',37.64,-121.0,'overture','3401','Dale Rd','95356');",
            2 => "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
                    city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
                    source TEXT, housenumber TEXT, street TEXT);
                  INSERT INTO pois(name,city,state,country,lat,lng,source,housenumber,street)
                    VALUES('Starbucks','Modesto','CA','USA',37.64,-121.0,'overture','3401','Dale Rd');",
            _ => "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT,
                    city TEXT, state TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL,
                    source TEXT);
                  INSERT INTO pois(name,city,state,country,lat,lng,source)
                    VALUES('Starbucks','Modesto','CA','USA',37.64,-121.0,'osm');",
        };
        conn.execute_batch(ddl).unwrap();
        let mut results = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let limit: i64 = 10;
        let binds: Vec<&dyn rusqlite::ToSql> = vec![&limit];
        query_pois_table(&conn, "1=1", &binds, &mut results, &mut seen, None);
        results
    }

    #[test]
    fn generation_3_gives_street_and_postcode() {
        let r = tile(3);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].address.as_deref(), Some("3401 Dale Rd"));
        assert_eq!(r[0].postcode.as_deref(), Some("95356"));
    }

    /// Street columns present, postcode absent. It must still yield the
    /// street, not fall through to the oldest shape.
    #[test]
    fn generation_2_still_gives_its_street() {
        let r = tile(2);
        assert_eq!(r.len(), 1, "generation-2 tile must still return its POI");
        assert_eq!(r[0].address.as_deref(), Some("3401 Dale Rd"),
                   "must not fall through past the street columns");
        assert!(r[0].postcode.is_none());
    }

    #[test]
    fn generation_1_still_returns_pois() {
        let r = tile(1);
        assert_eq!(r.len(), 1);
        assert!(r[0].address.is_none());
        assert!(r[0].postcode.is_none());
        assert_eq!(r[0].text, "Starbucks, Modesto, CA");
    }
}

#[cfg(test)]
mod city_short_token_tests {
    use super::*;

    /// The shape to guard against: Hohhot carries an alt name ("hoter") that
    /// a three-letter prefix reaches, while its own name and ascii_name
    /// contain no "hot" at all. Ranking is by population, so the 2.35M city
    /// then wins outright over the small ones that are named "Hot".
    fn index() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cities (geoname_id INTEGER PRIMARY KEY, name TEXT, ascii_name TEXT,
                                  alt_names TEXT, admin1 TEXT, country_code TEXT, population INTEGER);
             CREATE VIRTUAL TABLE cities_fts USING fts5(
                 name, ascii_name, alt_names, admin1, country_code,
                 content='cities', content_rowid='geoname_id');
             INSERT INTO cities VALUES (1,'Hohhot','Hohhot','hoter,huhehaote','20','CN',2350000);
             -- Carries 'hot' as a WHOLE alt-name token, which is how the real
             -- index has it (Ulanhot / 'Ulan Hot', Xilin Hot, Bayan Hot). This is
             -- the row an exact term legitimately finds.
             INSERT INTO cities VALUES (2,'Ulanhot','Ulanhot','ulan hot','15','CN',165846);
             INSERT INTO cities VALUES (3,'Ely','Ely','','NV','US',19090);
             INSERT INTO cities VALUES (4,'Zielona Gora','Zielona Gora','zielonagora,elyria-ish','LU','PL',118433);
             INSERT INTO cities VALUES (5,'San Francisco','San Francisco','','CA','US',873965);
             INSERT INTO cities VALUES (6,'Austin','Austin','','TX','US',931830);
             INSERT INTO cities_fts(cities_fts) VALUES('rebuild');",
        )
        .unwrap();
        conn
    }

    fn top(conn: &Connection, query: &str) -> Option<String> {
        let expr = city_match_expr(query)?;
        conn.query_row(
            "SELECT c.name FROM cities_fts f JOIN cities c ON c.geoname_id = f.rowid
             WHERE cities_fts MATCH ?1 ORDER BY c.population DESC LIMIT 1",
            rusqlite::params![expr],
            |r| r.get::<_, String>(0),
        )
        .ok()
    }

    #[test]
    fn a_short_token_does_not_reach_into_alt_names_by_prefix() {
        // As a prefix, "hot" reaches Hohhot through the alt name "hoter".
        assert_eq!(top(&index(), "hot").as_deref(), Some("Ulanhot"),
                   "a 3-letter token must match whole terms only, not alt-name prefixes");
    }

    #[test]
    fn a_short_token_finds_the_city_actually_named_that() {
        // As a prefix, "ely" reaches Zielona Gora through an alt name.
        assert_eq!(top(&index(), "ely").as_deref(), Some("Ely"));
    }

    #[test]
    fn longer_tokens_keep_typeahead() {
        // The wildcard still has to work, or "san fran" stops finding San Francisco
        // while the user is mid-word.
        assert_eq!(top(&index(), "fran").as_deref(), Some("San Francisco"));
        assert_eq!(top(&index(), "aust").as_deref(), Some("Austin"));
    }

    #[test]
    fn a_short_token_paired_with_a_long_one_still_resolves() {
        // "austin tx" is the common hint shape: one long token plus a 2-letter
        // state code, which matches exactly against the admin1 column.
        assert_eq!(top(&index(), "austin tx").as_deref(), Some("Austin"));
    }

    #[test]
    fn terms_are_built_as_expected() {
        assert_eq!(city_match_term("hot"), "\"hot\"");
        assert_eq!(city_match_term("tx"), "\"tx\"");
        assert_eq!(city_match_term("fran"), "\"fran\"*");
        assert_eq!(city_match_term("austin"), "\"austin\"*");
        assert_eq!(city_match_term("johns"), "(\"johns\"* OR \"john s\")");
        // Punctuation never reaches a term: it is a space.
        assert_eq!(city_match_expr("St. John's").as_deref(), Some("\"st\" AND \"john\"* AND \"s\""));
        assert_eq!(city_match_expr("in-n").as_deref(), Some("\"in\" AND \"n\""));
        assert_eq!(city_match_expr("  ,.- ").as_deref(), None);
        assert_eq!(city_match_expr("Zu\u{0308}rich").as_deref(), Some("\"zu\u{0308}rich\"*"));
    }
}

#[cfg(test)]
mod city_ranked_search_tests {
    use super::*;
    use crate::town_search::shared_cases;

    /// A list as the build makes it, or as an older build made it.
    fn list(rows: &[serde_json::Value], tagged: bool) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        let names = if tagged { "own_names TEXT NOT NULL DEFAULT '', lang_names TEXT NOT NULL DEFAULT ''," } else { "" };
        conn.execute_batch(&format!(
            "CREATE TABLE cities (
                 geoname_id INTEGER PRIMARY KEY, name TEXT NOT NULL, ascii_name TEXT NOT NULL,
                 alt_names TEXT NOT NULL DEFAULT '', country_code TEXT NOT NULL,
                 admin1 TEXT NOT NULL, lat REAL NOT NULL, lng REAL NOT NULL,
                 population INTEGER NOT NULL, {names} tile_id TEXT NOT NULL,
                 tile_ids TEXT NOT NULL DEFAULT '', has_shard INTEGER NOT NULL DEFAULT 0);
             CREATE VIRTUAL TABLE cities_fts USING fts5(
                 name, ascii_name, alt_names, admin1, country_code,
                 content='cities', content_rowid='geoname_id',
                 tokenize='unicode61 remove_diacritics 2');"
        ))
        .unwrap();
        for row in rows {
            let t = |i: usize| row[i].as_str().unwrap();
            conn.execute(
                "INSERT INTO cities (geoname_id, name, ascii_name, alt_names, country_code, admin1, lat, lng, population, tile_id, tile_ids, has_shard)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'u281', 'u281,u283', 1)",
                rusqlite::params![row[0].as_i64(), t(1), t(2), t(3), t(6), t(7), row[8].as_f64(), row[9].as_f64(), row[10].as_i64()],
            )
            .unwrap();
            if tagged {
                conn.execute("UPDATE cities SET own_names = ?2, lang_names = ?3 WHERE geoname_id = ?1",
                             rusqlite::params![row[0].as_i64(), t(4), t(5)]).unwrap();
            }
        }
        conn.execute_batch("INSERT INTO cities_fts(cities_fts) VALUES('rebuild');").unwrap();
        conn
    }

    fn towns() -> Vec<serde_json::Value> {
        shared_cases()["towns"].as_array().unwrap().clone()
    }

    fn index(country: Option<Connection>, tier1: Option<Connection>) -> CityIndex {
        let idx = CityIndex::new("/tmp/pingolin-test-cityindex".to_string());
        *idx.country_tier.lock().unwrap() = country;
        *idx.tier1.lock().unwrap() = tier1;
        idx
    }

    fn from(home: &str, at: Option<(f64, f64)>, languages: &[&str]) -> CitySearchOptions {
        CitySearchOptions {
            focus_lat: at.map(|p| p.0),
            focus_lng: at.map(|p| p.1),
            home_country: Some(home.to_string()),
            languages: languages.iter().map(|l| l.to_string()).collect(),
            typing: true,
            nearly: true,
        }
    }

    fn names(rows: &[CityResult]) -> Vec<String> {
        rows.iter().map(|c| format!("{}, {}", c.name, c.country_code)).collect()
    }

    const BERLIN: Option<(f64, f64)> = Some((52.52, 13.41));
    const NEW_YORK: Option<(f64, f64)> = Some((40.7128, -74.006));

    /// Found, in order, and called so: the answers of the shared town-search rule.
    #[test]
    fn searches_answer_as_the_shared_ones() {
        let cases = shared_cases();
        let idx = index(None, Some(list(&towns(), true)));
        let searches = cases["searches"].as_array().unwrap();
        assert!(searches.len() > 80);
        for case in searches {
            let options = CitySearchOptions {
                focus_lat: case["at"][0].as_f64(),
                focus_lng: case["at"][1].as_f64(),
                home_country: case["home"].as_str().map(str::to_string),
                languages: case["languages"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect(),
                typing: case["typing"].as_bool().unwrap(),
                nearly: true,
            };
            let typed = case["typed"].as_str().unwrap();
            let found: Vec<(bool, i64)> =
                idx.search_ranked(typed.to_string(), 6, options).iter().map(|c| (c.called, c.geoname_id)).collect();
            let wanted: Vec<(bool, i64)> = case["found"].as_array().unwrap().iter()
                .map(|f| (f[0].as_i64() == Some(0), f[1].as_i64().unwrap())).collect();
            assert_eq!(found, wanted, "{typed:?} from {}", case["home"]);
        }
    }

    /// Why they are in that order, which the rows do not say.
    #[test]
    fn ranks_are_the_shared_ones() {
        let cases = shared_cases();
        let towns: std::collections::HashMap<i64, serde_json::Value> =
            towns().into_iter().map(|t| (t[0].as_i64().unwrap(), t)).collect();
        let mut seen = [0; 5];
        for case in cases["searches"].as_array().unwrap() {
            // Nothing is called what was typed, something nearly: all at rank 4, whatever their names hold.
            if case["nearly"].as_bool() == Some(true) {
                assert!(case["found"].as_array().unwrap().iter().all(|f| f[0].as_i64() == Some(4)), "{}", case["typed"]);
                continue;
            }
            let languages = case["languages"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
            let options = CitySearchOptions { focus_lat: None, focus_lng: None, home_country: None, languages, typing: true, nearly: true };
            for found in case["found"].as_array().unwrap() {
                let town = &towns[&found[1].as_i64().unwrap()];
                let t = |i: usize| town[i].as_str().unwrap();
                let rank = TownOrder::new(case["typed"].as_str().unwrap(), &options).unwrap().rank(&Town {
                    name: t(1), ascii_name: t(2), alt_names: t(3), own_names: t(4), lang_names: t(5),
                    country_code: t(6), lat: 0.0, lng: 0.0, population: 0,
                });
                assert_eq!(Some(rank as i64), found[0].as_i64(), "{} for {}", t(1), case["typed"]);
                seen[rank as usize] += 1;
            }
        }
        assert!(seen.iter().all(|n| *n > 3), "each rank is among them: {seen:?}");
        assert!(cases["searches"].as_array().unwrap().iter().filter(|c| c["nearly"].as_bool() == Some(true)).count() >= 8);
    }

    /// A misspelling of another town waits for the lists still to be fetched: one
    /// of them may have the town called what was typed (Ferlach is in tier 2, and
    /// Fellbach in tier 1 is nearly called it).
    #[test]
    fn a_misspelling_waits_for_the_lists_still_to_come() {
        let idx = index(None, Some(list(&towns(), true)));
        let cases = shared_cases();
        let nearly: Vec<&serde_json::Value> =
            cases["searches"].as_array().unwrap().iter().filter(|c| c["nearly"].as_bool() == Some(true)).collect();
        assert!(nearly.len() >= 8);
        for case in nearly {
            let typed = case["typed"].as_str().unwrap();
            let mut options = from(case["home"].as_str().unwrap_or(""), None, &[]);
            options.typing = case["typing"].as_bool().unwrap();
            assert!(!idx.search_ranked(typed.into(), 6, options.clone()).is_empty(), "{typed:?}");
            options.nearly = false;
            assert!(idx.search_ranked(typed.into(), 6, options).is_empty(), "{typed:?}");
        }
        // A town called it is found either way.
        let mut options = from("DE", BERLIN, &["de"]);
        options.nearly = false;
        assert_eq!(idx.search_ranked("hamburg".into(), 1, options)[0].geoname_id, 2911298);
    }

    /// A region by its name where the list names it: Munich is in Bavaria, not in
    /// "02". A list made before the names says none, and a later list is asked.
    #[test]
    fn a_region_is_named_where_a_list_names_it() {
        let named = |rows: &[(&str, &str, &str)]| {
            let conn = list(&towns(), true);
            conn.execute_batch(
                "CREATE TABLE regions (country_code TEXT NOT NULL, admin1 TEXT NOT NULL, name TEXT NOT NULL,
                 PRIMARY KEY (country_code, admin1)) WITHOUT ROWID;",
            )
            .unwrap();
            for (cc, code, name) in rows {
                conn.execute("INSERT INTO regions VALUES (?1, ?2, ?3)", rusqlite::params![cc, code, name]).unwrap();
            }
            conn
        };
        let munich = |idx: &CityIndex| idx.search_ranked("münchen".into(), 1, from("DE", BERLIN, &["de"]))[0].admin1_name.clone();
        assert_eq!(munich(&index(None, Some(named(&[("DE", "02", "Bavaria"), ("DE", "16", "Berlin")])))), "Bavaria");
        assert_eq!(munich(&index(None, Some(list(&towns(), true)))), "", "a list without regions");
        assert_eq!(munich(&index(None, Some(named(&[("AT", "02", "Carinthia")])))), "", "a region of the same code elsewhere");
        assert_eq!(munich(&index(Some(list(&towns(), true)), Some(named(&[("DE", "02", "Bavaria")])))), "Bavaria", "from the next list");
        // The search by size names them too.
        let idx = index(None, Some(named(&[("DE", "02", "Bavaria")])));
        assert_eq!(idx.search("munich".into(), 1)[0].admin1_name, "Bavaria");
        // And a misspelling.
        let mut options = from("DE", BERLIN, &["de"]);
        options.typing = false;
        let found = idx.search_ranked("munihc".into(), 6, options);
        assert!(found.iter().any(|t| t.geoname_id == 2867714 && t.admin1_name == "Bavaria"), "{:?}", names(&found));
    }

    /// What the list says of a town is in its row.
    #[test]
    fn a_row_is_whole() {
        let idx = index(None, Some(list(&towns(), true)));
        let munich = &idx.search_ranked("münchen".into(), 1, from("DE", BERLIN, &["de"]))[0];
        assert_eq!((munich.geoname_id, munich.name.as_str(), munich.ascii_name.as_str()), (2867714, "Munich", "Munich"));
        assert_eq!((munich.country_code.as_str(), munich.admin1.as_str(), munich.tile_id.as_str()), ("DE", "02", "u281"));
        assert_eq!(munich.tile_ids, ["u281", "u283"]);
        assert!(munich.has_shard && munich.called && munich.population > 1_000_000);
    }

    /// Each town says where it stands, the score it was put in its place by:
    /// Munich from Berlin, at home, is its size against its distance, and 1.
    #[test]
    fn a_town_says_its_score() {
        let idx = index(None, Some(list(&towns(), true)));
        let found = idx.search_ranked("münchen".into(), 6, from("DE", BERLIN, &["de"]));
        let munich = &found[0];
        let km = crate::town_search::kilometres(52.52, 13.41, munich.lat, munich.lng);
        let want = (munich.population as f64 + 1.0).log10() - (1.0 + km).log10() + 1.0;
        assert!(munich.called && (munich.score - want).abs() < 1e-9, "{} against {want}", munich.score);
        assert!(found.len() > 1 && found.windows(2).all(|w| w[0].score >= w[1].score), "in the order of their scores");
        // Abroad, without the 1.
        let far = &idx.search_ranked("münchen".into(), 1, from("US", NEW_YORK, &["de"]))[0];
        let km = crate::town_search::kilometres(40.7128, -74.006, far.lat, far.lng);
        assert!((far.score - ((far.population as f64 + 1.0).log10() - (1.0 + km).log10())).abs() < 1e-9);
        // How each matched, and where each stands without what its match costs.
        assert_eq!(munich.match_rank, 0);
        assert!((munich.standing - munich.score).abs() < 1e-9, "a town called it pays nothing");
        let others: Vec<_> = found.iter().filter(|town| town.match_rank > 0).collect();
        assert!(!others.is_empty(), "{found:?}");
        for town in others {
            let km = crate::town_search::kilometres(52.52, 13.41, town.lat, town.lng);
            let standing = (town.population as f64 + 1.0).log10() - (1.0 + km).log10() + if town.country_code == "DE" { 1.0 } else { 0.0 };
            assert!((town.standing - standing).abs() < 1e-9, "{} {} against {standing}", town.name, town.standing);
            assert!(town.standing > town.score, "{} pays for its match", town.name);
            assert!(!town.called && town.match_rank <= 4);
        }
    }

    #[test]
    fn the_page_is_as_long_as_asked() {
        let idx = index(None, Some(list(&towns(), true)));
        let five = idx.search_ranked("san".into(), 5, from("US", NEW_YORK, &[]));
        assert_eq!(five.len(), 5);
        let twelve = idx.search_ranked("san".into(), 12, from("US", NEW_YORK, &[]));
        assert_eq!(names(&twelve)[..5], names(&five)[..], "a longer page begins with the shorter");
        assert!(idx.search_ranked("san".into(), 0, from("US", NEW_YORK, &[])).is_empty());
        assert!(idx.search_ranked(" ".into(), 5, from("US", NEW_YORK, &[])).is_empty());
    }

    /// A phone keeps a list until the next weekly check; one without names by
    /// language orders by the town's own name and finds by all.
    #[test]
    fn a_list_from_before_the_names_by_language_still_answers() {
        let idx = index(None, Some(list(&towns(), false)));
        let found = idx.search_ranked("münchen".into(), 6, from("US", NEW_YORK, &["en"]));
        assert_eq!(names(&found)[0], "Munich, DE", "as another name of Munich");
        assert!(!found[0].called);
        let found = idx.search_ranked("łódź".into(), 6, from("PL", Some((52.23, 21.01)), &["pl"]));
        assert_eq!(names(&found)[0], "Łódź, PL");
        assert!(found[0].called, "by its own name");
    }

    #[test]
    fn a_town_in_two_lists_is_one_row_and_lists_compete() {
        let all = towns();
        let us: Vec<_> = all.iter().filter(|t| t[6] == "US").cloned().collect();
        let idx = index(Some(list(&us, true)), Some(list(&all, true)));
        let found = idx.search_ranked("london".into(), 6, from("US", NEW_YORK, &["en"]));
        assert_eq!(names(&found)[0], "London, GB", "the world's own list is heard though the country has Londons");
        assert!(names(&found).contains(&"London, US".to_string()));
        let mut ids: Vec<i64> = found.iter().map(|c| c.geoname_id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), found.len(), "no town twice");
        let alone = index(None, Some(list(&all, true)));
        for typed in ["san", "paris", "springfield", "new y", "hickman ca", "canton"] {
            let both = idx.search_ranked(typed.into(), 6, from("US", NEW_YORK, &["en"]));
            let one = alone.search_ranked(typed.into(), 6, from("US", NEW_YORK, &["en"]));
            assert_eq!(names(&both), names(&one), "{typed}: the same rows in two lists change nothing");
        }
    }

    /// As `search`: a word no row holds must not empty the list.
    #[test]
    fn a_qualifier_no_row_holds_falls_back_to_the_place() {
        let idx = index(None, Some(list(&towns(), true)));
        let found = idx.search_ranked("Paris, France".into(), 6, from("US", NEW_YORK, &["en"]));
        assert_eq!(names(&found)[0], "Paris, FR");
        assert!(found.iter().all(|c| !c.called), "none is called \"Paris, France\"");
        assert!(found.iter().all(|c| c.match_rank >= 1 && c.standing > 0.0), "nor ranked as if it were");
        assert!(idx.search_ranked("Hickman, London".into(), 6, from("US", NEW_YORK, &["en"])).is_empty(),
                "London is bigger than any Hickman: a place in London, not a town");
        let found = idx.search_ranked("Paris, TX".into(), 6, from("FR", Some((48.85, 2.35)), &["fr"]));
        assert_eq!(names(&found), ["Paris, US"], "and one it holds narrows");
    }

    #[test]
    fn a_misspelled_town_is_found_when_nothing_else_is() {
        let idx = index(None, Some(list(&towns(), true)));
        let found = idx.search_ranked("modseto".into(), 6, from("US", NEW_YORK, &["en"]));
        assert_eq!(names(&found)[0], "Modesto, US");
        assert!(!found[0].called);
        assert_eq!(found[0].match_rank, 4, "nearly a name is no match of one");
        assert!(idx.search_ranked("zzzzzz".into(), 6, from("US", NEW_YORK, &["en"])).is_empty());
        let found = idx.search_ranked("winstonsalem".into(), 6, from("US", NEW_YORK, &["en"]));
        assert_eq!(names(&found), ["Winston-Salem, US"], "its hyphen left out");
    }

    /// The street is no town that looks like it: "main st" found Mainit.
    #[test]
    fn a_street_is_not_a_misspelt_town() {
        let row = |id: i64, name: &str, cc: &str, population: i64| {
            serde_json::json!([id, name, name, "", "", "", cc, "", 10.0, 120.0, population])
        };
        let towns = [
            row(1700000, "Mainit", "PH", 5_500),
            row(1700001, "North Bay", "CA", 52_000),
            row(1700002, "San Francisco", "US", 873_965),
            serde_json::json!([1700003, "Тула", "Tula", "", "", "", "RU", "76", 54.2, 37.6, 501_169]),
        ];
        let idx = index(None, Some(list(&towns, true)));
        for street in ["main st", "main ct", "north way", "Main St."] {
            assert!(idx.search_ranked(street.into(), 6, from("US", NEW_YORK, &["en"])).is_empty(), "{street}");
            assert!(idx.search(street.into(), 6).is_empty(), "{street}, the search the released apps call");
        }
        // Nearly its ASCII name, and nothing like its own.
        assert_eq!(names(&idx.search_ranked("tuula".into(), 6, from("RU", None, &["ru"]))), ["Тула, RU"]);
        for town in ["san fransisco", "sanfrancisco", "san franciscp"] {
            assert_eq!(names(&idx.search_ranked(town.into(), 6, from("US", NEW_YORK, &["en"]))), ["San Francisco, US"], "{town}");
            assert_eq!(names(&idx.search(town.into(), 6)), ["San Francisco, US"], "{town}");
        }
    }

    /// Rows that only hold a nickname or an old name follow every town of the name.
    #[test]
    fn a_nickname_is_not_the_name() {
        let idx = index(None, Some(list(&towns(), true)));
        let found = idx.search_ranked("garden city".into(), 12, from("SG", Some((1.3, 103.8)), &["en"]));
        assert!(found.iter().filter(|c| c.name == "Garden City").all(|c| c.called));
        assert!(found.iter().all(|c| c.called == (c.name == "Garden City")));
    }
}

#[cfg(test)]
mod city_query_syntax_tests {
    use super::*;

    /// One tier exactly as the index build produces it: the same columns, and
    /// the same `unicode61 remove_diacritics 2` tokenizer.
    fn tier(rows: &[(i64, &str, &str, &str, &str, i64)]) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cities (
                 geoname_id INTEGER PRIMARY KEY, name TEXT NOT NULL, ascii_name TEXT NOT NULL,
                 alt_names TEXT NOT NULL DEFAULT '', country_code TEXT NOT NULL,
                 admin1 TEXT NOT NULL, lat REAL NOT NULL, lng REAL NOT NULL,
                 population INTEGER NOT NULL, tile_id TEXT NOT NULL,
                 tile_ids TEXT NOT NULL DEFAULT '', has_shard INTEGER NOT NULL DEFAULT 0);
             CREATE VIRTUAL TABLE cities_fts USING fts5(
                 name, ascii_name, alt_names, admin1, country_code,
                 content='cities', content_rowid='geoname_id',
                 tokenize='unicode61 remove_diacritics 2');",
        )
        .unwrap();
        for (id, name, ascii_name, cc, admin1, pop) in rows {
            conn.execute(
                "INSERT INTO cities (geoname_id, name, ascii_name, alt_names, country_code,
                                     admin1, lat, lng, population, tile_id)
                 VALUES (?1, ?2, ?3, '', ?4, ?5, 0.0, 0.0, ?6, 'aaaa')",
                rusqlite::params![id, name, ascii_name, cc, admin1, pop],
            )
            .unwrap();
        }
        conn.execute_batch("INSERT INTO cities_fts(cities_fts) VALUES('rebuild');").unwrap();
        conn
    }

    fn index() -> Connection {
        tier(&[
            (1, "St. John's", "St. John's", "CA", "05", 108_860),
            (2, "Coeur d'Alene", "Coeur d'Alene", "US", "ID", 54_628),
            (3, "Winston-Salem", "Winston-Salem", "US", "NC", 249_545),
            (4, "St. Louis", "St. Louis", "US", "MO", 301_578),
            (5, "Paris", "Paris", "FR", "11", 2_138_551),
            (6, "Paris", "Paris", "US", "TX", 24_171),
            (7, "Austin", "Austin", "US", "TX", 961_855),
            (8, "Zürich", "Zurich", "CH", "25", 341_730),
        ])
    }

    fn names(rows: Vec<CityResult>) -> Vec<String> {
        rows.into_iter().map(|c| format!("{}, {}", c.name, c.country_code)).collect()
    }

    /// One tier, one query: what `search_tier` answers.
    fn found(query: &str) -> Vec<String> {
        names(CityIndex::search_tier(&index(), query, 10))
    }

    #[test]
    fn an_apostrophe_in_a_town_name_is_found_with_or_without_it() {
        assert_eq!(found("St. John's"), ["St. John's, CA"]);
        assert_eq!(found("St Johns"), ["St. John's, CA"], "typed without the apostrophe");
        assert_eq!(found("Johns"), ["St. John's, CA"]);
        assert_eq!(found("ST JOHNS"), ["St. John's, CA"], "in capitals too");
        assert_eq!(found("st john’s"), ["St. John's, CA"], "the curly apostrophe too");
        assert_eq!(found("Coeur d'Alene"), ["Coeur d'Alene, US"]);
    }

    #[test]
    fn periods_commas_and_hyphens_are_spaces() {
        assert_eq!(found("Winston-Salem"), ["Winston-Salem, US"]);
        assert_eq!(found("St. Louis"), ["St. Louis, US"]);
        assert_eq!(found("st. louis, mo"), ["St. Louis, US"]);
        assert_eq!(found("Austin,"), ["Austin, US"]);
        assert_eq!(found("Austin, TX"), ["Austin, US"]);
        assert_eq!(found("Paris ("), ["Paris, FR", "Paris, US"], "any other symbol is a space too");
    }

    #[test]
    fn an_accent_stays_in_its_word() {
        assert_eq!(found("Zürich"), ["Zürich, CH"]);
        assert_eq!(found("zurich"), ["Zürich, CH"]);
        assert_eq!(found("Zu\u{0308}rich"), ["Zürich, CH"], "decomposed: u + U+0308");
        assert_eq!(found("Paris \u{0301}"), ["Paris, FR", "Paris, US"],
                   "a stray accent is no word, and no term that matches nothing");
    }

    /// The comma fallback, which `search` decides over every tier together.
    fn two_tiers() -> CityIndex {
        let idx = CityIndex::new("/tmp/pingolin-test-cityindex".to_string());
        *idx.country_tier.lock().unwrap() = Some(tier(&[
            (6, "Paris", "Paris", "US", "TX", 24_171),
            (7, "Austin", "Austin", "US", "TX", 961_855),
            (9, "Portland", "Portland", "US", "OR", 652_503),
            (10, "Oregon City", "Oregon City", "US", "OR", 37_572),
            (11, "Hollywood", "Hollywood", "US", "FL", 153_067),
        ]));
        *idx.tier1.lock().unwrap() = Some(tier(&[
            (5, "Paris", "Paris", "FR", "11", 2_138_551),
            (12, "Los Angeles", "Los Angeles", "US", "CA", 3_898_747),
        ]));
        idx
    }

    fn searched(query: &str) -> Vec<String> {
        names(two_tiers().search(query.to_string(), 10))
    }

    #[test]
    fn a_qualifier_no_row_holds_falls_back_to_the_place() {
        assert_eq!(searched("Paris, France"), ["Paris, FR", "Paris, US"],
                   "nothing carries \"france\": the part before the comma is the place");
        assert_eq!(searched("Portland, Oregon"), ["Portland, US"],
                   "Portland is bigger than Oregon City: \"Oregon\" qualifies it");
    }

    #[test]
    fn a_qualifier_the_index_holds_still_narrows() {
        assert_eq!(searched("Paris, TX"), ["Paris, US"],
                   "found in the country tier: tier 1's Paris, France must not join it");
        assert_eq!(searched("Austin,"), ["Austin, US"]);
    }

    #[test]
    fn a_place_in_a_bigger_town_is_not_a_town_row() {
        // Empty, so the apps go on to search Los Angeles's own tiles.
        assert_eq!(searched("Hollywood, Los Angeles"), Vec::<String>::new(),
                   "Los Angeles is bigger than Hollywood, FL: Hollywood is a place in it");
    }

    /// No input may produce an FTS5 syntax error, which `search_tier` would
    /// turn into an empty list.
    #[test]
    fn no_input_is_fts5_syntax() {
        let conn = index();
        let long_words = "st john ".repeat(200);
        let long_possessives = "johns ".repeat(200);
        let inputs = [
            "St. John's", "Coeur d'Alene", "Winston-Salem", "St. Louis", "Paris, France", "Austin,",
            "Paris AND", "NOT Paris", "paris OR austin", "NEAR(paris austin)", "name:paris", "-paris",
            "\"paris", "paris\"", "\"\"", "paris*", "*", "^paris", "(paris", "paris)", "+-*", "a.b.c",
            "St..Louis", "O'Fallon", "l’Aquila", "Zürich", "Zu\u{0308}rich", "\u{0301}", "\u{0301}abc",
            "Ⓐ", "\u{093E}", "😀 paris", "AND", "OR", "NOT", "NEAR", "a", ",,,", "   ", "",
            "1 main st, austin tx", "paris\u{0}austin", long_words.as_str(), long_possessives.as_str(),
        ];
        for input in inputs {
            let Some(expr) = city_match_expr(input) else { continue };
            let result: rusqlite::Result<i64> = conn.query_row(
                "SELECT count(*) FROM cities_fts WHERE cities_fts MATCH ?1",
                rusqlite::params![expr],
                |r| r.get(0),
            );
            assert!(result.is_ok(), "{input:?} became {expr:?}, which FTS5 rejected: {result:?}");
        }
    }
}

#[cfg(test)]
mod tile_residency_tests {
    use super::*;

    /// Minimal stand-in for `tempfile::TempDir`: this crate has no dev-dependency
    /// on tempfile and the test does not warrant adding one.
    struct TempGuard(std::path::PathBuf);
    impl TempGuard {
        fn path(&self) -> &std::path::Path { &self.0 }
    }
    impl Drop for TempGuard {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    /// Write a minimal but REAL tile: same schema the CDN ships, one address.
    fn write_tile(dir: &std::path::Path, tile_id: &str, street: &str, lat: f64, lng: f64) {
        let p = dir.join(format!("tile_{}.sqlite", tile_id));
        let conn = Connection::open(&p).unwrap();
        conn.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT, house_number TEXT,
                street TEXT, city TEXT, state TEXT, postcode TEXT, country TEXT,
                lat REAL, lng REAL, source TEXT, confidence REAL);
             CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, lat REAL, lng REAL,
                city TEXT, state TEXT, country TEXT);
             CREATE VIRTUAL TABLE addresses_fts USING fts5(text, content='addresses',
                content_rowid='id');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO addresses (text, house_number, street, city, state, lat, lng, confidence)
             VALUES (?1, '267', ?2, 'Oakdale', 'CA', ?3, ?4, 1.0)",
            rusqlite::params![format!("267 {}", street), street, lat, lng],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');")
            .unwrap();
    }

    /// "1010 10th st, modesto" showed one address three times: Modesto's tile
    /// holds it from three sources, up to 25 m apart. Searched, it is one row,
    /// and the same street line in another town is still its own.
    #[test]
    fn an_address_held_three_times_is_found_once() {
        let dir = std::env::temp_dir().join(format!("pgn_one_address_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        let path = dir.path().join("tile_9q9y.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT, house_number TEXT,
                street TEXT, city TEXT, state TEXT, postcode TEXT, country TEXT,
                lat REAL, lng REAL, source TEXT, confidence REAL);
             CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, lat REAL, lng REAL,
                city TEXT, state TEXT, country TEXT);
             CREATE VIRTUAL TABLE addresses_fts USING fts5(text, content='addresses',
                content_rowid='id');",
        )
        .unwrap();
        for (city, postcode, lat, lng) in [
            ("Modesto", "95354", 37.6411, -121.000273),
            ("Modesto", "95354", 37.641183, -121.000017),
            ("Modesto", "95354", 37.641114, -121.000133),
            ("Turlock", "95380", 37.4947, -120.8466),
        ] {
            conn.execute(
                "INSERT INTO addresses (text, house_number, street, city, state, postcode, lat, lng, confidence)
                 VALUES ('1010 10th Street', '1010', '10th Street', ?1, 'CA', ?2, ?3, ?4, 1.0)",
                rusqlite::params![city, postcode, lat, lng],
            )
            .unwrap();
        }
        conn.execute_batch("INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');").unwrap();
        drop(conn);

        let g = TileGeocoder::new(dir.path().to_string_lossy().to_string());
        g.load_tile_from_disk("9q9y", path.to_str().unwrap()).unwrap();
        let rows = g.forward_near("1010 10th street", 10, Some(37.6391), Some(-120.9969));
        let towns: Vec<_> = rows.iter().map(|r| r.city.clone().unwrap_or_default()).collect();
        assert_eq!(towns, ["Modesto", "Turlock"], "{rows:?}");
    }

    /// The case this pins: the smart-fallback resolves a city, downloads that
    /// city's tile, and then searches. `forward_near` opens with
    /// `load_all_cached_tiles()`, which walks every tile on disk and inserts each
    /// one with a fresh, higher LRU tick, evicting the smallest each time it
    /// passes `MAX_LOADED_TILES`. The tile the caller deliberately loaded a moment
    /// earlier has a lower tick than anything the scan touches, so the search
    /// would evict its own target before reading it.
    ///
    /// With 140 tiles cached and a cap of 30, 110 tiles are unsearchable at any
    /// instant and which 110 is down to readdir order: the user would see
    /// "Couldn't find that address in Oakdale, CA" for an address that is sitting
    /// on disk, in a tile the engine matches correctly the moment it is actually
    /// resident.
    /// The same for place files: more cached on disk than the cap, and the
    /// search that follows a load of place files alone (the farther-away step)
    /// still reads every one it was handed.
    #[test]
    fn deliberately_loaded_place_files_survive_the_search_that_follows() {
        let dir = std::env::temp_dir().join(format!("pgn_resident_pois_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        let write_places = |id: &str, name: &str| {
            let conn = Connection::open(dir.path().join(format!("poi_{id}.sqlite"))).unwrap();
            conn.execute_batch(
                "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT, city TEXT, state TEXT,
                     country TEXT, lat REAL NOT NULL, lng REAL NOT NULL, source TEXT, housenumber TEXT, street TEXT, postcode TEXT);
                 CREATE VIRTUAL TABLE pois_fts USING fts5(name, category, city, content='pois', content_rowid='id');",
            )
            .unwrap();
            conn.execute("INSERT INTO pois (name, lat, lng) VALUES (?1, 37.7, -120.8)", rusqlite::params![name]).unwrap();
            conn.execute_batch("INSERT INTO pois_fts(pois_fts) VALUES('rebuild');").unwrap();
        };
        let ring: Vec<String> = (0..16).map(|i| format!("9qd{}", ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'b', 'c', 'd', 'e', 'f', 'g'][i])).collect();
        for id in &ring {
            write_places(id, &format!("Ring Store {id}"));
        }
        for i in 0..(TileGeocoder::MAX_LOADED_TILES + 10) {
            write_places(&format!("zz{:03}", i), "Elsewhere Store");
        }
        let g = TileGeocoder::new(dir.path().to_string_lossy().to_string());
        for id in &ring {
            g.load_pois_from_disk(id, dir.path().join(format!("poi_{id}.sqlite")).to_str().unwrap()).unwrap();
        }
        let rows = g.forward_near_in("ring store".to_string(), 50, None, None, ring.clone());
        assert_eq!(rows.len(), ring.len(), "the scan closed place files handed to the search: {rows:?}");
        assert!(ring.iter().all(|id| g.loaded_pois.lock().unwrap().contains_key(id)));
    }

    #[test]
    fn a_deliberately_loaded_tile_survives_the_search_that_follows() {
        let dir = std::env::temp_dir().join(format!("pgn_resident_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        // The tile the fallback wants, plus enough others to exceed the cap.
        write_tile(dir.path(), "9qdn", "Pinkston Avenue", 37.7666, -120.8471);
        for i in 0..(TileGeocoder::MAX_LOADED_TILES + 10) {
            write_tile(dir.path(), &format!("zz{:03}", i), "Nowhere Road", 10.0, 10.0);
        }

        let g = TileGeocoder::new(dir.path().to_string_lossy().to_string());
        // Step 1: what the caller does once a city resolves (see
        // `ensure_tile_loaded_by_id`).
        g.load_tile_from_disk("9qdn", dir.path().join("tile_9qdn.sqlite").to_str().unwrap())
            .unwrap();
        assert!(g.loaded_tiles.lock().unwrap().contains_key("9qdn"));

        // Step 2: the search itself.
        let rows = g.forward_near("pinkston avenue", 10, Some(37.7666), Some(-120.8471));

        assert!(
            g.loaded_tiles.lock().unwrap().contains_key("9qdn"),
            "the search evicted the very tile the caller had just loaded for it"
        );
        assert!(
            !rows.is_empty(),
            "an address on disk, in the tile the caller loaded, must be findable"
        );
    }

    /// A geocoder over `dir` whose manifest lists `ids`, each tile's copy on disk current.
    fn current_tiles(dir: &std::path::Path, ids: &[String]) -> TileGeocoder {
        for id in ids {
            std::fs::write(dir.join(format!("tile_{id}.meta")), "t").unwrap();
        }
        let g = TileGeocoder::new(dir.to_string_lossy().to_string());
        *g.manifest.lock().unwrap() = Some(TileManifest {
            version: "4".into(),
            updated_at: "t".into(),
            precision: 4,
            tiles: ids.iter().cloned().collect(),
            pois: std::collections::HashSet::new(),
            pois_version: "p".into(),
            tiles_version: "t".into(),
            addr_version: "a".into(),
            cities_version: "c".into(),
        });
        g
    }

    /// With the 30 open tiles full and San Francisco's 9q8zn among the oldest, asking
    /// for the town's tiles [9q8zj, 9q8zn] must not open 9q8zj and close 9q8zn, the
    /// one asked for again, before the search: "311 union street san francisco" would
    /// find nothing. A tile asked for becomes the most recently used, so another goes.
    #[test]
    fn a_tile_asked_for_again_stays_open_for_the_search() {
        let dir = std::env::temp_dir().join(format!("pgn_asked_again_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        write_tile(dir.path(), "9q8zn", "Union Street", 37.8007, -122.4040);
        write_tile(dir.path(), "9q8zj", "Lombard Street", 37.8000, -122.4300);
        let fillers: Vec<String> = (0..TileGeocoder::MAX_LOADED_TILES - 1).map(|i| format!("zz{i:03}")).collect();
        for f in &fillers {
            write_tile(dir.path(), f, "Nowhere Road", 10.0, 10.0);
        }
        let mut ids: Vec<String> = vec!["9q8zn".into(), "9q8zj".into()];
        ids.extend(fillers.iter().cloned());
        let g = current_tiles(dir.path(), &ids);
        g.ensure_tiles_loaded_by_ids(vec!["9q8zn".into()]).unwrap();
        for f in &fillers {
            g.ensure_tiles_loaded_by_ids(vec![f.clone()]).unwrap();
        }
        assert_eq!(g.loaded_tiles.lock().unwrap().len(), TileGeocoder::MAX_LOADED_TILES, "the open tiles are full");

        g.ensure_tiles_loaded_by_ids(vec!["9q8zj".into(), "9q8zn".into()]).unwrap();
        let open = g.loaded_tiles.lock().unwrap();
        assert!(open.contains_key("9q8zn"), "the town's tile asked for again was closed");
        assert!(open.contains_key("9q8zj"));
        assert_eq!(open.len(), TileGeocoder::MAX_LOADED_TILES, "an older one went instead");
        drop(open);
        let rows = g.forward_near_in("267 union street".into(), 5, Some(37.7749), Some(-122.4194), vec!["9q8zj".into(), "9q8zn".into()]);
        assert_eq!(rows.first().map(|r| r.text.as_str()), Some("267 Union Street"));
    }

    /// A tile asked for alone, when it is open already, is the most recently used too: the next
    /// tile opened closes another.
    #[test]
    fn a_tile_asked_for_alone_is_the_most_recently_used() {
        let dir = std::env::temp_dir().join(format!("pgn_asked_alone_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        let ids: Vec<String> = (0..=TileGeocoder::MAX_LOADED_TILES).map(|i| format!("t{i:02}")).collect();
        for id in &ids {
            write_tile(dir.path(), id, "Nowhere Road", 10.0, 10.0);
        }
        let g = current_tiles(dir.path(), &ids);
        for id in &ids[..TileGeocoder::MAX_LOADED_TILES] {
            g.ensure_tile_loaded_by_id(id.clone()).unwrap();
        }
        // t00 is the oldest; asked for again it is the newest, so opening the last one closes t01.
        g.ensure_tile_loaded_by_id("t00".into()).unwrap();
        g.ensure_tile_loaded_by_id(ids[TileGeocoder::MAX_LOADED_TILES].clone()).unwrap();
        let open = g.loaded_tiles.lock().unwrap();
        assert!(open.contains_key("t00"), "the tile asked for again was closed");
        assert!(!open.contains_key("t01"));
    }

    /// The place tiles alike: one asked for again is the most recently used.
    #[test]
    fn a_place_tile_asked_for_again_is_the_most_recently_used() {
        let dir = std::env::temp_dir().join(format!("pgn_place_again_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        let ids: Vec<String> = (0..=TileGeocoder::MAX_LOADED_TILES).map(|i| format!("p{i:02}")).collect();
        for id in &ids {
            let conn = Connection::open(dir.path().join(format!("poi_{id}.sqlite"))).unwrap();
            conn.execute_batch(
                "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, lat REAL, lng REAL);
                 CREATE VIRTUAL TABLE pois_fts USING fts5(name, content='pois', content_rowid='id');",
            )
            .unwrap();
            std::fs::write(dir.path().join(format!("poi_{id}.meta")), "p").unwrap();
        }
        let g = current_tiles(dir.path(), &[]);
        g.manifest.lock().unwrap().as_mut().unwrap().pois = ids.iter().cloned().collect();
        let rt = crate::location::get_shared_runtime();
        for id in &ids[..TileGeocoder::MAX_LOADED_TILES] {
            g.ensure_pois_tile_within(id, rt, None).unwrap();
        }
        g.ensure_pois_tile_within("p00", rt, None).unwrap();
        g.ensure_pois_tile_within(&ids[TileGeocoder::MAX_LOADED_TILES], rt, None).unwrap();
        let open = g.loaded_pois.lock().unwrap();
        assert!(open.contains_key("p00"), "the place tile asked for again was closed");
        assert!(!open.contains_key("p01"));
    }

    /// A search that finds nothing must still return.
    ///
    /// `forward_near` holds the `loaded_tiles` and `loaded_pois` guards from the
    /// point it starts querying tiles to the end of the function: a `MutexGuard`
    /// is dropped at end of scope, not at last use. A "no matches" diagnostic that
    /// asks for those same two mutexes again blocks forever on itself, because
    /// `std::sync::Mutex` is not reentrant.
    ///
    /// Such a hang is invisible from the outside in the worst way: it is gated on
    /// `results.is_empty()`, so a query that matches returns normally and only a
    /// miss hangs, and the log line that would name the problem is the thing
    /// deadlocking, so the SDK log just stops. A search sheet that keeps rendering
    /// its previous empty state, which interpolates the live query, then shows a
    /// permanently-stuck search as a confident "No matches for <query> on this
    /// part of the map".
    ///
    /// Run on its own thread with a join deadline: asserting on a deadlock is
    /// otherwise indistinguishable from the suite hanging.
    ///
    /// The test needs its subscriber. `tracing` does not evaluate a
    /// macro's field expressions unless the callsite is enabled, so with
    /// no subscriber installed an offending `self.loaded_tiles.lock()` in
    /// those fields never runs and the hang cannot be reproduced: without
    /// the subscriber this test would pass against deadlocking code.
    #[test]
    fn a_search_that_matches_nothing_returns_instead_of_deadlocking() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_test_writer()
            .try_init();
        assert!(
            tracing::enabled!(tracing::Level::INFO),
            "no INFO subscriber: the log line under test would be skipped and this \
             test would pass against the broken code"
        );

        let dir = std::env::temp_dir().join(format!("pgn_nomatch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = TempGuard(dir);
        // A real tile, so the guards below are held over a non-empty map: the
        // same state as the device, not a degenerate empty one.
        write_tile(dir.path(), "9qdn", "Pinkston Avenue", 37.7666, -120.8471);

        let path = dir.path().to_string_lossy().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let g = TileGeocoder::new(path);
            // Matches nothing in the tile, as this test needs.
            let rows = g.forward_near("qqzzxw nowherestreet", 10, Some(37.7666), Some(-120.8471));
            let _ = tx.send(rows.len());
        });

        match rx.recv_timeout(std::time::Duration::from_secs(20)) {
            Ok(n) => assert_eq!(n, 0, "a query matching nothing must return no rows"),
            Err(_) => panic!(
                "forward_near never returned for a query with no matches — the \
                 empty-result path re-locked a mutex the same thread already held"
            ),
        }
    }
}

#[cfg(test)]
mod manifest_cache_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BODY: &str = r#"{"version":"4.0","updated_at":"2026-09-13T23:21:11Z","precision":4,"tiles":["9q9y","9q9z","dr5r"],"pois":["9q9y"],"pois_version":"p1"}"#;

    /// A throwaway geocoding root per test, removed on drop.
    pub(super) struct Root(pub(super) std::path::PathBuf);
    impl Root {
        pub(super) fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pgn_manifest_{}_{}_{}",
                tag,
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Root(dir)
        }
        pub(super) fn path(&self) -> String {
            self.0.to_string_lossy().to_string()
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A minimal HTTP/1.1 CDN stand-in on loopback. `respond` gets the request
    /// head (lowercased) and returns the full raw response. Every head is
    /// recorded, so a test can assert what went over the wire, or that
    /// nothing did.
    pub(super) fn start_cdn<R: Into<Vec<u8>>>(
        respond: impl Fn(&str) -> R + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                seen.lock().unwrap().push(head.clone());
                let _ = stream.write_all(&respond(&head).into());
            }
        });
        (format!("http://{}", addr), requests)
    }

    fn ok_response(max_age: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"etag-1\"\r\nLast-Modified: Sun, 13 Sep 2026 23:21:11 GMT\r\nCache-Control: public, {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            max_age,
            BODY.len(),
            BODY
        )
    }

    pub(super) fn not_found() -> String {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
    }

    /// A port nothing listens on: bind, note it, release it.
    pub(super) fn dead_url() -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        drop(l);
        url
    }

    fn tile_count(g: &TileGeocoder) -> usize {
        g.manifest.lock().unwrap().as_ref().map(|m| m.tiles.len()).unwrap_or(0)
    }

    #[test]
    fn freshness_comes_from_max_age_less_age_and_is_capped() {
        assert_eq!(manifest_fresh_secs(Some("public, max-age=86400"), None), 86_400);
        assert_eq!(manifest_fresh_secs(Some("public, max-age=86400"), Some("80000")), 6_400);
        assert_eq!(manifest_fresh_secs(Some("max-age=999999"), None), MANIFEST_MAX_FRESH_SECS);
        assert_eq!(manifest_fresh_secs(Some("public, max-age=60"), Some("120")), 0, "already spent");
        assert_eq!(manifest_fresh_secs(Some("no-cache"), None), 0);
        assert_eq!(manifest_fresh_secs(Some("public, no-store, max-age=600"), None), 0);
        assert_eq!(manifest_fresh_secs(Some("s-maxage=600"), None), MANIFEST_DEFAULT_FRESH_SECS, "s-maxage is for shared caches");
        assert_eq!(manifest_fresh_secs(None, None), MANIFEST_DEFAULT_FRESH_SECS);
        assert_eq!(manifest_fresh_secs(Some("MAX-AGE=10"), None), 10, "directives are case-insensitive");
    }

    #[test]
    fn a_cache_entry_is_fresh_only_inside_its_window() {
        let meta = ManifestCacheMeta {
            source: "manifest-v4.json".into(),
            etag: None,
            last_modified: None,
            confirmed_at_ms: 1_000_000,
            fresh_for_secs: 60,
        };
        assert!(meta.is_fresh(1_000_000));
        assert!(meta.is_fresh(1_059_999));
        assert!(!meta.is_fresh(1_060_000));
        assert!(!meta.is_fresh(999_999), "a clock that went backwards revalidates");
    }

    /// The saving. A second launch inside max-age touches no network.
    #[test]
    fn a_manifest_inside_its_max_age_is_served_from_disk_without_asking() {
        let root = Root::new("fresh");
        let (url, requests) = start_cdn(|head| {
            if head.starts_with("get /manifest-v4.json") { ok_response("max-age=3600") } else { not_found() }
        });

        let first = TileGeocoder::with_base_url(root.path(), url.clone());
        assert!(first.fetch_manifest().expect("first fetch"));
        assert_eq!(requests.lock().unwrap().len(), 1);

        // A new process: a new geocoder over the same root.
        let second = TileGeocoder::with_base_url(root.path(), url);
        assert!(second.fetch_manifest().expect("second fetch"));
        assert!(second.has_manifest());
        assert_eq!(tile_count(&second), 3, "the cached copy is the whole manifest");
        assert_eq!(requests.lock().unwrap().len(), 1, "a fresh cached manifest must not be re-downloaded");
    }

    /// Past max-age the cached copy is revalidated, not re-downloaded: the
    /// request carries its ETag and Last-Modified, and a 304 reuses the body
    /// and restarts the clock.
    #[test]
    fn a_stale_manifest_is_revalidated_and_a_304_reuses_the_cached_copy() {
        let root = Root::new("revalidate");
        let (url, requests) = start_cdn(|head| {
            if !head.starts_with("get /manifest-v4.json") {
                return not_found();
            }
            if head.contains("if-none-match: \"etag-1\"") {
                "HTTP/1.1 304 Not Modified\r\nETag: \"etag-1\"\r\nCache-Control: public, max-age=3600\r\nConnection: close\r\n\r\n".to_string()
            } else {
                ok_response("max-age=0")
            }
        });

        let first = TileGeocoder::with_base_url(root.path(), url.clone());
        assert!(first.fetch_manifest().expect("first fetch"));

        let second = TileGeocoder::with_base_url(root.path(), url.clone());
        assert!(second.fetch_manifest().expect("revalidating fetch"));
        assert_eq!(tile_count(&second), 3, "the 304 served the cached body");
        {
            let seen = requests.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert!(!seen[0].contains("if-none-match"), "nothing to revalidate the first time");
            assert!(seen[1].contains("if-none-match: \"etag-1\""), "{}", seen[1]);
            assert!(seen[1].contains("if-modified-since: sun, 13 sep 2026 23:21:11 gmt"), "{}", seen[1]);
        }

        // The 304's max-age now covers the next launch.
        let third = TileGeocoder::with_base_url(root.path(), url);
        assert!(third.fetch_manifest().expect("third fetch"));
        assert_eq!(requests.lock().unwrap().len(), 2, "revalidated recently, so no request");
    }

    /// Offline launch: a stale cached manifest still beats having none.
    #[test]
    fn an_unreachable_cdn_falls_back_to_the_cached_manifest() {
        let root = Root::new("offline");
        let (url, _requests) = start_cdn(|head| {
            if head.starts_with("get /manifest-v4.json") { ok_response("max-age=0") } else { not_found() }
        });
        assert!(TileGeocoder::with_base_url(root.path(), url).fetch_manifest().expect("seed the cache"));

        let offline = TileGeocoder::with_base_url(root.path(), dead_url());
        assert!(offline.fetch_manifest().expect("the cached copy must be used"));
        assert!(offline.has_manifest());
        assert_eq!(tile_count(&offline), 3);
    }

    /// And with no cache the failure is still reported: the fallback must not
    /// turn "no manifest anywhere" into a success.
    #[test]
    fn no_cache_and_no_cdn_is_still_an_error() {
        let root = Root::new("nothing");
        let g = TileGeocoder::with_base_url(root.path(), dead_url());
        assert!(g.fetch_manifest().is_err());
        assert!(!g.has_manifest());
    }

    /// v4 absent, v3 served: the cache records which file it holds, so the
    /// validators go back to v3 and never to v4.
    #[test]
    fn validators_only_go_to_the_file_they_came_from() {
        let root = Root::new("v3");
        let (url, requests) = start_cdn(|head| {
            if head.starts_with("get /manifest-v3.json") { ok_response("max-age=0") } else { not_found() }
        });
        assert!(TileGeocoder::with_base_url(root.path(), url.clone()).fetch_manifest().expect("v3 fetch"));
        assert!(TileGeocoder::with_base_url(root.path(), url).fetch_manifest().expect("second"));
        let seen = requests.lock().unwrap().clone();
        let v4: Vec<&String> = seen.iter().filter(|h| h.starts_with("get /manifest-v4.json")).collect();
        let v3: Vec<&String> = seen.iter().filter(|h| h.starts_with("get /manifest-v3.json")).collect();
        assert!(v4.iter().all(|h| !h.contains("if-none-match")), "v3's etag must not be sent to v4");
        assert!(v3.last().unwrap().contains("if-none-match: \"etag-1\""));
    }
}

/// What the device keeps follows the CDN: tiles and shards by the manifest's
/// version of their family, city lists by asking whether they changed.
#[cfg(test)]
mod build_version_tests {
    use super::manifest_cache_tests::{dead_url, not_found, start_cdn, Root};
    use super::*;
    use std::time::{Duration, SystemTime};

    const DAY_MS: i64 = 86_400_000;

    fn now_ms() -> i64 {
        chrono::Utc::now().timestamp_millis()
    }

    fn ok(body: &[u8], etag: &str) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nETag: \"{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            etag,
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn status(line: &str) -> Vec<u8> {
        format!("HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", line).into_bytes()
    }

    fn zst(data: &[u8]) -> Vec<u8> {
        zstd::encode_all(data, 1).unwrap()
    }

    /// The request lines a CDN saw, in order.
    fn asked(requests: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        requests
            .lock()
            .unwrap()
            .iter()
            .map(|h| h.split(' ').nth(1).unwrap_or("").to_string())
            .collect()
    }

    fn eventually(what: &str, mut ready: impl FnMut() -> bool) {
        for _ in 0..500 {
            if ready() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("never happened: {}", what);
    }

    fn manifest(tiles_version: &str, addr_version: &str) -> ManifestV3 {
        ManifestV3 {
            version: "4.0".into(),
            updated_at: "2026-11-19T15:36:39Z".into(),
            precision: 4,
            tiles: vec!["9q9y".into()],
            pois: vec!["9q9y".into()],
            pois_version: "p1".into(),
            tiles_version: tiles_version.into(),
            addr_version: addr_version.into(),
            cities_version: String::new(),
        }
    }

    // ------------------------------------------------------------------ URLs

    #[test]
    fn a_version_goes_into_the_url_escaped() {
        assert_eq!(versioned("u".into(), ""), "u");
        assert_eq!(versioned("u".into(), "21919fd87a81a9b0"), "u?v=21919fd87a81a9b0");
        assert_eq!(versioned("u".into(), "2026-11-19T15:36:39Z"), "u?v=2026-11-19T15%3A36%3A39Z");
        assert_eq!(versioned("u".into(), "a b&c=d#e"), "u?v=a%20b%26c%3Dd%23e");
    }

    #[test]
    fn the_manifest_versions_are_read_and_a_manifest_without_them_parses() {
        let v4: ManifestV3 = serde_json::from_str(
            r#"{"version":"4.0","updated_at":"u","precision":4,"tiles":[],"tiles_version":"t","pois":[],"pois_version":"p","cities":["tier1"],"cities_version":"c","addr_version":"a","families_updated_at":"f"}"#,
        )
        .unwrap();
        assert_eq!((v4.tiles_version.as_str(), v4.addr_version.as_str(), v4.cities_version.as_str()), ("t", "a", "c"));
        let v3: ManifestV3 =
            serde_json::from_str(r#"{"version":"3.0","updated_at":"u","precision":4,"tiles":[]}"#).unwrap();
        assert_eq!((v3.tiles_version.as_str(), v3.addr_version.as_str(), v3.cities_version.as_str()), ("", "", ""));
        let root = Root::new("cities-version");
        let g = TileGeocoder::with_base_url(root.path(), "http://127.0.0.1:9".into());
        assert_eq!(g.cities_version(), "", "no manifest");
        g.install_manifest(v4);
        assert_eq!(g.cities_version(), "c");
    }

    #[test]
    fn tiles_and_poi_tiles_are_asked_for_under_their_own_versions() {
        let rt = crate::location::get_shared_runtime();
        let (url, requests) = start_cdn(|_: &str| ok(&zst(b"x"), "e"));
        let root = Root::new("urls");
        let g = TileGeocoder::with_base_url(root.path(), url.clone());
        g.install_manifest(manifest("t1", "a1"));
        g.download_tile("9q9y", rt).unwrap();
        let _ = g.ensure_pois_tile_within("9q9y", rt, None);
        assert_eq!(asked(&requests), ["/tiles/9q9y.sqlite.zst?v=t1", "/pois/9q9y.sqlite.zst?v=p1"]);
        assert_eq!(
            std::fs::read_to_string(root.0.join("tile_9q9y.meta")).unwrap(),
            "2026-11-19T15:36:39Z",
            "a cached tile is still checked against updated_at"
        );

        // A manifest without a tiles version: updated_at, which the manifest
        // always has.
        let older = TileGeocoder::with_base_url(root.path(), url);
        older.install_manifest(manifest("", ""));
        older.download_tile("9q9y", rt).unwrap();
        assert_eq!(
            asked(&requests).last().unwrap(),
            "/tiles/9q9y.sqlite.zst?v=2026-11-19t15%3a36%3a39z",
            "(the stand-in lowercases what it records)"
        );
    }

    // ---------------------------------------------------------------- shards

    /// A shard that names one tile for every street.
    fn shard(tile: &str) -> Vec<u8> {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE addr_index (street_norm TEXT, tile_id TEXT);
             CREATE TABLE poi_index (poi_norm TEXT, tile_id TEXT);
             INSERT INTO addr_index VALUES ('main street', '{}');",
            tile
        ))
        .unwrap();
        file_of(&conn)
    }

    fn file_of(conn: &Connection) -> Vec<u8> {
        let root = Root::new("file");
        let path = root.0.join("x.sqlite");
        conn.execute("VACUUM INTO ?1", [path.to_str().unwrap()]).unwrap();
        std::fs::read(path).unwrap()
    }

    fn shard_on_disk(root: &Root, tile: &str, version: Option<&str>) {
        std::fs::create_dir_all(root.0.join("addr")).unwrap();
        std::fs::write(root.0.join("addr/7.sqlite"), shard(tile)).unwrap();
        if let Some(v) = version {
            std::fs::write(root.0.join("addr/7.meta"), v).unwrap();
        }
    }

    fn lookup(g: &TileGeocoder) -> Vec<String> {
        g.lookup_city_shard_tiles(7, "main".into())
    }

    #[test]
    fn a_shard_is_asked_for_under_its_version_and_then_kept() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&shard("new1")), "e"));
        let root = Root::new("shard_first");
        let g = TileGeocoder::with_base_url(root.path(), url);
        g.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&g), ["new1"]);
        assert_eq!(lookup(&g), ["new1"]);
        assert_eq!(asked(&requests), ["/addr/7.sqlite.zst?v=a1"]);
        let on_disk = Connection::open_with_flags(root.0.join("addr/7.sqlite"), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert!(crate::tile_search::is_folded(&on_disk), "folded when first read");
        for left in ["addr/7.sqlite.tmp", "addr/7.sqlite.fold", "addr/7.sqlite-journal"] {
            assert!(!root.0.join(left).exists(), "{left}");
        }
    }

    /// One kept from before shards were folded too, through a copy put in its
    /// place: a lookup reading the old file meanwhile reads it as it was.
    /// Written in place, its reader would see the new column, and a new version
    /// renamed over it at that moment can corrupt the file.
    #[test]
    fn a_shard_from_before_folding_is_folded_once_and_never_in_place() {
        let root = Root::new("shard_unfolded");
        shard_on_disk(&root, "old1", Some("a1"));
        let file = root.0.join("addr/7.sqlite");
        let reading = Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert!(!crate::tile_search::is_folded(&reading));
        let g = TileGeocoder::with_base_url(root.path(), dead_url());
        g.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&g), ["old1"]);
        let now = Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert!(crate::tile_search::is_folded(&now));
        assert!(!crate::tile_search::is_folded(&reading), "the file being read was not written");
        assert_eq!(reading.query_row("SELECT count(*) FROM addr_index", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        assert!(!root.0.join("addr/7.sqlite.fold").exists() && !root.0.join("addr/7.sqlite-journal").exists());
        assert_eq!(std::fs::read_to_string(root.0.join("addr/7.meta")).unwrap(), "a1");
        assert_eq!(lookup(&g), ["old1"]);
    }

    #[test]
    fn a_shard_with_a_journal_beside_it_is_downloaded_again() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&shard("new1")), "e"));
        let root = Root::new("shard_journal");
        shard_on_disk(&root, "old1", Some("a1"));
        std::fs::write(root.0.join("addr/7.sqlite-journal"), b"left by a write that stopped").unwrap();
        let g = TileGeocoder::with_base_url(root.path(), url);
        g.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&g), ["new1"]);
        assert_eq!(asked(&requests).len(), 1);
        assert!(!root.0.join("addr/7.sqlite-journal").exists());
    }

    /// A shard whose names cannot be folded is read as it came (folded row by
    /// row), and not copied and tried again at every lookup.
    #[test]
    fn a_shard_that_cannot_be_folded_is_read_as_it_came() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE addr_index (street_norm TEXT, tile_id TEXT);
             CREATE TABLE poi_index (poi_norm TEXT, tile_id TEXT);
             INSERT INTO addr_index VALUES ('main street', 'new1');
             CREATE TRIGGER no_writes BEFORE UPDATE ON addr_index BEGIN SELECT RAISE(ABORT, 'read only'); END;",
        )
        .unwrap();
        let data = file_of(&conn);
        let (url, _requests) = start_cdn(move |_: &str| ok(&zst(&data), "e"));
        let root = Root::new("shard_unfoldable");
        let g = TileGeocoder::with_base_url(root.path(), url);
        g.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&g), ["new1"]);
        let on_disk = Connection::open_with_flags(root.0.join("addr/7.sqlite"), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert!(!crate::tile_search::is_folded(&on_disk));
        assert!(!root.0.join("addr/7.sqlite.tmp").exists());
        // A try would copy over this and remove it.
        std::fs::write(root.0.join("addr/7.sqlite.fold"), b"untouched").unwrap();
        assert_eq!(lookup(&g), ["new1"]);
        assert_eq!(std::fs::read(root.0.join("addr/7.sqlite.fold")).unwrap(), b"untouched");
    }

    #[test]
    fn a_shard_of_an_earlier_build_is_downloaded_again() {
        for kept in [None, Some("a0")] {
            let (url, requests) = start_cdn(|_: &str| ok(&zst(&shard("new1")), "e"));
            let root = Root::new("shard_old");
            shard_on_disk(&root, "old1", kept);
            let g = TileGeocoder::with_base_url(root.path(), url);
            g.install_manifest(manifest("t1", "a1"));
            assert_eq!(lookup(&g), ["new1"], "kept under {:?}", kept);
            assert_eq!(lookup(&g), ["new1"]);
            assert_eq!(asked(&requests).len(), 1);
            assert_eq!(std::fs::read_to_string(root.0.join("addr/7.meta")).unwrap(), "a1");
        }
    }

    /// Without the pause every keystroke would wait for a server that is not
    /// answering.
    #[test]
    fn a_shard_that_cannot_be_refreshed_is_used_as_it_is_and_asked_for_once() {
        let (url, requests) = start_cdn(|_: &str| status("503 Service Unavailable"));
        let root = Root::new("shard_503");
        shard_on_disk(&root, "old1", Some("a0"));
        let g = TileGeocoder::with_base_url(root.path(), url);
        g.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&g), ["old1"]);
        assert_eq!(lookup(&g), ["old1"]);
        assert_eq!(asked(&requests).len(), 1);
        assert_eq!(std::fs::read_to_string(root.0.join("addr/7.meta")).unwrap(), "a0");

        let offline = TileGeocoder::with_base_url(root.path(), dead_url());
        offline.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&offline), ["old1"]);
    }

    #[test]
    fn a_download_that_is_not_a_zstd_file_leaves_the_shard() {
        let (url, _requests) = start_cdn(|_: &str| ok(b"<html>", "e"));
        let root = Root::new("shard_html");
        shard_on_disk(&root, "old1", Some("a0"));
        let g = TileGeocoder::with_base_url(root.path(), url);
        g.install_manifest(manifest("t1", "a1"));
        assert_eq!(lookup(&g), ["old1"]);
    }

    #[test]
    fn a_shard_the_new_build_does_not_have_is_dropped() {
        let (url, _requests) = start_cdn(|_: &str| not_found());
        let root = Root::new("shard_404");
        shard_on_disk(&root, "old1", Some("a0"));
        let g = TileGeocoder::with_base_url(root.path(), url);
        g.install_manifest(manifest("t1", "a1"));
        assert!(lookup(&g).is_empty());
        assert!(!root.0.join("addr/7.sqlite").exists());
        assert!(!root.0.join("addr/7.meta").exists());
    }

    #[test]
    fn without_a_shard_version_a_shard_is_used_without_asking() {
        let root = Root::new("shard_noversion");
        shard_on_disk(&root, "old1", None);
        let g = TileGeocoder::with_base_url(root.path(), dead_url());
        assert_eq!(lookup(&g), ["old1"], "no manifest yet");
        g.install_manifest(manifest("t1", ""));
        assert_eq!(lookup(&g), ["old1"], "a manifest without addr_version");
        assert!(g.shard_refresh_failed.lock().unwrap().is_empty(), "nothing was asked");
    }

    #[test]
    fn clear_cache_takes_the_shard_sidecars() {
        let root = Root::new("shard_clear");
        shard_on_disk(&root, "old1", Some("a0"));
        TileGeocoder::with_base_url(root.path(), dead_url()).clear_cache().unwrap();
        assert!(!root.0.join("addr").exists());
    }

    // ------------------------------------------------------------ city lists

    /// A published city list holding one town.
    fn list(town: &str) -> Vec<u8> {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cities (
                 geoname_id INTEGER PRIMARY KEY, name TEXT, ascii_name TEXT,
                 country_code TEXT, admin1 TEXT, population INTEGER,
                 lat REAL, lng REAL, tile_id TEXT, tile_ids TEXT, has_shard INTEGER);
             CREATE VIRTUAL TABLE cities_fts USING fts5(name, ascii_name);",
        )
        .unwrap();
        conn.execute("INSERT INTO cities VALUES (1, ?1, ?1, 'US', '', 1000, 0, 0, 'aaaa', '', 0)", [town]).unwrap();
        conn.execute("INSERT INTO cities_fts (rowid, name, ascii_name) VALUES (1, ?1, ?1)", [town]).unwrap();
        file_of(&conn)
    }

    const TIER1: &str = "cities-tier1.sqlite";
    const COUNTRY: &str = "cities-country.sqlite";

    /// A tier 1 on the device that holds "Oldtown".
    fn old_tier1(root: &Root, meta: Option<CityListMeta>, file_age: Duration) -> std::path::PathBuf {
        let path = root.0.join(TIER1);
        std::fs::write(&path, list("Oldtown")).unwrap();
        if let Some(meta) = meta {
            meta.write(&path);
        }
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() - file_age).unwrap();
        path
    }

    fn meta(source: String, days: i64) -> CityListMeta {
        CityListMeta {
            source,
            etag: Some("\"old\"".into()),
            last_modified: None,
            checked_at_ms: now_ms() - days * DAY_MS,
        }
    }

    fn finds(idx: &CityIndex, town: &str) -> bool {
        idx.search(town.into(), 5).iter().any(|r| r.name == town)
    }

    const MONTH: Duration = Duration::from_secs(30 * 86_400);
    const FRESH: Duration = Duration::from_secs(60);

    #[test]
    fn a_list_answers_at_once_and_is_replaced_behind_the_search() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_replaced");
        let path = old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 8)), MONTH);
        let idx = CityIndex::new(root.path());
        assert!(finds(&idx, "Oldtown"), "the copy on the device answers this search");
        eventually("the new list is in use", || finds(&idx, "Newtown"));
        assert!(!finds(&idx, "Oldtown"));
        assert_eq!(requests.lock().unwrap().len(), 1, "one question for all those searches");
        assert!(requests.lock().unwrap()[0].contains("if-none-match: \"old\""));
        let kept = CityListMeta::read(&path).unwrap();
        assert_eq!(kept.etag.as_deref(), Some("\"new\""));
        assert!(now_ms() - kept.checked_at_ms < 60_000);
        assert!(finds(&CityIndex::new(root.path()), "Newtown"), "and on disk");
        assert!(!root.0.join("cities-tier1.sqlite.new").exists());
    }

    /// The apps search with this one only, so it has to ask too.
    #[test]
    fn a_ranked_search_replaces_a_list_behind_it_as_well() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_replaced_ranked");
        old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 8)), MONTH);
        let idx = CityIndex::new(root.path());
        let finds = |town: &str| {
            let options = crate::town_search::CitySearchOptions {
                focus_lat: None,
                focus_lng: None,
                home_country: None,
                languages: vec![],
                typing: true,
                nearly: true,
            };
            idx.search_ranked(town.into(), 5, options).iter().any(|r| r.name == town)
        };
        assert!(finds("Oldtown"));
        eventually("the new list is in use", || finds("Newtown"));
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn an_unchanged_list_costs_one_empty_answer() {
        let (url, requests) = start_cdn(|_: &str| status("304 Not Modified"));
        let root = Root::new("list_304");
        let path = old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 8)), MONTH);
        let idx = CityIndex::new(root.path());
        assert!(finds(&idx, "Oldtown"));
        eventually("the check is recorded", || {
            CityListMeta::read(&path).is_some_and(|m| now_ms() - m.checked_at_ms < 60_000)
        });
        let again = CityIndex::new(root.path());
        assert!(finds(&again, "Oldtown"));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(requests.lock().unwrap().len(), 1, "checked today, so the next start asks nothing");
        assert_eq!(CityListMeta::read(&path).unwrap().etag.as_deref(), Some("\"old\""));
    }

    #[test]
    fn a_list_checked_this_week_is_not_asked_about() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_fresh");
        old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 6)), MONTH);
        let idx = CityIndex::new(root.path());
        assert!(finds(&idx, "Oldtown"));
        std::thread::sleep(Duration::from_millis(200));
        assert!(requests.lock().unwrap().is_empty());
    }

    /// A new version of the town lists in the manifest: a list checked this week
    /// is asked about at its next search, once for that version.
    #[test]
    fn a_new_version_of_the_lists_asks_about_one_checked_this_week() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_version");
        old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 1)), MONTH);
        let idx = CityIndex::new(root.path());
        idx.follow_lists_version(String::new());
        assert!(finds(&idx, "Oldtown"));
        std::thread::sleep(Duration::from_millis(200));
        assert!(requests.lock().unwrap().is_empty(), "no version: the week stands");

        idx.follow_lists_version("c1".into());
        assert!(finds(&idx, "Oldtown"), "the copy here answers this search");
        eventually("the new list is in use", || finds(&idx, "Newtown"));
        assert_eq!(requests.lock().unwrap().len(), 1);

        let again = CityIndex::new(root.path());
        again.follow_lists_version("c1".into());
        assert!(finds(&again, "Newtown"));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(requests.lock().unwrap().len(), 1, "once for a version");
    }

    /// Every list on every device today: no sidecar, and as old as its file.
    #[test]
    fn a_list_from_before_the_sidecars_is_as_old_as_its_file() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_nosidecar");
        old_tier1(&root, None, MONTH);
        let mut idx = CityIndex::new(root.path());
        idx.cdn_url = url;
        assert!(finds(&idx, "Oldtown"));
        eventually("the new list is in use", || finds(&idx, "Newtown"));
        assert_eq!(asked(&requests), ["/cities/cities-tier1.sqlite.zst"]);
        assert!(!requests.lock().unwrap()[0].contains("if-none-match"));

        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_nosidecar_new");
        old_tier1(&root, None, FRESH);
        let mut idx = CityIndex::new(root.path());
        idx.cdn_url = url;
        assert!(finds(&idx, "Oldtown"));
        std::thread::sleep(Duration::from_millis(200));
        assert!(requests.lock().unwrap().is_empty(), "written a minute ago");
    }

    /// The published URL of a tier kept without a sidecar is the one the apps
    /// pass to `ensure_tier1`.
    #[test]
    fn a_tier_is_published_where_the_apps_ask_for_it() {
        let idx = CityIndex::new(Root::new("list_url").path());
        assert_eq!(
            format!("{}/cities/{}.zst", idx.cdn_url, CityIndex::tier_filename(1)),
            "https://geocoding.pingolin.com/cities/cities-tier1.sqlite.zst"
        );
    }

    #[test]
    fn what_is_not_a_list_never_takes_the_place_of_one() {
        for (what, body) in [
            ("not zstd", b"<html>".to_vec()),
            ("not sqlite", zst(b"<html>")),
            ("another database", zst(&shard("x"))),
        ] {
            let (url, requests) = start_cdn(move |_: &str| ok(&body, "new"));
            let root = Root::new("list_bad");
            let path = old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 8)), MONTH);
            let idx = CityIndex::new(root.path());
            assert!(finds(&idx, "Oldtown"));
            eventually("the CDN is asked", || !requests.lock().unwrap().is_empty());
            std::thread::sleep(Duration::from_millis(200));
            assert!(finds(&idx, "Oldtown"), "{}", what);
            assert!(finds(&CityIndex::new(root.path()), "Oldtown"), "{}", what);
            assert_eq!(CityListMeta::read(&path).unwrap().etag.as_deref(), Some("\"old\""), "{}", what);
            assert!(!root.0.join("cities-tier1.sqlite.new").exists(), "{}", what);
        }
    }

    #[test]
    fn without_a_connection_the_list_stays_and_the_question_waits_an_hour() {
        let root = Root::new("list_offline");
        let path = old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", dead_url()), 8)), MONTH);
        let idx = CityIndex::new(root.path());
        assert!(finds(&idx, "Oldtown"));
        let next = idx.recheck_at_ms.lock().unwrap()[1];
        assert!((next - now_ms() - CITY_LIST_RETRY_MS).abs() < 60_000);
        assert!(finds(&idx, "Oldtown"));
        assert_eq!(idx.recheck_at_ms.lock().unwrap()[1], next, "not put off by the next search");
        std::thread::sleep(Duration::from_millis(200));
        assert!(CityListMeta::read(&path).unwrap().is_due(now_ms()), "and still due for the next start");
    }

    /// "Clear cache" while a new list is on its way: it must not come back.
    #[test]
    fn a_list_cleared_meanwhile_stays_cleared() {
        let (answer, wait) = std::sync::mpsc::channel::<()>();
        let (url, requests) = start_cdn(move |_: &str| {
            let _ = wait.recv_timeout(Duration::from_secs(10));
            ok(&zst(&list("Newtown")), "new")
        });
        let root = Root::new("list_cleared");
        old_tier1(&root, Some(meta(format!("{}/cities/t1.zst", url), 8)), MONTH);
        let idx = CityIndex::new(root.path());
        assert!(finds(&idx, "Oldtown"));
        eventually("the CDN is asked", || !requests.lock().unwrap().is_empty());
        idx.clear_cache().unwrap();
        answer.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        assert!(!idx.is_tier1_loaded());
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0, "no list, no sidecar, nothing staged");
    }

    #[test]
    fn a_first_download_records_where_it_came_from() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_first");
        let idx = CityIndex::new(root.path());
        let source = format!("{}/cities/cities-tier1.sqlite.zst", url);
        idx.ensure_tier1(source.clone()).unwrap();
        assert!(finds(&idx, "Newtown"));
        let kept = CityListMeta::read(&root.0.join(TIER1)).unwrap();
        assert_eq!((kept.source, kept.etag.as_deref()), (source, Some("\"new\"")));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(requests.lock().unwrap().len(), 1, "just downloaded, so the search asks nothing");
    }

    #[test]
    fn a_file_that_is_not_a_list_is_downloaded_again() {
        let (url, _requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("list_damaged");
        std::fs::write(root.0.join(TIER1), b"cut short").unwrap();
        let idx = CityIndex::new(root.path());
        assert!(!idx.is_tier1_loaded());
        idx.ensure_tier1(format!("{}/cities/cities-tier1.sqlite.zst", url)).unwrap();
        assert!(finds(&idx, "Newtown"));
    }

    #[test]
    fn a_tier_that_is_not_published_is_an_error() {
        let (url, requests) = start_cdn(|_: &str| not_found());
        let root = Root::new("list_404");
        let idx = CityIndex::new(root.path());
        assert!(idx.ensure_tier1(format!("{}/cities/cities-tier1.sqlite.zst", url)).is_err());
        assert_eq!(requests.lock().unwrap().len(), 3);
        assert!(!idx.is_tier1_loaded());
    }

    #[test]
    fn the_country_list_is_used_replaced_and_told_apart() {
        let (url, requests) = start_cdn(|head: &str| {
            if head.starts_with("get /us.zst") {
                ok(&zst(&list("Springfield")), "us")
            } else if head.starts_with("get /fr.zst") {
                ok(&zst(&list("Nantes")), "fr")
            } else {
                not_found().into_bytes()
            }
        });
        let root = Root::new("country");
        let path = root.0.join(COUNTRY);

        // First download.
        let first = CityIndex::new(root.path());
        assert!(first.ensure_country_tier(format!("{}/us.zst", url)).unwrap());
        assert!(finds(&first, "Springfield"));
        assert_eq!(asked(&requests), ["/us.zst"]);

        // The next start finds it on disk and asks nothing.
        let second = CityIndex::new(root.path());
        assert!(second.ensure_country_tier(format!("{}/us.zst", url)).unwrap());
        assert_eq!(asked(&requests), ["/us.zst"]);

        // Another country is not answered from it.
        let moved = CityIndex::new(root.path());
        assert!(moved.ensure_country_tier(format!("{}/fr.zst", url)).unwrap());
        assert!(finds(&moved, "Nantes"));
        assert!(!finds(&moved, "Springfield"));
        assert_eq!(asked(&requests), ["/us.zst", "/fr.zst"]);
        assert_eq!(CityListMeta::read(&path).unwrap().source, format!("{}/fr.zst", url));

        // A country without a file: a miss.
        let nowhere = CityIndex::new(root.path());
        assert!(!nowhere.ensure_country_tier(format!("{}/aq.zst", url)).unwrap());
        assert!(!nowhere.is_country_tier_loaded());
    }

    #[test]
    fn a_country_list_from_before_the_sidecars_is_used_and_replaced_behind_the_search() {
        let (url, requests) = start_cdn(|_: &str| ok(&zst(&list("Newtown")), "new"));
        let root = Root::new("country_old");
        let path = root.0.join(COUNTRY);
        std::fs::write(&path, list("Oldtown")).unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(SystemTime::now() - MONTH).unwrap();
        let idx = CityIndex::new(root.path());
        assert!(idx.ensure_country_tier(format!("{}/us.zst", url)).unwrap());
        assert!(requests.lock().unwrap().is_empty(), "opening it waits for nothing");
        assert!(finds(&idx, "Oldtown"));
        eventually("the new list is in use", || finds(&idx, "Newtown"));
        assert_eq!(asked(&requests), ["/us.zst"]);
    }

    #[test]
    fn clear_cache_takes_the_sidecars() {
        let root = Root::new("list_clear");
        old_tier1(&root, Some(meta("s".into(), 1)), MONTH);
        std::fs::write(root.0.join("cities-tier1.sqlite.new"), b"x").unwrap();
        std::fs::write(root.0.join("cities-country.meta"), b"x").unwrap();
        CityIndex::new(root.path()).clear_cache().unwrap();
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
    }
}

#[cfg(test)]
mod compact_download_tests {
    use super::*;
    use std::io::{Read, Write};

    const AREAS: &[u8] = include_bytes!("../tests/data/compact-sample-areas.bin");
    const PLACES: &[u8] = include_bytes!("../tests/data/compact-sample-places.bin");

    /// Files by path, with byte ranges; anything else is a 404. Every request is logged.
    pub(super) fn serve(files: HashMap<String, Vec<u8>>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("").split('?').next().unwrap_or("").to_string();
                let range = req.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("range: bytes=").map(|r| r.trim().to_string()));
                log.lock().unwrap().push(match &range { Some(r) => format!("{path} {r}"), None => path.clone() });
                let (status, body) = match (files.get(&path), range) {
                    (Some(f), Some(r)) => {
                        let (a, b) = r.split_once('-').unwrap();
                        let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                        ("206 Partial Content", f[a..=b.min(f.len() - 1)].to_vec())
                    }
                    (Some(f), None) => ("200 OK", f.clone()),
                    (None, _) => ("404 Not Found", Vec::new()),
                };
                let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(&body);
            }
        });
        (base, asked)
    }

    fn sha(b: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(b))
    }

    fn compact_manifest(areas_from: &str, areas: &[u8]) -> Vec<u8> {
        serde_json::json!({"version": 1, "families": {
            "areas": {"version": "a1", "path": "compact-v1/areas/", "source_version": areas_from,
                      "regions": {"9q9": {"bytes": areas.len(), "sha256": sha(areas), "cells": 3}}},
            "places": {"version": "pl1", "path": "compact-v1/places/", "source_version": "p1",
                       "regions": {"9q9": {"bytes": PLACES.len(), "sha256": sha(PLACES), "cells": 1}}}}})
        .to_string()
        .into_bytes()
    }

    /// The area file as the CDN has it today, with one address of its own: what
    /// the fallback downloads.
    fn classic_tile(street: &str) -> Vec<u8> {
        // Tests run side by side: each tile in a folder of its own.
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pgn_classic_{}_{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT, house_number TEXT, street TEXT, city TEXT,
                 state TEXT, postcode TEXT, country TEXT, lat REAL, lng REAL, source TEXT, confidence REAL);
             CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, lat REAL, lng REAL, city TEXT, state TEXT, country TEXT);
             CREATE VIRTUAL TABLE addresses_fts USING fts5(text, content='addresses', content_rowid='id');",
        )
        .unwrap();
        conn.execute("INSERT INTO addresses (text, house_number, street, city, state, lat, lng, confidence)
                      VALUES (?1, '1', ?2, 'Ripon', 'CA', 37.74, -121.12, 1.0)", rusqlite::params![format!("1 {street}"), street]).unwrap();
        conn.execute_batch("INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');").unwrap();
        drop(conn);
        let raw = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        zstd::encode_all(raw.as_slice(), 3).unwrap()
    }

    fn geocoder(name: &str, base: &str) -> (TileGeocoder, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("pgn_compact_dl_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let g = TileGeocoder::with_base_url(dir.to_string_lossy().to_string(), base.to_string());
        g.install_manifest(ManifestV3 {
            version: "4.0".into(),
            updated_at: "u1".into(),
            precision: 4,
            tiles: vec!["9q9y".into(), "9q9yb".into(), "9q9z".into()],
            pois: vec!["9q9y".into()],
            pois_version: "p1".into(),
            tiles_version: "t1".into(),
            addr_version: String::new(),
            cities_version: String::new(),
        });
        (g, dir)
    }

    fn files(areas_from: &str, areas: &[u8]) -> HashMap<String, Vec<u8>> {
        HashMap::from([
            ("/compact-v1/manifest-compact-v1.json".to_string(), compact_manifest(areas_from, areas)),
            ("/compact-v1/areas/9q9.bin".to_string(), areas.to_vec()),
            ("/compact-v1/places/9q9.bin".to_string(), PLACES.to_vec()),
            ("/tiles/9q9y.sqlite.zst".to_string(), classic_tile("Fallback Road")),
        ])
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// The area and place files come from their compact cells: the manifest, a
    /// pack's directory and the cell, never the file itself; and they are searched
    /// as the files are.
    #[test]
    fn the_files_come_from_their_compact_cells() {
        let (base, asked) = serve(files("t1", AREAS));
        let (g, dir) = geocoder("on", &base);
        g.set_compact_files(true);
        let rt = rt();
        g.download_tile("9q9y", &rt).unwrap();
        g.download_tile("9q9yb", &rt).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("tile_9q9y.meta")).unwrap(), "u1", "the staleness check reads what it always read");
        g.load_tile_from_disk("9q9y", dir.join("tile_9q9y.sqlite").to_str().unwrap()).unwrap();
        let rows = g.forward_near("1220 canal drive", 5, Some(37.7417), Some(-121.1244));
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1220 Canal Drive".to_string()), "{rows:?}");
        g.ensure_pois_tile_within("9q9y", &rt, None).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("poi_9q9y.meta")).unwrap(), "p1");
        let asked = asked.lock().unwrap().clone();
        assert!(!asked.iter().any(|a| a.starts_with("/tiles/") || a.starts_with("/pois/")), "{asked:?}");
        assert_eq!(asked.iter().filter(|a| a.starts_with("/compact-v1/manifest")).count(), 1, "the manifest once: {asked:?}");
        assert_eq!(asked.iter().filter(|a| a.starts_with("/compact-v1/areas/9q9.bin 0-")).count(), 1, "the directory once for two cells: {asked:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Compact files of another version than the app's files are not taken: the
    /// file itself is.
    #[test]
    fn compact_files_of_another_version_are_not_taken() {
        let (base, asked) = serve(files("t0", AREAS));
        let (g, dir) = geocoder("version", &base);
        g.set_compact_files(true);
        g.download_tile("9q9y", &rt()).unwrap();
        let conn = Connection::open(dir.join("tile_9q9y.sqlite")).unwrap();
        let text: String = conn.query_row("SELECT text FROM addresses", [], |r| r.get(0)).unwrap();
        assert_eq!(text, "1 Fallback Road");
        let asked = asked.lock().unwrap().clone();
        assert!(!asked.iter().any(|a| a.starts_with("/compact-v1/areas/")), "{asked:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Off unless turned on (COMPACT_FILES_ENABLED): not even the compact manifest
    /// is asked for.
    #[test]
    fn off_by_default() {
        let (base, asked) = serve(files("t1", AREAS));
        let (g, dir) = geocoder("off", &base);
        g.download_tile("9q9y", &rt()).unwrap();
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked, ["/tiles/9q9y.sqlite.zst"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged cell is not written: the file itself is downloaded instead.
    #[test]
    fn a_damaged_cell_falls_back_to_the_file() {
        let mut damaged = AREAS.to_vec();
        let first = crate::compact::parse_directory(AREAS).unwrap()[0].clone();
        damaged[first.offset as usize + 10] ^= 0x01;
        let (base, _) = serve(files("t1", &damaged));
        let (g, dir) = geocoder("damaged", &base);
        g.set_compact_files(true);
        g.download_tile("9q9y", &rt()).unwrap();
        let conn = Connection::open(dir.join("tile_9q9y.sqlite")).unwrap();
        let text: String = conn.query_row("SELECT text FROM addresses", [], |r| r.get(0)).unwrap();
        assert_eq!(text, "1 Fallback Road");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod landmark_search_tests {
    use super::*;

    type Place<'a> = (i64, &'a str, &'a str, &'a str, &'a str, f64, f64, i64, &'a str);

    /// A list of well-known places as the build writes it:
    /// (id, name, own names, names by language, country, lat, lng, popularity, locality).
    fn write_list(conn: &Connection, places: &[Place]) {
        conn.execute_batch(
            "CREATE TABLE cities (geoname_id INTEGER PRIMARY KEY, name TEXT NOT NULL, ascii_name TEXT NOT NULL,
                 alt_names TEXT NOT NULL DEFAULT '', country_code TEXT NOT NULL, admin1 TEXT NOT NULL, lat REAL NOT NULL,
                 lng REAL NOT NULL, population INTEGER NOT NULL, own_names TEXT NOT NULL DEFAULT '', lang_names TEXT NOT NULL DEFAULT '',
                 tile_id TEXT NOT NULL, tile_ids TEXT NOT NULL DEFAULT '', has_shard INTEGER NOT NULL DEFAULT 0,
                 popularity INTEGER NOT NULL, category TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '',
                 locality TEXT NOT NULL DEFAULT '', wikidata TEXT NOT NULL DEFAULT '', source_id TEXT NOT NULL);
             CREATE VIRTUAL TABLE cities_fts USING fts5(name, ascii_name, alt_names, admin1, country_code,
                 content='cities', content_rowid='geoname_id', tokenize='unicode61 remove_diacritics 2');",
        )
        .unwrap();
        for (id, name, own, lang, cc, lat, lng, popularity, locality) in places {
            let alt: Vec<String> = own.split(", ").chain(lang.split(", ").map(|l| l.split_once(':').map_or(l, |x| x.1)))
                .filter(|n| !n.is_empty()).map(|n| n.to_lowercase()).collect();
            conn.execute(
                "INSERT INTO cities (geoname_id, name, ascii_name, alt_names, country_code, admin1, lat, lng, population,
                     own_names, lang_names, tile_id, popularity, region, locality, source_id)
                 VALUES (?1, ?2, ?2, ?3, ?4, '', ?5, ?6, ?7, ?8, ?9, 'u09t', ?7, 'Region', ?10, 'osm')",
                rusqlite::params![id, name, alt.join(", "), cc, lat, lng, popularity, own, lang, locality],
            )
            .unwrap();
        }
        conn.execute_batch("INSERT INTO cities_fts(cities_fts) VALUES('rebuild');").unwrap();
    }

    const PLACES: &[Place<'static>] = &[
        (1, "Eiffel Tower", "Tour Eiffel", "de:Eiffelturm, es:Torre Eiffel", "FR", 48.8588, 2.2943, 79200, "Paris"),
        (2, "Novotel Paris Centre Eiffel Tower", "", "", "FR", 48.8510, 2.2880, 15400, "Paris"),
        (3, "Statue of Liberty", "", "", "US", 40.6892, -74.0445, 70200, "New York"),
        (4, "Gallo Center for the Arts", "", "", "US", 37.6396, -120.9969, 12000, ""),
    ];

    fn index() -> CityIndex {
        let idx = CityIndex::new(std::env::temp_dir().join(format!("pgn_landmarks_{}", std::process::id())).to_string_lossy().to_string());
        let conn = Connection::open_in_memory().unwrap();
        write_list(&conn, PLACES);
        *idx.landmarks1.lock().unwrap() = Some(conn);
        let towns = Connection::open_in_memory().unwrap();
        write_list(&towns, &[(2988507, "Paris", "", "", "FR", 48.8534, 2.3488, 2138551, "")]);
        *idx.tier1.lock().unwrap() = Some(towns);
        idx
    }

    fn from(home: &str, languages: &[&str]) -> CitySearchOptions {
        CitySearchOptions {
            focus_lat: Some(37.64),
            focus_lng: Some(-120.99),
            home_country: Some(home.to_string()),
            languages: languages.iter().map(|l| l.to_string()).collect(),
            typing: false,
            nearly: true,
        }
    }

    /// The Eiffel Tower by its English name, by its French one as everyone may, and
    /// in German for someone who uses German; where it is comes with it.
    #[test]
    fn a_famous_place_is_found_by_its_names() {
        let idx = index();
        for (typed, languages) in [("eiffel tower", &["en"][..]), ("tour eiffel", &["en"]), ("eiffelturm", &["de"])] {
            let found = idx.search_landmarks(typed.into(), 3, from("US", languages));
            assert_eq!(found.first().map(|p| (p.name.as_str(), p.called, p.admin1_name.as_str())), Some(("Eiffel Tower", true, "Paris")), "{typed}");
        }
        let gallo = &idx.search_landmarks("gallo center".into(), 1, from("US", &["en"]))[0];
        assert_eq!(gallo.admin1_name, "Region", "a place without a locality says its region");
    }

    /// What a place is comes with it, as its list says: a town's ranking tells a
    /// station named after a street from the street by it. A town says nothing.
    #[test]
    fn a_famous_place_says_what_it_is() {
        let idx = index();
        idx.landmarks1.lock().unwrap().as_ref().unwrap()
            .execute("UPDATE cities SET category = 'transport,transport:public,transport:station' WHERE geoname_id = 2", [])
            .unwrap();
        let hotel = idx.search_landmarks("novotel paris centre eiffel tower".into(), 1, from("US", &["en"]));
        assert_eq!(hotel.first().map(|p| p.category.as_str()), Some("transport,transport:public,transport:station"));
        let tower = idx.search_landmarks("eiffel tower".into(), 1, from("US", &["en"]));
        assert_eq!(tower.first().map(|p| p.category.as_str()), Some(""));
        assert_eq!(idx.search_ranked("paris".into(), 1, from("US", &["en"])).first().map(|p| p.category.as_str()), Some(""));
    }

    /// A list already on disk opens without a download; one that is not there
    /// stays shut, and nothing is asked for.
    #[test]
    fn a_list_on_disk_opens_without_a_download() {
        let dir = std::env::temp_dir().join(format!("pgn_landmarks_open_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let idx = CityIndex::new(dir.to_string_lossy().to_string());
        let file = Connection::open(idx.tier_path(LANDMARKS_1)).unwrap();
        write_list(&file, PLACES);
        drop(file);
        assert!(!idx.is_landmarks_loaded(1));
        assert!(idx.open_landmarks(1));
        assert!(idx.is_landmarks_loaded(1));
        assert_eq!(idx.search_landmarks("eiffel tower".into(), 1, from("US", &["en"])).first().map(|p| p.name.as_str()), Some("Eiffel Tower"));
        assert!(!idx.open_landmarks(2), "no file, and no download");
        assert!(!idx.is_landmarks_loaded(2));
        assert!(!idx.open_landmarks(3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Towns and famous places stay apart: the town search finds no place, the
    /// place search no town.
    #[test]
    fn towns_and_famous_places_stay_apart() {
        let idx = index();
        assert!(idx.search_ranked("eiffel tower".into(), 6, from("US", &["en"])).is_empty());
        let places = idx.search_landmarks("paris".into(), 6, from("US", &["en"]));
        assert!(places.iter().all(|p| p.geoname_id != 2988507), "{:?}", places.iter().map(|p| &p.name).collect::<Vec<_>>());
    }

    /// A misspelt famous place is found as a misspelling, and only when asked to be.
    #[test]
    fn a_misspelt_famous_place() {
        let idx = index();
        let found = idx.search_landmarks("eifel tower".into(), 3, from("US", &["en"]));
        assert_eq!(found.first().map(|p| (p.name.as_str(), p.called, p.match_rank)), Some(("Eiffel Tower", false, 4)));
        let mut options = from("US", &["en"]);
        options.nearly = false;
        assert!(idx.search_landmarks("eifel tower".into(), 3, options).is_empty());
    }

    /// A list is downloaded, opened and kept with where it came from, so it is
    /// rechecked as the town lists are.
    #[test]
    fn a_list_is_downloaded_and_kept() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("pgn_landmarks_dl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("source.sqlite");
        write_list(&Connection::open(&file).unwrap(), PLACES);
        let body = zstd::encode_all(std::fs::read(&file).unwrap().as_slice(), 3).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/compact-v1/landmarks/landmarks-1.sqlite.zst", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"l1\"\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(&body);
            }
        });
        let store = dir.join("lists");
        std::fs::create_dir_all(&store).unwrap();
        let idx = CityIndex::new(store.to_string_lossy().to_string());
        assert!(!idx.is_landmarks_loaded(1));
        idx.ensure_landmarks(1, url.clone()).unwrap();
        assert!(idx.is_landmarks_loaded(1) && !idx.is_landmarks_loaded(2));
        let meta = CityListMeta::read(&store.join("landmarks-1.sqlite")).unwrap();
        assert_eq!((meta.source.as_str(), meta.etag.as_deref()), (url.as_str(), Some("\"l1\"")));
        assert_eq!(idx.search_landmarks("statue of liberty".into(), 1, from("US", &["en"]))[0].name, "Statue of Liberty");
        assert!(matches!(idx.ensure_landmarks(3, url), Err(MobileError::InvalidInput(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }
}


#[cfg(test)]
mod parallel_load_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const AREAS: &[u8] = include_bytes!("../tests/data/compact-sample-areas.bin");
    const PLACES: &[u8] = include_bytes!("../tests/data/compact-sample-places.bin");

    struct Served {
        base: String,
        asked: Arc<Mutex<Vec<String>>>,
        most_at_once: Arc<AtomicUsize>,
    }

    /// Files by path, with byte ranges, anything else a 404: each request answered
    /// on a thread of its own after `delay`, logged, and counted while it waits.
    fn serve(files: HashMap<String, Vec<u8>>, delay: std::time::Duration) -> Served {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let most_at_once = Arc::new(AtomicUsize::new(0));
        let (files, log, most) = (Arc::new(files), asked.clone(), most_at_once.clone());
        let now = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let (files, log, most, now) = (files.clone(), log.clone(), most.clone(), now.clone());
                std::thread::spawn(move || {
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("").split('?').next().unwrap_or("").to_string();
                    let range = req.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("range: bytes=").map(|r| r.trim().to_string()));
                    log.lock().unwrap().push(match &range { Some(r) => format!("{path} {r}"), None => path.clone() });
                    most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(delay);
                    now.fetch_sub(1, Ordering::SeqCst);
                    let (status, body) = match (files.get(&path), range) {
                        (Some(f), Some(r)) => {
                            let (a, b) = r.split_once('-').unwrap();
                            let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                            ("206 Partial Content", f[a..=b.min(f.len() - 1)].to_vec())
                        }
                        (Some(f), None) => ("200 OK", f.clone()),
                        (None, _) => ("404 Not Found", Vec::new()),
                    };
                    let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = s.write_all(&body);
                });
            }
        });
        Served { base, asked, most_at_once }
    }

    /// An area file as the CDN has it, zstd'd, with the one address "1 <street>".
    fn tile(street: &str) -> Vec<u8> {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("pgn_par_tile_{}_{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT, house_number TEXT, street TEXT, city TEXT,
                 state TEXT, postcode TEXT, country TEXT, lat REAL, lng REAL, source TEXT, confidence REAL);
             CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, lat REAL, lng REAL, city TEXT, state TEXT, country TEXT);
             CREATE VIRTUAL TABLE addresses_fts USING fts5(text, content='addresses', content_rowid='id');",
        )
        .unwrap();
        conn.execute("INSERT INTO addresses (text, house_number, street, city, state, lat, lng, confidence)
                      VALUES (?1, '1', ?2, 'Ripon', 'CA', 37.74, -121.12, 1.0)", rusqlite::params![format!("1 {street}"), street]).unwrap();
        conn.execute_batch("INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');").unwrap();
        drop(conn);
        let raw = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        zstd::encode_all(raw.as_slice(), 3).unwrap()
    }

    fn geocoder(name: &str, base: &str, tiles: &[&str], pois: &[&str]) -> (TileGeocoder, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("pgn_par_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let g = TileGeocoder::with_base_url(dir.to_string_lossy().to_string(), base.to_string());
        g.install_manifest(ManifestV3 {
            version: "4.0".into(),
            updated_at: "u1".into(),
            precision: 4,
            tiles: tiles.iter().map(|t| t.to_string()).collect(),
            pois: pois.iter().map(|t| t.to_string()).collect(),
            pois_version: "p1".into(),
            tiles_version: "t1".into(),
            addr_version: String::new(),
            cities_version: String::new(),
        });
        (g, dir)
    }

    const IDS: [&str; 6] = ["9q9y", "9q9v", "9q9z", "9q9w", "9q9x", "9q9t"];
    const STREETS: [&str; 6] = ["Alder Road", "Birch Road", "Cedar Road", "Dogwood Road", "Elm Road", "Fir Road"];

    /// A town's tiles load side by side, and a tile two callers want at once is
    /// fetched once: here two searches ask for all six (one of them twice, and one
    /// id the manifest doesn't hold) at the same moment.
    #[test]
    fn tiles_load_side_by_side_and_each_once() {
        let files = IDS.iter().zip(STREETS).map(|(id, street)| (format!("/tiles/{id}.sqlite.zst"), tile(street))).collect();
        let served = serve(files, std::time::Duration::from_millis(300));
        let (g, dir) = geocoder("side", &served.base, &IDS, &[]);
        let mut wanted: Vec<String> = IDS.iter().map(|s| s.to_string()).collect();
        wanted.extend(["9q9y".to_string(), "zzzz".to_string()]);
        let counts: Vec<u32> = std::thread::scope(|s| {
            let a = s.spawn(|| g.ensure_tiles_loaded_by_ids(wanted.clone()).unwrap());
            let b = s.spawn(|| g.ensure_tiles_loaded_by_ids(wanted.clone()).unwrap());
            vec![a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(counts, [6, 6]);
        let asked = served.asked.lock().unwrap().clone();
        for id in IDS {
            assert_eq!(asked.iter().filter(|a| **a == format!("/tiles/{id}.sqlite.zst")).count(), 1, "{id} once: {asked:?}");
        }
        assert_eq!(asked.len(), 6, "{asked:?}");
        assert!(served.most_at_once.load(Ordering::SeqCst) >= 2, "one at a time: {}", served.most_at_once.load(Ordering::SeqCst));
        for street in STREETS {
            let rows = g.forward_near(&format!("1 {street}"), 3, None, None);
            assert_eq!(rows.first().map(|r| r.text.clone()), Some(format!("1 {street}")), "{rows:?}");
        }
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        assert!(names.iter().all(|n| !n.ends_with(".part")), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tile that can't be had is skipped: the others load.
    #[test]
    fn a_tile_that_fails_leaves_the_others() {
        let files = IDS[1..].iter().zip(&STREETS[1..]).map(|(id, street)| (format!("/tiles/{id}.sqlite.zst"), tile(street))).collect();
        let served = serve(files, std::time::Duration::from_millis(10));
        let (g, dir) = geocoder("fails", &served.base, &IDS, &[]);
        assert_eq!(g.ensure_tiles_loaded_by_ids(IDS.iter().map(|s| s.to_string()).collect()).unwrap(), 5);
        assert!(!dir.join("tile_9q9y.sqlite").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Ids the manifest doesn't hold cost nothing.
    #[test]
    fn unknown_ids_are_soft_misses() {
        let served = serve(HashMap::new(), std::time::Duration::from_millis(0));
        let (g, dir) = geocoder("unknown", &served.base, &IDS, &[]);
        assert_eq!(g.ensure_tiles_loaded_by_ids(vec!["zzzz".into(), "9q9".into()]).unwrap(), 0);
        assert!(served.asked.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sha(b: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(b))
    }

    /// Compact cells side by side: a region's directory is read once for all its
    /// cells, each cell once, and the tiles are searched as before.
    #[test]
    fn compact_cells_load_side_by_side() {
        let manifest = serde_json::json!({"version": 1, "families": {
            "areas": {"version": "a1", "path": "compact-v1/areas/", "source_version": "t1",
                      "regions": {"9q9": {"bytes": AREAS.len(), "sha256": sha(AREAS), "cells": 3}}},
            "places": {"version": "pl1", "path": "compact-v1/places/", "source_version": "p1",
                       "regions": {"9q9": {"bytes": PLACES.len(), "sha256": sha(PLACES), "cells": 1}}}}});
        let files = HashMap::from([
            ("/compact-v1/manifest-compact-v1.json".to_string(), manifest.to_string().into_bytes()),
            ("/compact-v1/areas/9q9.bin".to_string(), AREAS.to_vec()),
            ("/compact-v1/places/9q9.bin".to_string(), PLACES.to_vec()),
        ]);
        let served = serve(files, std::time::Duration::from_millis(100));
        let (g, dir) = geocoder("compact", &served.base, &["9q9y", "9q9yb", "9q9z"], &["9q9y"]);
        g.set_compact_files(true);
        assert_eq!(g.ensure_tiles_loaded_by_ids(vec!["9q9y".into(), "9q9yb".into(), "9q9z".into()]).unwrap(), 3);
        let asked = served.asked.lock().unwrap().clone();
        assert_eq!(asked.iter().filter(|a| a.starts_with("/compact-v1/manifest")).count(), 1, "{asked:?}");
        assert_eq!(asked.iter().filter(|a| a.starts_with("/compact-v1/areas/9q9.bin 0-")).count(), 1, "one directory read: {asked:?}");
        assert_eq!(asked.iter().filter(|a| a.starts_with("/compact-v1/areas/9q9.bin ")).count(), 4, "and a cell each: {asked:?}");
        assert_eq!(asked.iter().filter(|a| a.starts_with("/compact-v1/places/9q9.bin ")).count(), 2, "{asked:?}");
        assert!(!asked.iter().any(|a| a.starts_with("/tiles/") || a.starts_with("/pois/")), "{asked:?}");
        let rows = g.forward_near("1220 canal drive", 5, Some(37.7417), Some(-121.1244));
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1220 Canal Drive".to_string()), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The compact sample's packs as the CDN serves them.
    fn sample_files() -> HashMap<String, Vec<u8>> {
        let manifest = serde_json::json!({"version": 1, "families": {
            "areas": {"version": "a1", "path": "compact-v1/areas/", "source_version": "t1",
                      "regions": {"9q9": {"bytes": AREAS.len(), "sha256": sha(AREAS), "cells": 3}}},
            "places": {"version": "pl1", "path": "compact-v1/places/", "source_version": "p1",
                       "regions": {"9q9": {"bytes": PLACES.len(), "sha256": sha(PLACES), "cells": 1}}}}});
        HashMap::from([
            ("/compact-v1/manifest-compact-v1.json".to_string(), manifest.to_string().into_bytes()),
            ("/compact-v1/areas/9q9.bin".to_string(), AREAS.to_vec()),
            ("/compact-v1/places/9q9.bin".to_string(), PLACES.to_vec()),
        ])
    }

    /// The sample pack's cell for 9q9y.
    fn cell_9q9y(pack: &[u8]) -> crate::compact::Entry {
        crate::compact::parse_directory(pack).unwrap().into_iter().find(|e| e.cell == "9q9y").unwrap()
    }

    /// A point in 9q9y.
    const RIPON: (f64, f64) = (37.7417, -121.1244);

    /// On mobile data the area on the map loads only when it costs little
    /// (ensure_tile_for_coords_loaded_within): a cell over the limit is not
    /// fetched, nor its file, which is larger still. Within it, both parts load.
    #[test]
    fn a_cell_over_the_limit_is_left_and_its_file_not_asked_for() {
        let served = serve(sample_files(), std::time::Duration::ZERO);
        let (g, dir) = geocoder("cap_cell", &served.base, &["9q9y"], &["9q9y"]);
        g.set_compact_files(true);
        let (area, places) = (cell_9q9y(AREAS), cell_9q9y(PLACES));
        let (lat, lng) = RIPON;
        assert!(!g.ensure_tile_for_coords_loaded_within(lat, lng, area.length - 1).unwrap());
        let asked = served.asked.lock().unwrap().clone();
        let cell = format!("/compact-v1/areas/9q9.bin {}-{}", area.offset, area.offset + u64::from(area.length) - 1);
        assert!(!asked.contains(&cell), "{asked:?}");
        assert!(!asked.iter().any(|a| a.starts_with("/tiles/") || a.starts_with("/pois/")), "{asked:?}");
        assert!(g.forward_near("1220 canal drive", 5, Some(lat), Some(lng)).is_empty());

        assert!(g.ensure_tile_for_coords_loaded_within(lat, lng, area.length.max(places.length)).unwrap());
        let rows = g.forward_near("1220 canal drive", 5, Some(lat), Some(lng));
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1220 Canal Drive".to_string()), "{rows:?}");
        assert!(g.loaded_pois.lock().unwrap().contains_key("9q9y"));
        let asked = served.asked.lock().unwrap().clone();
        assert!(asked.contains(&cell), "{asked:?}");
        assert!(!asked.iter().any(|a| a.starts_with("/tiles/") || a.starts_with("/pois/")), "{asked:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The cells the name index names, on mobile data (ensure_tiles_loaded_by_ids_within):
    /// one over the limit is neither loaded nor counted, and its file is not asked for;
    /// within it, it loads. An id the manifest lacks is a soft miss.
    #[test]
    fn named_cells_over_the_limit_are_left() {
        let served = serve(sample_files(), std::time::Duration::ZERO);
        let (g, dir) = geocoder("cap_ids", &served.base, &["9q9y"], &["9q9y"]);
        g.set_compact_files(true);
        let (area, places) = (cell_9q9y(AREAS), cell_9q9y(PLACES));
        assert_eq!(g.ensure_tiles_loaded_by_ids_within(vec!["9q9y".into()], area.length - 1).unwrap(), 0);
        assert!(!g.loaded_tiles.lock().unwrap().contains_key("9q9y"));
        let asked = served.asked.lock().unwrap().clone();
        assert!(!asked.iter().any(|a| a.starts_with("/tiles/") || a.starts_with("/pois/")), "{asked:?}");

        let both = area.length.max(places.length);
        assert_eq!(g.ensure_tiles_loaded_by_ids_within(vec!["9q9y".into(), "zzzz".into()], both).unwrap(), 1);
        let (lat, lng) = RIPON;
        let rows = g.forward_near("1220 canal drive", 5, Some(lat), Some(lng));
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1220 Canal Drive".to_string()), "{rows:?}");
        assert!(g.loaded_pois.lock().unwrap().contains_key("9q9y"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With the address part already here, a places part over the limit is left,
    /// and the area is searched without it.
    #[test]
    fn a_places_part_over_the_limit_is_left() {
        let served = serve(sample_files(), std::time::Duration::ZERO);
        let (g, dir) = geocoder("cap_places", &served.base, &["9q9y"], &["9q9y"]);
        g.set_compact_files(true);
        g.download_tile("9q9y", crate::location::get_shared_runtime()).unwrap();
        let places = cell_9q9y(PLACES);
        let before = served.asked.lock().unwrap().len();
        let (lat, lng) = RIPON;
        assert!(g.ensure_tile_for_coords_loaded_within(lat, lng, places.length - 1).unwrap());
        assert!(g.loaded_tiles.lock().unwrap().contains_key("9q9y"));
        assert!(!g.loaded_pois.lock().unwrap().contains_key("9q9y"));
        let asked = served.asked.lock().unwrap()[before..].to_vec();
        let cell = format!("/compact-v1/places/9q9.bin {}-{}", places.offset, places.offset + u64::from(places.length) - 1);
        assert!(!asked.contains(&cell) && !asked.iter().any(|a| a.starts_with("/pois/")), "{asked:?}");
        let rows = g.forward_near("1220 canal drive", 5, Some(lat), Some(lng));
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1220 Canal Drive".to_string()), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One file, for any path, sent in two chunks without its length.
    fn serve_chunked(body: Vec<u8>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
                for part in body.chunks(body.len() / 2 + 1) {
                    let _ = write!(s, "{:x}\r\n", part.len());
                    let _ = s.write_all(part);
                    let _ = write!(s, "\r\n");
                }
                let _ = write!(s, "0\r\n\r\n");
            }
        });
        base
    }

    /// A file over the limit is not downloaded, and not asked for again: by its
    /// length when the CDN gives it, and as it arrives when it doesn't.
    #[test]
    fn a_file_over_the_limit_is_not_downloaded() {
        let file = tile("Alder Road");
        let n = file.len() as u32;
        let (lat, lng) = RIPON;
        let served = serve(HashMap::from([("/tiles/9q9y.sqlite.zst".to_string(), file.clone())]), std::time::Duration::ZERO);
        let (g, dir) = geocoder("cap_file", &served.base, &["9q9y"], &[]);
        assert!(!g.ensure_tile_for_coords_loaded_within(lat, lng, n - 1).unwrap());
        assert!(!dir.join("tile_9q9y.sqlite").exists());
        assert_eq!(served.asked.lock().unwrap().len(), 1, "once, not three times");
        assert!(g.ensure_tile_for_coords_loaded_within(lat, lng, n).unwrap());
        let rows = g.forward_near("1 alder road", 3, None, None);
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1 Alder Road".to_string()), "{rows:?}");

        let chunked = serve_chunked(file);
        let (h, dir2) = geocoder("cap_chunked", &chunked, &["9q9y"], &[]);
        assert!(!h.ensure_tile_for_coords_loaded_within(lat, lng, n - 1).unwrap());
        assert!(!dir2.join("tile_9q9y.sqlite").exists());
        assert!(h.ensure_tile_for_coords_loaded_within(lat, lng, n).unwrap());
        let rows = h.forward_near("1 alder road", 3, None, None);
        assert_eq!(rows.first().map(|r| r.text.clone()), Some("1 Alder Road".to_string()), "{rows:?}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    /// A place file as the CDN has it, zstd'd: the one place `name`, and `pad`
    /// bytes of other names so that files can differ in size.
    fn place_file(name: &str, pad: usize) -> Vec<u8> {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("pgn_par_place_{}_{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.sqlite");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT, city TEXT, state TEXT,
                 country TEXT, lat REAL NOT NULL, lng REAL NOT NULL, source TEXT, housenumber TEXT, street TEXT, postcode TEXT);
             CREATE VIRTUAL TABLE pois_fts USING fts5(name, category, city, content='pois', content_rowid='id');",
        )
        .unwrap();
        conn.execute("INSERT INTO pois (name, city, state, country, lat, lng) VALUES (?1, 'Modesto', 'CA', 'US', 37.64, -121.0)",
            rusqlite::params![name]).unwrap();
        // Text that zstd cannot shrink much: a different number in each name.
        let mut seed = 12345u64;
        let mut filler = String::new();
        while filler.len() < pad {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            filler.push_str(&format!("{:x} ", seed));
        }
        if pad > 0 {
            conn.execute("INSERT INTO pois (name, lat, lng) VALUES (?1, 0, 0)", rusqlite::params![filler]).unwrap();
        }
        conn.execute_batch("INSERT INTO pois_fts(pois_fts) VALUES('rebuild');").unwrap();
        drop(conn);
        let raw = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        zstd::encode_all(raw.as_slice(), 3).unwrap()
    }

    /// The farther-away step reads place files only, nearest first as given,
    /// and stays within its total: here each file is larger than a quarter of
    /// it, so none fits a share, and the ones that fit what is left load one
    /// after the other, in order, until the next would pass the total.
    #[test]
    fn place_files_alone_load_within_the_total() {
        let ids = ["9q9y", "9q9v", "9q9z", "9q9w", "9q9x"];
        let files: HashMap<String, Vec<u8>> =
            ids.iter().enumerate().map(|(i, id)| (format!("/pois/{id}.sqlite.zst"), place_file(&format!("Store {i}"), 20_000))).collect();
        let size = files.values().map(|f| f.len() as u64).max().unwrap();
        let smallest = files.values().map(|f| f.len() as u64).min().unwrap();
        assert!(size - smallest < smallest / 10, "files of about one size: {smallest} to {size}");
        let served = serve(files, std::time::Duration::from_millis(20));
        let (g, dir) = geocoder("places_total", &served.base, &ids, &ids);
        let total = (size * 3 + size / 2) as u32;
        let loaded = g.ensure_place_tiles_loaded_within(ids.iter().map(|s| s.to_string()).collect(), None, Some(total));
        assert_eq!(loaded.ids, ["9q9y", "9q9v", "9q9z"]);
        assert!(loaded.bytes >= smallest * 3 && loaded.bytes <= u64::from(total), "{} bytes of {total}", loaded.bytes);
        let asked = served.asked.lock().unwrap().clone();
        assert!(asked.iter().all(|a| a.starts_with("/pois/")), "no area file: {asked:?}");
        assert!(!dir.join("tile_9q9y.sqlite").exists());
        // What is loaded is searched, place files and all, in the cells asked.
        let rows = g.forward_near_in("store 1".to_string(), 5, None, None, vec!["9q9v".to_string()]);
        assert_eq!(rows.first().map(|r| r.name.clone().unwrap_or_default()), Some("Store 1".to_string()), "{rows:?}");
        // Loaded already: nothing downloaded again, and it counts as loaded whatever the total.
        let before = served.asked.lock().unwrap().len();
        let again = g.ensure_place_tiles_loaded_within(vec!["9q9v".to_string()], None, Some(1));
        assert_eq!((again.ids, again.bytes), (vec!["9q9v".to_string()], 0));
        assert_eq!(served.asked.lock().unwrap().len(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On a metered network, once asked: no part over the cap, side by side, the
    /// rest loaded; ids without a place file, or not in the manifest, cost nothing.
    #[test]
    fn a_part_over_the_metered_cap_is_left() {
        let small = place_file("Small Store", 0);
        let big = place_file("Big Store", 60_000);
        let cap = small.len() as u32 + 1_000;
        assert!(big.len() as u32 > cap);
        let files = HashMap::from([
            ("/pois/9q9y.sqlite.zst".to_string(), small.clone()),
            ("/pois/9q9v.sqlite.zst".to_string(), big),
            ("/pois/9q9z.sqlite.zst".to_string(), small),
        ]);
        let served = serve(files, std::time::Duration::from_millis(100));
        let (g, dir) = geocoder("places_cap", &served.base, &["9q9y", "9q9v", "9q9z", "9q9w"], &["9q9y", "9q9v", "9q9z"]);
        let wanted = ["9q9y", "9q9v", "9q9z", "9q9w", "zzzz"].iter().map(|s| s.to_string()).collect();
        let loaded = g.ensure_place_tiles_loaded_within(wanted, Some(cap), None);
        assert_eq!(loaded.ids, ["9q9y", "9q9z"]);
        assert!(loaded.bytes > 0 && loaded.bytes <= 2 * u64::from(cap), "{}", loaded.bytes);
        let asked = served.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert!(served.most_at_once.load(Ordering::SeqCst) >= 2, "one at a time");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Everything logged from here on at INFO and above, by every thread: tiles
    /// load on threads of their own.
    fn log_from_now() -> Arc<Mutex<Vec<u8>>> {
        #[derive(Clone)]
        struct To(Arc<Mutex<Vec<u8>>>);
        impl Write for To {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let to = To(lines.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || to.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("the only test that logs for the whole process");
        lines
    }

    /// What is logged while tiles and a town's shard fail to load says what failed
    /// and why, and no id: an id says roughly where someone looked.
    #[test]
    fn a_failed_load_logs_no_tile_or_town() {
        let lines = log_from_now();
        const TOWN: i64 = 773355771;
        let zstd = |bytes: &[u8]| zstd::encode_all(bytes, 3).unwrap();
        let unread = zstd(&[b'x'; 4000]);
        let large: Vec<u8> = vec![b'x'; 60_000];
        let mut files = HashMap::from([(format!("/addr/{TOWN}.sqlite.zst"), b"no archive".to_vec())]);
        for kind in ["tiles", "pois"] {
            // u7za is not there, u7zb is no archive, u7zc no database, u7zd too large.
            files.insert(format!("/{kind}/u7zb.sqlite.zst"), b"no archive".to_vec());
            files.insert(format!("/{kind}/u7zc.sqlite.zst"), unread.clone());
            files.insert(format!("/{kind}/u7zd.sqlite.zst"), large.clone());
        }
        let served = serve(files, std::time::Duration::ZERO);
        let ids = ["u7za", "u7zb", "u7zc", "u7zd", "u7ze"];
        let (g, dir) = geocoder("no_ids", &served.base, &ids, &ids);
        // On the phone already, and nothing SQLite can open.
        for file in ["tile_u7ze", "poi_u7ze"] {
            std::fs::create_dir(dir.join(format!("{file}.sqlite"))).unwrap();
        }
        std::fs::write(dir.join("tile_u7ze.meta"), "u1").unwrap();
        std::fs::write(dir.join("poi_u7ze.meta"), "p1").unwrap();
        let _ = g.forward("station road", 5);
        let wanted: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
        g.ensure_tiles_loaded_by_ids_within(wanted.clone(), 50_000).unwrap();
        let _ = g.ensure_place_tiles_loaded_within(wanted, Some(50_000), None);
        assert!(g.lookup_city_shard_tiles(TOWN, "station road".into()).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // The compact files: a region that is no pack, and one whose cells are damaged.
        let mut damaged = include_bytes!("../tests/data/compact-sample-areas.bin").to_vec();
        let cells = crate::compact::directory_len(&damaged).unwrap();
        damaged[cells..].fill(b'x');
        let region = |bytes: &[u8], cells: usize| {
            use sha2::Digest;
            serde_json::json!({"bytes": bytes.len(), "sha256": hex::encode(sha2::Sha256::digest(bytes)), "cells": cells})
        };
        let manifest = serde_json::json!({"version": 1, "families": {"areas": {
            "version": "a1", "path": "compact-v1/areas/", "source_version": "t1",
            "regions": {"u7z": region(&large, 1), "9q9": region(&damaged, 3)}}}});
        let served = serve(
            HashMap::from([
                ("/compact-v1/manifest-compact-v1.json".to_string(), manifest.to_string().into_bytes()),
                ("/compact-v1/areas/u7z.bin".to_string(), large),
                ("/compact-v1/areas/9q9.bin".to_string(), damaged),
            ]),
            std::time::Duration::ZERO,
        );
        let (g, dir) = geocoder("no_ids_compact", &served.base, &["u7zf", "9q9y"], &[]);
        g.set_compact_files(true);
        assert_eq!(g.ensure_tiles_loaded_by_ids(vec!["u7zf".into(), "9q9y".into()]).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);

        let log = String::from_utf8(lines.lock().unwrap().clone()).unwrap();
        for id in ["u7z", "9q9y", &TOWN.to_string()] {
            let named: Vec<&str> = log.lines().filter(|l| l.contains(id)).collect();
            assert!(named.is_empty(), "{id} in the log: {named:#?}");
        }
        for said in [
            "Skipping an address tile: ",
            "POI tile load failed: ",
            "a place file not loaded: ",
            "Skipping unreadable tile: ",
            "Skipping unreadable poi tile: ",
            "city shard ensure failed: ",
            "A region's compact areas not read: ",
            "A compact cell of the areas not read: ",
        ] {
            assert!(log.contains(said), "{said:?} was not logged:\n{log}");
        }
    }

    /// The rings come from the manifest in use: none before one is loaded, and
    /// the rule's (farther.rs) once it is.
    #[test]
    fn the_farther_rings_follow_the_manifest() {
        let served = serve(HashMap::new(), std::time::Duration::ZERO);
        let none = TileGeocoder::with_base_url(std::env::temp_dir().to_string_lossy().to_string(), served.base.clone());
        assert_eq!(none.farther_rings(37.64, -121.0), vec![Vec::<String>::new(), Vec::new()]);
        let at = (37.6391, -120.9969);
        let mut cells = Vec::new();
        for i in -4..=4 {
            for j in -4..=4 {
                cells.push(crate::geocoding::encode_geohash(at.0 + f64::from(i) * 0.17, at.1 + f64::from(j) * 0.35, 4));
            }
        }
        let refs: Vec<&str> = cells.iter().map(String::as_str).collect();
        let (g, dir) = geocoder("rings", &served.base, &refs, &refs[..40]);
        let rings = g.farther_rings(at.0, at.1);
        assert_eq!(rings.len(), 2);
        assert!(rings.iter().flatten().all(|t| refs[..40].contains(&t.as_str())), "only tiles with places: {rings:?}");
        assert!(!rings[0].is_empty() && !rings[1].is_empty(), "{rings:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tile_search_flow_tests {
    use super::*;

    type Address<'a> = (&'a str, f64, f64, &'a str, &'a str);
    type Place<'a> = (&'a str, f64, f64, &'a str, &'a str);

    /// A combined tile as the published files are (with their full-text indexes,
    /// or without, as an old generation was): addresses (text, lat, lng, city,
    /// postcode) and places (name, lat, lng, city, postcode).
    fn tile(dir: &std::path::Path, id: &str, addresses: &[Address], places: &[Place], indexed: bool) -> String {
        let path = dir.join(format!("tile_{id}.sqlite"));
        let _ = std::fs::remove_file(&path);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT NOT NULL, house_number TEXT, street TEXT, city TEXT,
                 state TEXT, postcode TEXT, country TEXT, lat REAL NOT NULL, lng REAL NOT NULL, source TEXT NOT NULL, confidence REAL);
             CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT);",
        )
        .unwrap();
        if indexed {
            conn.execute_batch(
                "CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT, city TEXT, state TEXT, country TEXT,
                     lat REAL NOT NULL, lng REAL NOT NULL, source TEXT, housenumber TEXT, street TEXT, postcode TEXT);",
            )
            .unwrap();
        } else {
            // The oldest places table: no category, no street, no postcode.
            conn.execute_batch("CREATE TABLE pois (id INTEGER PRIMARY KEY, name TEXT, lat REAL, lng REAL, city TEXT, state TEXT, country TEXT);").unwrap();
        }
        for (text, lat, lng, city, postcode) in addresses {
            conn.execute("INSERT INTO addresses (text, city, postcode, lat, lng, source) VALUES (?1, ?2, ?3, ?4, ?5, 'oa')",
                rusqlite::params![text, city, postcode, lat, lng]).unwrap();
        }
        for (name, lat, lng, city, postcode) in places {
            if indexed {
                conn.execute("INSERT INTO pois (name, city, postcode, lat, lng) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![name, city, postcode, lat, lng]).unwrap();
            } else {
                conn.execute("INSERT INTO pois (name, city, lat, lng) VALUES (?1, ?2, ?3, ?4)", rusqlite::params![name, city, lat, lng]).unwrap();
            }
        }
        if indexed {
            conn.execute_batch(
                "CREATE VIRTUAL TABLE addresses_fts USING fts5(text, street, city, content='addresses', content_rowid='id');
                 INSERT INTO addresses_fts(addresses_fts) VALUES('rebuild');
                 CREATE VIRTUAL TABLE pois_fts USING fts5(name, category, city, content='pois', content_rowid='id');
                 INSERT INTO pois_fts(pois_fts) VALUES('rebuild');",
            )
            .unwrap();
        }
        path.to_string_lossy().to_string()
    }

    fn geocoder(name: &str) -> (TileGeocoder, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("pgn_flow_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (TileGeocoder::with_base_url(dir.to_string_lossy().to_string(), "http://127.0.0.1:9".into()), dir)
    }

    const ADDRESSES: &[Address<'static>] = &[
        ("121 North LaSalle Street", 41.8839, -87.6322, "Chicago", "60602"),
        ("1212 North LaSalle Drive", 41.9035, -87.6330, "Chicago", "60610"),
        ("200 East Colfax Avenue", 39.7392, -104.9849, "Denver", "80203"),
        ("20000 East Colfax Avenue", 39.7400, -104.7500, "Aurora", "80011"),
        ("1221 SW 4th Avenue", 45.5149, -122.6791, "Portland", "97204"),
        ("43 Friedrichstraße", 52.5072, 13.3907, "Berlin", "10117"),
        ("1315 10th Street", 38.5767, -121.4936, "Sacramento", "95814"),
        ("1 Market Street", 37.7936, -122.3941, "San Francisco", "94105"),
        ("1150 Market Street", 37.7790, -122.4140, "San Francisco", "94102"),
        // A typo in the data, as Sacramento's addresses have.
        ("77 Stret Lane", 38.5800, -121.4900, "Sacramento", "95814"),
        ("600 4th Avenue", 47.6036, -122.3301, "Seattle", "98104"),
    ];
    const PLACES: &[Place<'static>] = &[
        ("Street Food Market 1 Llc", 37.7800, -122.4100, "San Francisco", "94103"),
        ("Starbucks", 37.6600, -120.9900, "Modesto", "95354"),
        ("Starbucks", 38.5800, -121.4900, "Sacramento", "95814"),
        ("Pink's Hot Dogs", 34.0838, -118.3445, "Los Angeles", "90046"),
    ];

    fn first(rows: &[GeocodingResult]) -> Option<String> {
        rows.first().map(|r| r.text.clone())
    }

    /// The forms an address is written in, the whole house number, a postcode and
    /// a typo: the misses of the 74 searches compared with the server.
    #[test]
    fn what_was_typed_finds_the_row_it_means() {
        let (g, dir) = geocoder("forms");
        let path = tile(&dir, "9q9y", ADDRESSES, PLACES, true);
        g.load_tile_from_disk("9q9y", &path).unwrap();
        let focus = (Some(37.66), Some(-120.99));
        for (q, want) in [
            ("121 n lasalle st", "121 North LaSalle Street"),
            ("121 north lasalle street", "121 North LaSalle Street"),
            ("121 lasalle", "121 North LaSalle Street"),
            ("200 e colfax ave", "200 East Colfax Avenue"),
            ("1221 southwest 4th avenue", "1221 SW 4th Avenue"),
            ("friedrichstrasse 43", "43 Friedrichstraße"),
            ("1315 10TH ST.", "1315 10th Street"),
            ("1315 tenth street", "1315 10th Street"),
            ("1 market st", "1 Market Street"),
            ("pinks", "Pink's Hot Dogs, Los Angeles"),
            ("200 e colefax ave", "200 East Colfax Avenue"),
            ("1315 10th stret", "1315 10th Street"),
            ("600 forth ave", "600 4th Avenue"),
            ("1600 pensylvania", ""),
        ] {
            let rows = g.forward_near(q, 10, focus.0, focus.1);
            if want.is_empty() {
                assert!(rows.is_empty(), "{q}: {rows:?}");
            } else {
                assert_eq!(first(&rows).as_deref(), Some(want), "{q}: {:?}", rows.iter().map(|r| &r.text).collect::<Vec<_>>());
            }
        }
        for (q, not) in [("121 lasalle", "1212 "), ("200 e colfax ave", "20000 ")] {
            let rows = g.forward_near(q, 10, focus.0, focus.1);
            assert!(rows.iter().all(|r| !r.text.starts_with(not)), "a house number is whole: {q}: {rows:?}");
        }
        let rows = g.forward_near("starbucks 95354", 10, focus.0, focus.1);
        assert_eq!(rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["Starbucks, Modesto"]);
        let rows = g.forward_near("starbuks", 10, focus.0, focus.1);
        assert_eq!(first(&rows).as_deref(), Some("Starbucks, Modesto"), "nearest first");
        // The postcode, not the focus, says where: from Sacramento, at one row a tile.
        let rows = g.forward_near("starbucks 95354", 1, Some(38.58), Some(-121.49));
        assert_eq!(rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["Starbucks, Modesto"]);
        let rows = g.forward_near("1315 10th st 95814", 1, Some(37.66), Some(-120.99));
        assert_eq!(first(&rows).as_deref(), Some("1315 10th Street"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Words that name a street mean the street: its places and addresses come
    /// before a place named after it nearer the focus.
    #[test]
    fn words_that_name_a_street_mean_the_street() {
        let (g, dir) = geocoder("street");
        // Each in the tile of its cell, where a place's street is looked up.
        let west = tile(&dir, "u09w", &[("103 Avenue des Champs-Élysées", 48.8711, 2.3007, "Paris", "75008")],
            &[("Champs-Élysées - Bassano", 48.8712, 2.3008, "Paris", "75008")], true);
        let centre = tile(&dir, "u09t", &[("86 Boulevard de Sébastopol", 48.8651, 2.3517, "Paris", "75003")],
            &[("Clinique des Champs Elysées", 48.8650, 2.3516, "Paris", "75003")], true);
        let sacramento = tile(&dir, "9qce", &[
            ("1000 10th Street", 38.5790, -121.4950, "Sacramento", "95814"),
            ("1000 I Street", 38.5801, -121.4931, "Sacramento", "95814"),
        ], &[("10th Street Entrance", 38.5800, -121.4930, "Sacramento", "95814")], true);
        g.load_tile_from_disk("u09w", &west).unwrap();
        g.load_tile_from_disk("u09t", &centre).unwrap();
        g.load_tile_from_disk("9qce", &sacramento).unwrap();
        let rows = g.forward_near("champs elysees", 10, Some(48.8566), Some(2.3522));
        assert!(rows.len() >= 3 && rows[..2].iter().all(|r| r.text.contains("Champs-Élysées")), "{:?}", rows.iter().map(|r| &r.text).collect::<Vec<_>>());
        let rows = g.forward_near("10th st", 10, Some(38.5816), Some(-121.4944));
        assert_eq!(rows.first().map(|r| r.text.as_str()), Some("1000 10th Street"), "{:?}", rows.iter().map(|r| &r.text).collect::<Vec<_>>());
        let rows = g.forward_near("clinique", 10, Some(48.8566), Some(2.3522));
        assert_eq!(rows.first().map(|r| r.text.as_str()), Some("Clinique des Champs Elysées, Paris"), "a name is still a name");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A typo is read as the likeliest word alone: "cosco" finds the Costcos, not
    /// also a café called Coco nearer by.
    #[test]
    fn a_typo_is_read_as_its_likeliest_word() {
        let (g, dir) = geocoder("likeliest");
        let path = tile(&dir, "9qce", &[], &[
            ("Costco", 38.5950, -121.4300, "Sacramento", "95815"),
            ("Costco Gasoline", 38.5955, -121.4305, "Sacramento", "95815"),
            ("Coco Moka Cafe", 38.5805, -121.5020, "Sacramento", "95814"),
            ("Cosmo Salon", 38.5810, -121.4950, "Sacramento", "95814"),
        ], true);
        g.load_tile_from_disk("9qce", &path).unwrap();
        let rows = g.forward_near("cosco", 10, Some(38.5816), Some(-121.4944));
        let mut names: Vec<&str> = rows.iter().map(|r| r.text.as_str()).collect();
        names.sort();
        assert_eq!(names, ["Costco Gasoline, Sacramento", "Costco, Sacramento"]);
        // When the likeliest finds nothing with the other words, the others.
        let rows = g.forward_near("cosco moka", 10, Some(38.5816), Some(-121.4944));
        assert_eq!(rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["Coco Moka Cafe, Sacramento"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A town's search reads its own cells: a typo is corrected there although a
    /// tile elsewhere holds the word as typed.
    #[test]
    fn a_search_in_cells_reads_only_them() {
        let (g, dir) = geocoder("scope");
        let elsewhere = tile(&dir, "dr5r", &[], &[("Starbuks Coffee", 40.75, -73.98, "New York", "10001")], true);
        let here = tile(&dir, "9q9y", &[], &[("Starbucks", 37.66, -120.99, "Modesto", "95354")], true);
        g.load_tile_from_disk("dr5r", &elsewhere).unwrap();
        g.load_tile_from_disk("9q9y", &here).unwrap();
        let all = g.forward_near("starbuks", 10, None, None);
        assert_eq!(all.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["Starbuks Coffee, New York"]);
        let mine = g.forward_near_in("starbuks".into(), 10, None, None, vec!["9q9yb".into()]);
        assert_eq!(mine.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), ["Starbucks, Modesto"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tile of the oldest generation, whose places table cannot take the
    /// full-text index, is searched with like, by the same rules.
    #[test]
    fn a_tile_without_the_index_is_searched_alike() {
        let (g, dir) = geocoder("like");
        let path = tile(&dir, "9q9y", ADDRESSES, PLACES, false);
        g.load_tile_from_disk("9q9y", &path).unwrap();
        let conn = Connection::open(&path).unwrap();
        assert!(!crate::tile_search::has_table(&conn, "addresses_fts"), "the index could not be built");
        for (q, want) in [
            ("121 n lasalle st", "121 North LaSalle Street"),
            ("200 e colfax ave", "200 East Colfax Avenue"),
            ("friedrichstrasse 43", "43 Friedrichstraße"),
            ("1315 10TH ST.", "1315 10th Street"),
            ("pinks", "Pink's Hot Dogs, Los Angeles"),
        ] {
            let rows = g.forward_near(q, 10, Some(37.66), Some(-120.99));
            assert_eq!(first(&rows).as_deref(), Some(want), "{q}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod name_index_wiring_tests {
    use super::*;

    fn fixture() -> (std::path::PathBuf, String, Vec<String>) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/name-index");
        let m: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("manifest-names-v1.json")).unwrap()).unwrap();
        let cells: Vec<String> = serde_json::from_str(&std::fs::read_to_string(dir.join("cells.json")).unwrap()).unwrap();
        (dir, m["version"].as_str().unwrap().to_string(), cells)
    }

    fn reader(dir: std::path::PathBuf, version: String) -> impl FnMut(crate::name_index::Read) -> Result<Arc<Vec<u8>>, String> {
        move |read| {
            let (pack, start, len) = match read {
                crate::name_index::Read::Header(p) => (p, 0usize, crate::name_index::HEADER_BYTES),
                crate::name_index::Read::Chunk(p, o, l) => (p, o as usize, l as usize),
            };
            let bytes = std::fs::read(dir.join(&version).join(format!("{pack:02x}.bin"))).map_err(|e| e.to_string())?;
            bytes.get(start..start + len).map(|b| Arc::new(b.to_vec())).ok_or_else(|| "short".to_string())
        }
    }

    /// The name index's test fixture, read through `names_for`: only an index
    /// built from the tiles this geocoder has (tiles_version "t1"), in format 1, is read.
    #[test]
    fn the_index_is_read_only_when_built_from_these_tiles() {
        let (dir, version, cells) = fixture();
        let manifest = NamesManifest { format: 1, version: version.clone(), tiles_version: "t1".into(), path: format!("names-v1/{version}/") };
        let sf = Some((37.7749, -122.4194));
        let q = |m: &NamesManifest, tiles: &str| names_for("zuni cafe", sf, Some("US"), 3, m, tiles, &cells, reader(dir.clone(), version.clone()));
        assert_eq!(q(&manifest, "t1"), ["9q8yy", "c20f"]);
        assert!(q(&manifest, "t2").is_empty(), "built from other tiles");
        assert!(q(&NamesManifest { format: 2, ..manifest.clone() }, "t1").is_empty(), "another format");
        assert!(q(&NamesManifest { tiles_version: String::new(), ..manifest.clone() }, "").is_empty(), "no version said");
        let ten = names_for("10001", Some((37.64, -121.0)), Some("US"), 3, &manifest, "t1", &cells, reader(dir.clone(), version.clone()));
        assert_eq!(ten, ["dr5ru", "9g3q", "u0dx"], "the home country's postcode first");
    }

    /// The fixture served as the CDN serves the index: the manifest once, a pack's header
    /// and directory once a version, then a chunk a key; the cells the rule's reader said.
    #[test]
    fn the_index_is_read_over_http_as_published() {
        let (dir, version, cells) = fixture();
        let mut files = HashMap::new();
        files.insert(format!("/{}", crate::name_index::MANIFEST), std::fs::read(dir.join("manifest-names-v1.json")).unwrap());
        for f in std::fs::read_dir(dir.join(&version)).unwrap() {
            let f = f.unwrap();
            files.insert(format!("/names-v1/{version}/{}", f.file_name().to_string_lossy()), std::fs::read(f.path()).unwrap());
        }
        let (base, asked) = super::compact_download_tests::serve(files);
        let home = std::env::temp_dir().join(format!("pgn_names_http_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let g = TileGeocoder::with_base_url(home.to_string_lossy().to_string(), base);
        g.install_manifest(ManifestV3 {
            version: "4.0".into(),
            updated_at: "u1".into(),
            precision: 4,
            tiles: cells.clone(),
            pois: Vec::new(),
            pois_version: "p1".into(),
            tiles_version: "t1".into(),
            addr_version: String::new(),
            cities_version: String::new(),
        });
        g.set_name_index(true);
        let sf = (Some(37.7749), Some(-122.4194));
        assert_eq!(g.name_index_cells("Zuni Café".into(), sf.0, sf.1, Some("US".into()), 3), ["9q8yy", "c20f"]);
        assert_eq!(g.name_index_cells("zuni cafe".into(), sf.0, sf.1, Some("US".into()), 1), ["9q8yy"]);
        assert_eq!(g.name_index_cells("1 infinite loop".into(), sf.0, sf.1, None, 3), ["9q9hr"]);
        assert!(g.name_index_cells("nowhere at all".into(), sf.0, sf.1, None, 3).is_empty());
        let asked = asked.lock().unwrap().clone();
        let manifests = asked.iter().filter(|a| a.contains("manifest-names-v1")).count();
        assert_eq!(manifests, 1, "{asked:?}");
        let (pack, _) = {
            let (chunk, fp) = crate::name_index::place("zuni cafe");
            (chunk >> 10, fp)
        };
        let header = format!("/names-v1/{version}/{pack:02x}.bin 0-{}", crate::name_index::HEADER_BYTES - 1);
        assert_eq!(asked.iter().filter(|a| **a == header).count(), 1, "the header read once: {asked:?}");
        assert!(asked.iter().all(|a| a.contains("manifest-names-v1") || a.contains(" ")), "only ranges of packs: {asked:?}");
        g.set_name_index(false);
        assert!(g.name_index_cells("zuni cafe".into(), sf.0, sf.1, None, 3).is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn the_index_is_off_until_turned_on() {
        let dir = std::env::temp_dir().join(format!("pgn_names_off_{}", std::process::id()));
        let g = TileGeocoder::new(dir.to_string_lossy().to_string());
        assert!(!g.names.lock().unwrap().enabled, "off in a new geocoder");
        assert!(g.name_index_cells("zuni cafe".into(), None, None, Some("US".into()), 3).is_empty());
        g.set_name_index(true);
        assert!(g.names.lock().unwrap().enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod postcode_area_tests {
    use super::*;

    /// "94133" alone: the middle of its addresses, in the town most of them are in.
    #[test]
    fn a_postcode_alone_is_placed_at_its_addresses() {
        let dir = std::env::temp_dir().join(format!("pgn_postcode_{}", std::process::id()));
        let g = TileGeocoder::new(dir.to_string_lossy().to_string());
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE addresses (id INTEGER PRIMARY KEY, text TEXT, city TEXT, state TEXT, postcode TEXT, country TEXT, lat REAL, lng REAL);
             INSERT INTO addresses (text, city, state, postcode, country, lat, lng) VALUES
               ('311 Union Street', 'San Francisco', 'CA', '94133', 'USA', 37.80, -122.41),
               ('1 Telegraph Hill', 'San Francisco', 'CA', '94133', 'USA', 37.81, -122.40),
               ('9 Elsewhere', 'Daly City', 'CA', '94133', 'USA', 37.70, -122.47),
               ('1 Downing', 'London', '', 'SW1A 2AA', 'GBR', 51.50, -0.13);",
        )
        .unwrap();
        g.loaded_tiles.lock().unwrap().insert("9q8zn".into(), (conn, 1));
        let r = g.postcode_area("94133".into(), vec!["9q8zn".into(), "absent".into()]).unwrap();
        assert_eq!((r.text.as_str(), r.result_type.as_str(), r.city.as_deref(), r.state.as_deref()), ("94133", "postcode", Some("San Francisco"), Some("CA")));
        assert_eq!(r.postcode, None, "the locality line must not repeat it");
        assert!((r.lat - 37.805).abs() < 1e-9 && (r.lng + 122.405).abs() < 1e-9, "{r:?}");
        let uk = g.postcode_area("sw1a2aa".into(), vec!["9q8zn".into()]).unwrap();
        assert_eq!((uk.text.as_str(), uk.city.as_deref(), uk.country.as_deref()), ("SW1A 2AA", Some("London"), Some("GBR")));
        assert!(g.postcode_area("10001".into(), vec!["9q8zn".into()]).is_none());
        assert!(g.postcode_area(" - ".into(), vec!["9q8zn".into()]).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
