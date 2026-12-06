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

//! Which towns a search finds, and in which order.
//!
//! This is the shared town-search rule. It is also written down as a runnable
//! reference, and the web has it in TypeScript (track,
//! `ui/src/lib/geocoding/townSearch.ts`). `tests/data/town-search-vectors.json`
//! holds all three to the same answers.

use icu_normalizer::DecomposingNormalizerBorrowed;
use icu_properties::props::{GeneralCategory, GeneralCategoryGroup};
use icu_properties::{CodePointMapData, CodePointMapDataBorrowed};
use std::collections::HashSet;

use crate::geocoding::{osa_distance_within, typo_budget};
use crate::tile_search::has_digit;

/// What a town search knows of the person searching.
#[derive(Clone, Debug, uniffi::Record)]
pub struct CitySearchOptions {
    /// What they look at (the map's centre), else where they are. Null: nowhere.
    pub focus_lat: Option<f64>,
    pub focus_lng: Option<f64>,
    /// The device's region, as "DE".
    pub home_country: Option<String>,
    /// The languages they use, as "de" or "pt-BR". A town's names in these are
    /// its names; English ones are for everyone.
    pub languages: Vec<String>,
    /// The text is being typed, so its last word may be unfinished. False for a
    /// town taken out of an address.
    pub typing: bool,
    /// Also the towns nearly called what was typed (a misspelling), when no town
    /// is called anything like it. False while a list still to be fetched may
    /// hold the town: the misspelling of another, found first, would hide it.
    #[uniffi(default = true)]
    pub nearly: bool,
}

const NFKD: DecomposingNormalizerBorrowed<'static> = DecomposingNormalizerBorrowed::new_nfkd();
const CATEGORY: CodePointMapDataBorrowed<'static, GeneralCategory> = CodePointMapData::<GeneralCategory>::new();
const LETTER_OR_NUMBER: GeneralCategoryGroup = GeneralCategoryGroup::Letter.union(GeneralCategoryGroup::Number);
const IN_A_WORD: GeneralCategoryGroup = LETTER_OR_NUMBER.union(GeneralCategoryGroup::Mark);

fn is_in_a_word(c: char) -> bool {
    if c.is_ascii() { c.is_ascii_alphanumeric() } else { IN_A_WORD.contains(CATEGORY.get(c)) }
}

fn is_letter_or_number(c: char) -> bool {
    if c.is_ascii() { c.is_ascii_alphanumeric() } else { LETTER_OR_NUMBER.contains(CATEGORY.get(c)) }
}

fn is_apostrophe(c: char) -> bool {
    matches!(
        c,
        '\'' | '`' | '\u{b4}' | '\u{2018}' | '\u{2019}' | '\u{201b}' | '\u{2032}' | '\u{2b9}' | '\u{2bb}' | '\u{2bc}'
            | '\u{2be}' | '\u{2bf}' | '\u{ff07}'
    )
}

/// Letters that are not an accented one, so that taking accents off leaves them.
fn plain_letter(c: char) -> Option<&'static str> {
    Some(match c {
        'ł' => "l",
        'ø' => "o",
        'đ' => "d",
        'ħ' => "h",
        'ı' => "i",
        'ß' => "ss",
        'æ' => "ae",
        'œ' => "oe",
        'þ' => "th",
        'ð' => "d",
        'ə' => "e",
        'ς' => "σ",
        _ => return None,
    })
}

/// A name in the one spelling names are compared in: lower case, no accents, no
/// apostrophes, and a space for anything else that is not a letter, a digit or a
/// mark.
pub(crate) fn fold(name: &str) -> String {
    fn put(out: &mut String, c: char) {
        if c != ' ' {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
    }
    let mut out = String::with_capacity(name.len());
    if name.is_ascii() {
        for c in name.chars().filter(|c| !is_apostrophe(*c)) {
            put(&mut out, if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { ' ' });
        }
    } else {
        let lower: String = name.to_lowercase().chars().filter(|c| !is_apostrophe(*c)).collect();
        for c in NFKD.normalize_iter(lower.chars()) {
            if ('\u{300}'..='\u{36f}').contains(&c) {
                continue;
            }
            match plain_letter(c) {
                Some(plain) => out.push_str(plain),
                None => put(&mut out, if is_in_a_word(c) { c } else { ' ' }),
            }
        }
    }
    out.truncate(out.trim_end().len());
    out
}

/// A name as it is typed without its apostrophes and special letters, accents
/// kept: full text takes those off by itself.
fn respell(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.to_lowercase().chars().filter(|c| !is_apostrophe(*c)) {
        match (c, plain_letter(c)) {
            ('ё', _) => out.push('е'),
            ('ς', _) | (_, None) => out.push(c),
            (_, Some(plain)) => out.push_str(plain),
        }
    }
    out
}

/// The runs of letters, digits and marks, in lower case. A mark alone is no word.
fn words(query: &str) -> Vec<String> {
    query
        .split(|c| !is_in_a_word(c))
        .filter(|w| w.chars().any(is_letter_or_number))
        .map(str::to_lowercase)
        .collect()
}

fn is_latin(word: &str) -> bool {
    word.chars().all(|c| matches!(c, '\0'..='\u{24f}' | '\u{300}'..='\u{36f}' | '\u{1e00}'..='\u{1eff}'))
}

/// What each rank costs, in tens; see `TownOrder::score`.
const COST: [f64; 5] = [0.0, 1.0, 3.0, 5.0, 7.0];
/// The rank of a town none of whose names matches well.
pub(crate) const REST: u8 = 4;

/// Shorter words are looked for whole: the index holds transliterations from a
/// hundred languages, and three letters reach deep into them ("hot" into the
/// "hoter" of Hohhot).
const WHOLE_WORD: usize = 4;

fn is_short(word: &str) -> bool {
    word.chars().count() < WHOLE_WORD
}

fn term(word: &str) -> String {
    match word.strip_suffix('s') {
        _ if is_short(word) => format!("\"{word}\""),
        // "johns" for "John's", which is indexed as john + s.
        Some(stem) => format!("(\"{word}\"* OR \"{stem} s\")"),
        None => format!("\"{word}\"*"),
    }
}

/// The FTS5 match expression of a town search, or `None` when nothing is typed:
/// the words as typed, or as they are typed without apostrophes and special
/// letters. Every word is quoted and holds letters, digits and marks only, so no
/// text is syntax.
pub(crate) fn match_expression(query: &str, typing: bool) -> Option<String> {
    let every = |words: &[String]| {
        let whole = words.iter().map(|w| term(w)).collect::<Vec<_>>().join(" AND ");
        // The last word may be unfinished, and a short one is also looked for at the
        // start of a word, right after the words before it: "new y" finds New York,
        // and "gran v" no name that has a Gran and a V somewhere.
        match words.last() {
            Some(last) if typing && is_short(last) => {
                let so_far = words.join(" ");
                if is_latin(&so_far) {
                    // Of the town's own name only, which is Latin.
                    format!("({whole}) OR {{name ascii_name}} : \"{so_far}\"*")
                } else if so_far.chars().count() > 1 {
                    format!("({whole}) OR \"{so_far}\"*")
                } else {
                    whole
                }
            }
            _ => whole,
        }
    };
    let (typed, plain) = (words(query), words(&respell(query)));
    if typed.is_empty() {
        return None;
    }
    Some(if plain.is_empty() || typed == plain {
        every(&typed)
    } else {
        format!("({}) OR ({})", every(&typed), every(&plain))
    })
}

/// "de" of "de-CH", under one code where GeoNames and devices have several.
pub(crate) fn language(tag: &str) -> String {
    let base = tag.split(['-', '_']).next().unwrap_or_default().to_lowercase();
    match base.as_str() {
        "nb" | "nn" => "no".into(),
        "iw" => "he".into(),
        "in" => "id".into(),
        _ => base,
    }
}

/// A town as the order sees it.
pub(crate) struct Town<'a> {
    pub name: &'a str,
    pub ascii_name: &'a str,
    /// What finds the town without being its name, one per ", ".
    pub alt_names: &'a str,
    /// Its names in its country's language and in English, one per ", ".
    pub own_names: &'a str,
    /// "de:Mailand, fr:Milan".
    pub lang_names: &'a str,
    pub country_code: &'a str,
    pub lat: f64,
    pub lng: f64,
    pub population: i64,
}

/// The order of one search.
pub(crate) struct TownOrder {
    typed: String,
    /// The typed words but the last, but the last two, and so on.
    beginnings: Vec<String>,
    first: String,
    /// The first word, whole: what an own name may start with.
    start: String,
    /// What another name of a town has to be for the town to rank with those
    /// whose name starts with what was typed.
    other: Vec<String>,
    languages: HashSet<String>,
    home: Option<String>,
    at: Option<(f64, f64)>,
}

impl TownOrder {
    /// `None` when nothing is typed.
    pub(crate) fn new(query: &str, options: &CitySearchOptions) -> Option<Self> {
        let typed = fold(query);
        if typed.is_empty() {
            return None;
        }
        let words: Vec<&str> = typed.split(' ').collect();
        let first = words[0].to_string();
        let start = format!("{first} ");
        let beginnings = (1..words.len()).map(|n| words[..n].join(" ")).collect();
        let mut other = vec![typed.clone(), first.clone()];
        other.dedup();
        other.retain(|name| may_be_a_name(name));
        let at = options.focus_lat.zip(options.focus_lng).filter(|(lat, lng)| lat.is_finite() && lng.is_finite());
        let home = options.home_country.as_deref().map(str::trim).filter(|c| !c.is_empty()).map(str::to_string);
        Some(Self {
            typed,
            beginnings,
            first,
            start,
            other,
            languages: options.languages.iter().map(|tag| language(tag)).collect(),
            home,
            at,
        })
    }

    /// How well the town's names match, 0 the best:
    ///
    /// 0. it is called what was typed
    /// 1. it is called the first words of it ("hickman ca")
    /// 2. a name of it starts with what was typed, or its own with the first word,
    ///    whole; or any other name of it is what was typed or the first word
    /// 3. its own name holds the first word ("york", New York)
    /// 4. the rest (`REST`)
    pub(crate) fn rank(&self, town: &Town) -> u8 {
        let own = [fold(town.name), fold(town.ascii_name)];
        let mut best = own.iter().map(|name| self.rank_of_name(name, true)).min().unwrap_or(REST);
        let in_languages = entries(town.lang_names)
            .filter_map(|entry| entry.split_once(':'))
            .filter(|(lang, _)| self.languages.contains(*lang))
            .map(|(_, name)| name);
        for name in entries(town.own_names).chain(in_languages) {
            if best == 0 {
                return 0;
            }
            best = best.min(self.rank_of_name(&fold(name), false));
        }
        if best > 2 && !self.other.is_empty() && entries(town.alt_names).any(|name| self.other.contains(&fold(name))) {
            return 2;
        }
        best
    }

    /// The rank a name gives the town; `own` when it is the one in the list.
    fn rank_of_name(&self, name: &str, own: bool) -> u8 {
        if name.is_empty() {
            REST
        } else if name == self.typed {
            0
        } else if self.beginnings.iter().any(|b| b == name) {
            1
        } else if name.starts_with(&self.typed) || (own && name.starts_with(&self.start)) {
            2
        } else if own && name.contains(&self.first) {
            3
        } else {
            REST
        }
    }

    /// Where the town stands in the order, the higher the earlier: size against
    /// distance and the person's own country, less what its rank costs. Ten times
    /// further away costs what ten times smaller costs, and one's own country is
    /// worth ten times the size.
    ///
    /// So a town called what was typed comes first, unless one whose name starts
    /// with it is a thousand times bigger or nearer: "kin" typed in Kinshasa is
    /// Kinshasa, not Kin in Japan.
    pub(crate) fn score(&self, rank: u8, country_code: &str, population: i64, lat: f64, lng: f64) -> f64 {
        let mut score = (population.max(0) as f64 + 1.0).log10() - COST[usize::from(rank.min(REST))];
        if let Some((at_lat, at_lng)) = self.at {
            score -= (1.0 + kilometres(at_lat, at_lng, lat, lng)).log10();
        }
        if self.home.as_deref().is_some_and(|home| home.eq_ignore_ascii_case(country_code)) {
            score += 1.0;
        }
        score
    }
}

/// What was typed, where no town is called anything like it: is it nearly the name
/// of one?
///
/// Word by word, each word against the longer of its two spellings: up to three
/// letters one slip, then as `typo_budget` allows, and two slips in all at most. As
/// one string, "main st" was two slips from Mainit, one of them its space. A word for
/// a street ("st", "way", "rue") has to be right, so "north way" is not North Bay,
/// and so has a word with a digit in it: a number typed is never nearly another,
/// and "paris 51 vaugirard" is not Paris 15 Vaugirard.
/// The spaces alone may be wrong: "sanfrancisco".
///
/// Measured against the string as a whole: of 1,075 searches for
/// streets and places, 365 got a town and 153 do (from the main search, none of them
/// misspelt); of 6,727 town names with a slip, 96.0% are found against 94.2%.
pub(crate) struct Misspelling {
    words: Vec<String>,
    letters: String,
    budget: usize,
}

impl Misspelling {
    /// `None` when too little is typed to say.
    pub(crate) fn new(query: &str) -> Option<Self> {
        let typed = fold(query);
        let budget = typo_budget(typed.chars().count());
        (budget > 0).then(|| Self {
            words: typed.split(' ').map(str::to_string).collect(),
            letters: typed.replace(' ', ""),
            budget,
        })
    }

    /// How many slips lie between what was typed and `name`, or `None` when it is
    /// another name.
    pub(crate) fn slips(&self, name: &str) -> Option<usize> {
        let name = fold(name);
        if name.split(' ').count() != self.words.len() {
            return name.chars().filter(|c| *c != ' ').eq(self.letters.chars()).then_some(1);
        }
        let mut slips = 0;
        for (typed, word) in self.words.iter().zip(name.split(' ')) {
            let budget = match typed.chars().count().max(word.chars().count()) {
                _ if STREETS.contains(&typed.as_str()) => 0,
                _ if has_digit(typed) || has_digit(word) => 0,
                2 | 3 => 1,
                n => typo_budget(n),
            };
            slips += osa_distance_within(typed, word, budget)?;
        }
        (slips <= self.budget).then_some(slips)
    }
}

/// Words that name a kind of street, in the one spelling.
const STREETS: &[&str] = &[
    "st", "street", "rd", "road", "ave", "avenue", "av", "blvd", "boulevard", "bd", "dr", "drive", "ln", "lane", "ct",
    "court", "way", "pl", "place", "pkwy", "parkway", "hwy", "highway", "cir", "circle", "ter", "terrace", "sq", "square",
    "trl", "trail", "aly", "alley", "fwy", "freeway", "expy", "rte", "route", "rue", "chemin", "impasse", "quai", "allee",
    "calle", "avenida", "carrera", "paseo", "camino", "ronda", "strasse", "str", "gasse", "weg", "platz", "ufer", "via",
    "viale", "corso", "piazza", "vicolo", "largo", "rua", "travessa", "praca", "estrada", "straat", "laan", "gracht",
    "plein", "gata", "gatan", "vag", "vagen", "gade", "vei", "veien", "ulica", "ulice", "utca", "sokak", "cadde",
];

fn entries(list: &str) -> impl Iterator<Item = &str> {
    list.split(", ").filter(|entry| !entry.is_empty())
}

/// Long enough to be another name of a town rather than a code for one: "los" is
/// Lagos.
fn may_be_a_name(name: &str) -> bool {
    name.chars().count() >= if name.is_ascii() { 4 } else { 2 }
}

pub(crate) fn kilometres(lat1: f64, lng1: f64, lat2: f64, lng2: f64) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let h = ((lat2 - lat1).to_radians() / 2.0).sin().powi(2)
        + p1.cos() * p2.cos() * ((lng2 - lng1).to_radians() / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().min(1.0).asin()
}

/// The cases all three implementations answer alike.
#[cfg(test)]
pub(crate) fn shared_cases() -> serde_json::Value {
    serde_json::from_str(include_str!("../tests/data/town-search-vectors.json")).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    /// The same file as the shared town-search rule's own vectors and the one
    /// beside the web's `townSearch.ts`: their tests carry this checksum too.
    #[test]
    fn the_shared_cases_are_the_ones_the_web_has() {
        let sum = sha2::Sha256::digest(include_bytes!("../tests/data/town-search-vectors.json"));
        assert_eq!(hex::encode(sum), "da1e2646039004e328c0c92fa8401d6ae9a4daefdb8c4f3e76fc71aa3927d3ec");
    }

    #[test]
    fn spellings_are_the_shared_ones() {
        let cases = shared_cases();
        let cases = cases["fold"].as_array().unwrap();
        assert!(cases.len() > 40);
        for case in cases {
            assert_eq!(fold(case[0].as_str().unwrap()), case[1].as_str().unwrap(), "{}", case[0]);
        }
    }

    #[test]
    fn match_expressions_are_the_shared_ones() {
        let cases = shared_cases();
        let cases = cases["match"].as_array().unwrap();
        assert!(cases.len() > 30);
        for case in cases {
            let made = match_expression(case[0].as_str().unwrap(), case[1].as_bool().unwrap());
            assert_eq!(made.as_deref(), case[2].as_str(), "{}", case[0]);
        }
    }

    /// A street is no misspelt town, and a misspelt town still is one.
    #[test]
    fn a_slip_is_counted_word_by_word() {
        let slips = |typed: &str, name: &str| Misspelling::new(typed).and_then(|m| m.slips(name));
        // Its space was one of the two slips that made "main st" Mainit.
        assert_eq!(slips("main st", "Mainit"), None);
        assert_eq!(slips("main ct", "Mainit"), None);
        // A street's word has to be right, however short.
        assert_eq!(slips("north way", "North Bay"), None);
        assert_eq!(slips("elm way", "El Wak"), None);
        assert_eq!(slips("oak hwy", "Oak Bay"), None);
        assert_eq!(slips("bay ave", "Bad Axe"), None);
        // A town.
        assert_eq!(slips("modseto", "Modesto"), Some(1));
        assert_eq!(slips("san fransisco", "San Francisco"), Some(1));
        assert_eq!(slips("los angelas", "Los Angeles"), Some(1));
        assert_eq!(slips("st petersberg", "St. Petersburg"), Some(1));
        assert_eq!(slips("st jhons", "St. John's"), Some(1));
        // A slip in a short word of a long name.
        assert_eq!(slips("fond du alc", "Fond du Lac"), Some(1));
        assert_eq!(slips("lg paz", "La Paz"), Some(1));
        assert_eq!(slips("kno tum", "Kon Tum"), Some(1));
        assert_eq!(slips("rio d janeiro", "Rio de Janeiro"), Some(1));
        // Only the spaces wrong.
        assert_eq!(slips("sanfrancisco", "San Francisco"), Some(1));
        assert_eq!(slips("winstonsalem", "Winston-Salem"), Some(1));
        assert_eq!(slips("san francisco", "Sanfrancisco"), Some(1));
        assert_eq!(slips("sanfransisco", "San Francisco"), None, "the spaces and a letter");
        // Two slips in all, and none where three letters are typed.
        assert_eq!(slips("sna fransisco", "San Francisco"), Some(2));
        assert_eq!(slips("sna frnasisco", "San Francisco"), None);
        assert!(Misspelling::new("rom").is_none() && Misspelling::new("  ").is_none());
        assert_eq!(slips("rome", "Roma"), Some(1));
        // Accents, capitals and hyphens are not slips.
        assert_eq!(slips("MUENCHENSTIEN", "Muenchenstein"), Some(1));
        assert_eq!(slips("zurihc", "Zürich"), Some(1));
        // A word with a digit has to be right: a number typed is never nearly another.
        assert_eq!(slips("paris 51 vaugirard", "Paris 15 Vaugirard"), None);
        assert_eq!(slips("sector 12", "Sector 1"), None);
        assert_eq!(slips("11 downing street", "10 Downing Street"), None);
        assert_eq!(slips("5th of october city", "6th of October City"), None);
        assert_eq!(slips("paris 15 vaugirad", "Paris 15 Vaugirard"), Some(1));
        assert_eq!(slips("10 downing streat", "10 Downing Street"), Some(1));
    }

    #[test]
    fn an_ascii_name_folds_as_any_other() {
        for name in ["St. John's", "Winston-Salem", "  A   b  ", "'s-Hertogenbosch", "O`Fallon", "10 & 11", "a\tb\n", ""] {
            let long_way = fold(&format!("{name}é"));
            assert_eq!(fold(&format!("{name}e")), long_way, "{name:?}");
        }
    }

    #[test]
    fn languages_are_told_by_their_first_part() {
        let of = |tag: &str| language(tag);
        assert_eq!([of("de"), of("de-CH"), of("zh-Hant-TW"), of("pt_BR"), of("EN")], ["de", "de", "zh", "pt", "en"]);
        assert_eq!([of("nb-NO"), of("nn"), of("no"), of("iw"), of("in_ID"), of("")], ["no", "no", "no", "he", "id", ""]);
    }

    #[test]
    fn a_place_to_look_from_needs_both_numbers() {
        let town = |lat, lng| CitySearchOptions {
            focus_lat: lat,
            focus_lng: lng,
            home_country: Some(" ".into()),
            languages: vec![],
            typing: true,
            nearly: true,
        };
        let score = |o: CitySearchOptions| TownOrder::new("x", &o).unwrap().score(0, "DE", 999, 50.0, 8.0);
        assert_eq!(score(town(None, None)), 3.0);
        assert_eq!(score(town(Some(50.0), None)), 3.0);
        assert_eq!(score(town(Some(f64::NAN), Some(8.0))), 3.0);
        assert_eq!(score(town(Some(50.0), Some(8.0))), 3.0, "on the spot");
        assert!(score(town(Some(51.0), Some(8.0))) < 1.0, "111 km away");
    }
}
