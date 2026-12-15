//! Orderings for the cached feed: Mixed, Newest, Oldest and Relevance.
//!
//! Everything here is local and deterministic for a given seed, so paging
//! through one view never repeats or skips pins, while a fresh seed (a page
//! reload) gives a different arrangement. Nothing about the user's taste
//! ever leaves the computer: Relevance is computed from the local library's
//! tags and the local feed cache only.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

/// The parts of a cached pin the orderings need.
#[derive(Clone, Debug)]
pub struct FeedKey {
    pub rowid: i64,
    pub persona: String,
    pub hash: String,
    pub first_seen: i64,
    pub tags: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Sort {
    /// A shuffled mix that takes turns between people.
    #[default]
    Mixed,
    Newest,
    Oldest,
    /// Pins that share tags with your own images, then pins you might like.
    Relevance,
}

impl Sort {
    pub fn parse(s: &str) -> Option<Sort> {
        match s {
            "mixed" => Some(Sort::Mixed),
            "newest" => Some(Sort::Newest),
            "oldest" => Some(Sort::Oldest),
            "relevance" => Some(Sort::Relevance),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Sort::Mixed => "mixed",
            Sort::Newest => "newest",
            Sort::Oldest => "oldest",
            Sort::Relevance => "relevance",
        }
    }
}

/// Why a pin is where it is in Relevance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    None,
    /// Shares these tags with your images.
    Match(Vec<String>),
    /// Carries `tag`, which often appears next to your tag `via`.
    Related {
        tag: String,
        via: String,
    },
    /// From someone whose other pins match your tags.
    Person,
}

impl Reason {
    /// Pins you might like rather than direct matches.
    pub fn is_suggestion(&self) -> bool {
        matches!(self, Reason::Related { .. } | Reason::Person)
    }
}

/// One pin in a computed order.
#[derive(Clone, Debug)]
pub struct Placed {
    /// Index into the keys the order was computed from.
    pub index: usize,
    pub reason: Reason,
}

/// What Relevance worked from, to show the user.
#[derive(Clone, Debug, Default)]
pub struct Taste {
    /// Your most used tags.
    pub top: Vec<String>,
    /// Tags you don't use that keep appearing next to yours.
    pub related: Vec<String>,
    /// Pins left out of Relevance: no tie to your tags, or already saved.
    pub left_out: usize,
}

/// Tags as typed by peers may differ in case or spacing from our own.
pub fn norm_tag(t: &str) -> String {
    t.trim()
        .trim_start_matches('#')
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("-")
}

/// splitmix64: a small, good, stateless mixer.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn hash_str(seed: u64, s: &str) -> u64 {
    // FNV-1a, then mixed with the seed.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    mix(h ^ mix(seed))
}

/// A number in (0, 1) that depends only on the seed and the text.
fn unit(seed: u64, s: &str) -> f64 {
    ((hash_str(seed, s) >> 11) as f64 + 0.5) / (1u64 << 53) as f64
}

pub fn newest(keys: &[FeedKey]) -> Vec<usize> {
    let mut v: Vec<usize> = (0..keys.len()).collect();
    v.sort_by(|&a, &b| {
        (keys[b].first_seen, keys[b].rowid).cmp(&(keys[a].first_seen, keys[a].rowid))
    });
    v
}

pub fn oldest(keys: &[FeedKey]) -> Vec<usize> {
    let mut v = newest(keys);
    v.reverse();
    v
}

/// Shuffle each person's pins (newer ones a little more likely to come
/// early), then take turns between people in an order that is shuffled
/// again every round, so no one's whole board arrives in a block and the
/// grid doesn't repeat the same rhythm. Pins in `demote` (what the last
/// view opened with) go after everything else, so a reload shows new pins
/// first when there are any.
pub fn mixed(keys: &[FeedKey], seed: u64, demote: &HashSet<String>) -> Vec<usize> {
    let newest_seen = keys.iter().map(|k| k.first_seen).max().unwrap_or(0);
    let fresh = |k: &FeedKey| newest_seen - k.first_seen < 3 * 86_400;
    let mut fresh_first: Vec<usize> = Vec::new();
    let mut then: Vec<usize> = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        if demote.contains(&k.hash) {
            then.push(i)
        } else {
            fresh_first.push(i)
        }
    }
    let mut out = take_turns(keys, &fresh_first, seed, &fresh);
    out.extend(take_turns(keys, &then, seed ^ 0x5bd1_e995, &fresh));
    out
}

fn take_turns(
    keys: &[FeedKey],
    idx: &[usize],
    seed: u64,
    fresh: &dyn Fn(&FeedKey) -> bool,
) -> Vec<usize> {
    let mut by_person: HashMap<&str, Vec<(f64, usize)>> = HashMap::new();
    for &i in idx {
        let k = &keys[i];
        // Weighted shuffle (Efraimidis-Spirakis): key = u^(1/w).
        let w = if fresh(k) { 3.0 } else { 1.0 };
        let key = unit(seed, &k.hash).powf(1.0 / w);
        by_person
            .entry(k.persona.as_str())
            .or_default()
            .push((key, i));
    }
    let mut queues: Vec<(&str, std::vec::IntoIter<(f64, usize)>)> = by_person
        .into_iter()
        .map(|(p, mut v)| {
            v.sort_by(|a, b| b.0.total_cmp(&a.0));
            (p, v.into_iter())
        })
        .collect();
    queues.sort_by(|a, b| a.0.cmp(b.0));
    let mut out: Vec<usize> = Vec::with_capacity(idx.len());
    let mut round: u64 = 0;
    while !queues.is_empty() {
        let rs = mix(seed ^ mix(round));
        queues.sort_by_key(|(p, _)| hash_str(rs, p));
        // Don't let one person end a round and start the next.
        if queues.len() > 1
            && out
                .last()
                .is_some_and(|&l: &usize| keys[l].persona == queues[0].0)
        {
            queues.swap(0, 1);
        }
        queues.retain_mut(|(_, q)| match q.next() {
            Some((_, i)) => {
                out.push(i);
                true
            }
            None => false,
        });
        round += 1;
    }
    out
}

#[derive(PartialEq)]
struct Head {
    score: f64,
    tie: u64,
    person: usize,
}
impl Eq for Head {}
impl PartialOrd for Head {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Head {
    fn cmp(&self, o: &Self) -> Ordering {
        self.score.total_cmp(&o.score).then(self.tie.cmp(&o.tie))
    }
}

/// Order scored pins best first, but each further pin from the same person
/// counts a little less, so one prolific match can't fill the page.
fn diversify(keys: &[FeedKey], scored: Vec<(f64, usize)>, seed: u64) -> Vec<usize> {
    const DECAY: f64 = 0.8;
    let mut people: HashMap<&str, usize> = HashMap::new();
    let mut lists: Vec<Vec<(f64, usize)>> = Vec::new();
    for (s, i) in scored {
        let n = people.len();
        let p = *people.entry(keys[i].persona.as_str()).or_insert(n);
        if p == lists.len() {
            lists.push(Vec::new());
        }
        lists[p].push((s, i));
    }
    let mut heap = BinaryHeap::new();
    let mut taken = vec![0usize; lists.len()];
    for (p, l) in lists.iter_mut().enumerate() {
        l.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then(hash_str(seed, &keys[a.1].hash).cmp(&hash_str(seed, &keys[b.1].hash)))
        });
        heap.push(Head {
            score: l[0].0,
            tie: hash_str(seed, &keys[l[0].1].persona),
            person: p,
        });
    }
    let mut out = Vec::new();
    while let Some(h) = heap.pop() {
        let p = h.person;
        out.push(lists[p][taken[p]].1);
        taken[p] += 1;
        if let Some(&(s, i)) = lists[p].get(taken[p]) {
            heap.push(Head {
                score: s * DECAY.powi(taken[p] as i32),
                tie: hash_str(seed, &keys[i].hash),
                person: p,
            });
        }
    }
    out
}

/// Relevance: your own algorithm, built only from your library's tags.
///
/// 1. Matches: pins sharing tags with your images. A tag counts more the
///    more of your images carry it and the rarer it is in the feed (so
///    "photo" matters less than "brutalism").
/// 2. You might like: pins with none of your tags, but carrying a tag that
///    keeps showing up next to yours, or from someone whose pins often
///    match yours.
///
/// Pins already in your library (`saved`) are left out.
pub fn relevance(
    keys: &[FeedKey],
    my_tags: &[(String, u32)],
    saved: &HashSet<String>,
    seed: u64,
) -> (Vec<Placed>, Taste) {
    let mine: HashMap<String, f64> = my_tags
        .iter()
        .map(|(t, c)| (norm_tag(t), (1.0 + *c as f64).ln()))
        .filter(|(t, _)| !t.is_empty())
        .collect();
    let tags: Vec<Vec<String>> = keys
        .iter()
        .map(|k| {
            let mut v: Vec<String> = k
                .tags
                .iter()
                .map(|t| norm_tag(t))
                .filter(|t| !t.is_empty())
                .collect();
            v.sort();
            v.dedup();
            v
        })
        .collect();
    let n = keys.len() as f64;
    let mut df: HashMap<&str, f64> = HashMap::new();
    for ts in &tags {
        for t in ts {
            *df.entry(t.as_str()).or_default() += 1.0;
        }
    }
    let weight = |t: &str| -> f64 {
        match mine.get(t) {
            Some(own) => own * (1.0 + n / (1.0 + df.get(t).copied().unwrap_or(0.0))).ln(),
            None => 0.0,
        }
    };

    // 1. Direct matches.
    let mut direct = vec![0.0f64; keys.len()];
    let mut matched: Vec<Vec<String>> = vec![Vec::new(); keys.len()];
    for (i, ts) in tags.iter().enumerate() {
        let mut s = 0.0;
        let mut m: Vec<(f64, &String)> = Vec::new();
        for t in ts {
            let w = weight(t);
            if w > 0.0 {
                s += w;
                m.push((w, t));
            }
        }
        if s > 0.0 {
            direct[i] = s / (ts.len() as f64).sqrt();
            m.sort_by(|a, b| b.0.total_cmp(&a.0));
            matched[i] = m.into_iter().take(3).map(|(_, t)| t.clone()).collect();
        }
    }

    // 2a. Tags that keep appearing next to yours.
    let mut co: HashMap<&str, (f64, u32, HashMap<&str, f64>)> = HashMap::new();
    for (i, ts) in tags.iter().enumerate() {
        if direct[i] == 0.0 {
            continue;
        }
        for t in ts.iter().filter(|t| !mine.contains_key(*t)) {
            let e = co.entry(t.as_str()).or_default();
            e.0 += direct[i];
            e.1 += 1;
            for m in &matched[i] {
                *e.2.entry(m.as_str()).or_default() += 1.0;
            }
        }
    }
    // One pin is a coincidence; two is a pattern.
    let mut related: Vec<(&str, f64, &str)> = co
        .iter()
        .filter(|(_, (_, count, _))| *count >= 2)
        .map(|(t, (s, _, via))| {
            let best = via
                .iter()
                .max_by(|a, b| a.1.total_cmp(b.1).then(b.0.cmp(a.0)))
                .map(|(v, _)| *v)
                .unwrap_or("");
            (*t, s / df[t].sqrt(), best)
        })
        .collect();
    related.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(b.0)));
    related.truncate(20);
    let max_rel = related
        .first()
        .map(|r| r.1)
        .unwrap_or(1.0)
        .max(f64::MIN_POSITIVE);
    let rel: HashMap<&str, (f64, &str)> = related
        .iter()
        .map(|(t, s, v)| (*t, (s / max_rel, *v)))
        .collect();

    // 2b. People whose pins often match yours.
    let mut per: HashMap<&str, (u32, u32)> = HashMap::new();
    for (i, k) in keys.iter().enumerate() {
        let e = per.entry(k.persona.as_str()).or_default();
        e.1 += 1;
        if direct[i] > 0.0 {
            e.0 += 1;
        }
    }
    let affinity = |p: &str| -> f64 {
        match per.get(p) {
            Some(&(hits, all)) if hits >= 2 => hits as f64 / all as f64,
            _ => 0.0,
        }
    };

    let mut first = Vec::new();
    let mut second = Vec::new();
    let mut reasons: HashMap<usize, Reason> = HashMap::new();
    let mut left_out = 0;
    for (i, k) in keys.iter().enumerate() {
        if saved.contains(&k.hash) {
            left_out += 1;
            continue;
        }
        if direct[i] > 0.0 {
            first.push((direct[i], i));
            reasons.insert(i, Reason::Match(matched[i].clone()));
            continue;
        }
        let best = tags[i]
            .iter()
            .filter_map(|t| rel.get(t.as_str()).map(|(s, v)| (*s, t, *v)))
            .max_by(|a, b| a.0.total_cmp(&b.0));
        let aff = affinity(&k.persona);
        let r = best.map(|b| b.0).unwrap_or(0.0);
        if r == 0.0 && aff == 0.0 {
            left_out += 1;
            continue;
        }
        second.push((r + 0.6 * aff, i));
        reasons.insert(
            i,
            match best {
                Some((s, t, v)) if s >= 0.6 * aff => Reason::Related {
                    tag: t.clone(),
                    via: v.to_string(),
                },
                _ => Reason::Person,
            },
        );
    }
    let mut out: Vec<Placed> = diversify(keys, first, seed)
        .into_iter()
        .chain(diversify(keys, second, seed))
        .map(|i| Placed {
            index: i,
            reason: reasons.remove(&i).unwrap_or(Reason::None),
        })
        .collect();
    out.shrink_to_fit();
    let mut top: Vec<&(String, u32)> = my_tags.iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let taste = Taste {
        top: top.iter().take(12).map(|(t, _)| norm_tag(t)).collect(),
        related: related.iter().take(12).map(|r| r.0.to_string()).collect(),
        left_out,
    };
    (out, taste)
}
