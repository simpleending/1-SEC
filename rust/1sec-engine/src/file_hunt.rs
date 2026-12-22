//! Exact, rolling file relationships. The parent supplies opaque, locally
//! scoped integers only. No path lookup, file contents, broker or actions.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{BufRead, Read, Write},
};

const LIMIT: u64 = 4096;
const BYTES: u64 = 512 * 1024;
type Row = [u64; 4]; // observation, path, scoped content (0 unknown), scoped writer (0 unknown)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    v: u8,
    floor: u64,
    through: u64,
    rows: Vec<Row>,
}

#[derive(Serialize, Debug, Eq, PartialEq)]
struct Match {
    relation: &'static str,
    paths: usize,
    samples: Vec<u64>,
}
#[derive(Serialize)]
struct Report {
    v: u8,
    through: u64,
    indexed: usize,
    total: usize,
    matches: Vec<Match>,
}

#[derive(Default)]
struct Index {
    through: u64,
    floor: u64,
    window: VecDeque<Row>,
    // Separate content and writer namespaces. One path may have many observations.
    postings: BTreeMap<(usize, u64), BTreeMap<u64, BTreeSet<u64>>>,
}

impl Index {
    fn apply(&mut self, frame: Frame) -> Result<Report> {
        ensure!(frame.v == 1 && frame.through >= self.through && frame.through < u64::MAX);
        ensure!(frame.floor > 0 && frame.floor >= self.floor && frame.floor <= frame.through + 1);
        ensure!(frame.through + 1 - frame.floor <= LIMIT && frame.rows.len() <= LIMIT as usize);
        let mut previous = self.through;
        for &[seq, path, content, writer] in &frame.rows {
            ensure!(seq >= frame.floor && seq > previous && seq <= frame.through);
            ensure!(path != 0 && (content != 0 || writer != 0));
            previous = seq;
        }
        while self.window.front().is_some_and(|r| r[0] < frame.floor) {
            let row = self.window.pop_front().unwrap();
            for (col, &key) in row.iter().enumerate().skip(2) {
                if key == 0 {
                    continue;
                }
                let paths = self.postings.get_mut(&(col, key)).unwrap();
                let observations = paths.get_mut(&row[1]).unwrap();
                observations.remove(&row[0]);
                if observations.is_empty() {
                    paths.remove(&row[1]);
                }
                if paths.is_empty() {
                    self.postings.remove(&(col, key));
                }
            }
        }
        for row in frame.rows {
            for (col, &key) in row.iter().enumerate().skip(2) {
                if key != 0 {
                    self.postings
                        .entry((col, key))
                        .or_default()
                        .entry(row[1])
                        .or_default()
                        .insert(row[0]);
                }
            }
            self.window.push_back(row);
        }
        self.through = frame.through;
        self.floor = frame.floor;
        let mut matches = Vec::new();
        for (&(column, _), paths) in &self.postings {
            let (relation, min) = if column == 2 {
                ("same_content", 2)
            } else {
                ("same_writer", 3)
            };
            if paths.len() < min {
                continue;
            }
            let mut samples: Vec<_> = paths.values().filter_map(|s| s.last().copied()).collect();
            samples.sort_unstable_by(|a, b| b.cmp(a));
            samples.truncate(8);
            matches.push(Match {
                relation,
                paths: paths.len(),
                samples,
            });
        }
        matches.sort_by_key(|m| (std::cmp::Reverse(m.samples[0]), m.relation));
        let total = matches.len();
        matches.truncate(16);
        Ok(Report {
            v: 1,
            through: self.through,
            indexed: self.window.len(),
            total,
            matches,
        })
    }
}

pub fn serve(mut input: impl BufRead, mut output: impl Write) -> Result<()> {
    let mut index = Index::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input).take(BYTES + 1).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        ensure!(n as u64 <= BYTES && line.last() == Some(&b'\n'));
        let report = index.apply(serde_json::from_slice(&line)?)?;
        serde_json::to_writer(&mut output, &report)?;
        output.write_all(b"\n")?;
        output.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(floor: u64, through: u64, rows: Vec<Row>) -> Frame {
        Frame {
            v: 1,
            floor,
            through,
            rows,
        }
    }

    #[test]
    fn distinct_paths_latest_receipts_and_eviction() {
        let mut db = Index::default();
        let r = db
            .apply(frame(1, 3, vec![[1, 5, 7, 7], [2, 5, 7, 7], [3, 6, 0, 7]]))
            .unwrap();
        assert_eq!(r.total, 0);
        let r = db.apply(frame(2, 4, vec![[4, 8, 7, 7]])).unwrap();
        assert_eq!(r.total, 2);
        assert_eq!(r.matches[0].samples, [4, 2]);
        assert_eq!(r.matches[1].samples, [4, 3, 2]);
        assert_eq!(db.apply(frame(3, 4, vec![])).unwrap().total, 0);
        assert_eq!(db.apply(frame(5, 4, vec![])).unwrap().indexed, 0);
        assert!(db.postings.is_empty());
    }

    #[test]
    fn bounds_and_invalid_deltas() {
        let mut db = Index::default();
        let r = db
            .apply(frame(
                1,
                LIMIT,
                (1..=LIMIT).map(|n| [n, n, n.div_ceil(2), 1]).collect(),
            ))
            .unwrap();
        assert_eq!(r.total, 2049);
        assert_eq!(r.matches.len(), 16);
        assert_eq!(r.matches[1].samples.len(), 8);
        for f in [
            frame(1, 4097, vec![]),
            frame(0, 4096, vec![]),
            frame(2, 4097, vec![[4096, 1, 2, 0]]),
            frame(2, 4097, vec![[4097, 1, 0, 0]]),
            frame(2, 4097, vec![[4097, 1, 1, 1]; 2]),
        ] {
            assert!(db.apply(f).is_err());
        }
        assert_eq!(
            db.apply(frame(4097, 4097, vec![[4097, 1, 2, 0]]))
                .unwrap()
                .total,
            0
        );
        for bad in [
            vec![b'x'; BYTES as usize + 1],
            br#"{"v":1,"floor":1,"through":1,"rows":[]}"#.to_vec(),
        ] {
            assert!(serve(&bad[..], Vec::new()).is_err());
        }
    }
}
