#![no_main]
//! Fuzz `mime-db`: parse fuzzed `mime.types`/`mime.convs` streams independently from
//! the inspected document payload, sort types, then run type detection and filter-chain
//! resolution — the magic-rule evaluator, bounded regex engine, and Dijkstra graph
//! search are the panic and DoS surfaces.

use libfuzzer_sys::fuzz_target;
use mime_db::MimeDb;

fn exercise_db(types_slice: &[u8], convs_slice: &[u8], payload_slice: &[u8]) {
    let mut db = MimeDb::default();
    let _ = db.load_types_reader(types_slice);
    let _ = db.load_convs_reader(convs_slice);
    db.sort_types();

    // Detect a type for both a fixed filename and a fuzzed filename + independent payload.
    let _ = db.detect("doc", payload_slice);
    let fname = String::from_utf8_lossy(&payload_slice[..payload_slice.len().min(64)]);
    let _ = db.detect(&fname, payload_slice);

    // Resolve chains between arbitrary pairs drawn from the loaded conversions.
    let names: Vec<String> = db
        .convs
        .iter()
        .flat_map(|c| [c.src.clone(), c.dst.clone()])
        .take(8)
        .collect();
    for s in &names {
        let _ = db.get(s);
        for d in &names {
            let _ = db.filter_chain(s, d, 0);
            let _ = db.filter_chain(s, d, 100);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // Split rules and payload independently so magic-rule definitions and inspected
    // document bytes can evolve separately:
    //   - `<types>\0<convs>\0<payload>` when two NULs are present
    //   - `<rules>\0<payload>` when one NUL is present
    //   - midpoint split `(&data[..mid], &data[mid..])` when no NUL is present
    match data.iter().position(|&b| b == 0) {
        Some(p1) => {
            let rest = &data[p1 + 1..];
            match rest.iter().position(|&b| b == 0) {
                Some(p2) => exercise_db(&data[..p1], &rest[..p2], &rest[p2 + 1..]),
                None => exercise_db(&data[..p1], &data[..p1], rest),
            }
        }
        None => {
            let mid = data.len() / 2;
            exercise_db(&data[..mid], &data[..mid], &data[mid..]);
            // Also exercise full unsplit rules against the split payload so legacy
            // NUL-free regression seeds cover their full rule syntax.
            exercise_db(data, data, &data[mid..]);
        }
    }
});
