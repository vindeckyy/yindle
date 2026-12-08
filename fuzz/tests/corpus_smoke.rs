use ipp_codec::DecodeLimits;
use mime_db::MimeDb;
use std::fs;
use std::path::Path;

fn read_corpus(name: &str) -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(name);
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .expect("corpus dir must exist")
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    entries
        .into_iter()
        .map(|p| {
            let label = p.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = fs::read(&p).unwrap();
            (label, bytes)
        })
        .collect()
}

#[test]
fn ipp_decode_corpus_seeds_exercise_all_limit_tiers_and_monotonicity() {
    let seeds = read_corpus("ipp_decode");
    assert!(
        seeds.len() >= 10,
        "expected >= 10 ipp_decode seeds, found {}",
        seeds.len()
    );

    let tight = DecodeLimits {
        max_groups: 4,
        max_attributes: 8,
        max_values: 16,
        max_values_per_attribute: 8,
        max_string_len: 32,
        max_total_value_bytes: 64,
        max_collection_depth: 2,
    };
    let strict = DecodeLimits::strict();

    let mut tight_ok = 0usize;
    let mut strict_only_ok = 0usize;
    let mut rejected_all = 0usize;

    for (name, data) in &seeds {
        let tight_res = ipp_codec::decode_with_limits(data, &tight);
        let strict_res = ipp_codec::decode_with_limits(data, &strict);
        let default_res = ipp_codec::decode(data);

        if let Ok((m_t, c_t)) = &tight_res {
            tight_ok += 1;
            let (m_s, c_s) = strict_res
                .as_ref()
                .unwrap_or_else(|e| panic!("seed {name}: tight ok but strict failed: {e}"));
            assert_eq!(m_t, m_s, "seed {name}");
            assert_eq!(c_t, c_s, "seed {name}");
        } else if strict_res.is_ok() {
            strict_only_ok += 1;
        } else if default_res.is_err() {
            rejected_all += 1;
        }

        if let Ok((m_s, c_s)) = &strict_res {
            let (m_d, c_d) = default_res
                .as_ref()
                .unwrap_or_else(|e| panic!("seed {name}: strict ok but default failed: {e}"));
            assert_eq!(m_s, m_d, "seed {name}");
            assert_eq!(c_s, c_d, "seed {name}");
            if let Ok(enc) = ipp_codec::encode(m_s) {
                if let Ok((_, c2)) = ipp_codec::decode_with_limits(&enc, &strict) {
                    assert!(c2 <= enc.len(), "seed {name}");
                }
            }
        }
    }

    assert!(
        tight_ok >= 1,
        "at least one seed must decode under tight limits"
    );
    assert!(
        strict_only_ok >= 3,
        "limit-mutant seeds must distinguish tight vs strict limits (got {strict_only_ok})"
    );
    assert!(
        rejected_all >= 2,
        "malformed/overflow seeds must fail cleanly across all tiers (got {rejected_all})"
    );
}

#[test]
fn mime_db_corpus_including_prior_crash_and_oom_inputs_never_fail() {
    let seeds = read_corpus("mime_db");
    assert!(!seeds.is_empty());
    let mut saw_5bc3 = false;
    let mut saw_74ae = false;
    for (name, data) in &seeds {
        if name.contains("5bc34899") {
            saw_5bc3 = true;
        }
        if name.contains("74ae825a") {
            saw_74ae = true;
        }
        let mut db = MimeDb::default();
        let _ = db.load_types_reader(data.as_slice());
        let _ = db.load_convs_reader(data.as_slice());
        db.sort_types();
        let _ = db.detect("doc", data);
        let fname = String::from_utf8_lossy(&data[..data.len().min(64)]);
        let _ = db.detect(&fname, data);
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
    assert!(saw_5bc3, "regression seed for 5bc34899 missing");
    assert!(saw_74ae, "regression seed for 74ae825a missing");
}
