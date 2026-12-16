//! DECISIONS D-011: adding a BMC type must not require touching the core or
//! the application. So neither may name a vendor or depend on a driver crate;
//! only `bmcview-drivers` does.

use std::path::{Path, PathBuf};

const VENDOR_WORDS: &[&str] = &[
    "dell",
    "idrac",
    "megarac",
    "supermicro",
    "aten",
    "asus",
    "gigabyte",
    "asrock",
    "aspeed",
    "ast2",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Words, so that e.g. "attention" does not count as "aten".
fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
}

#[test]
fn core_and_app_name_no_vendor_and_no_driver_crate() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut problems = Vec::new();
    for krate in ["bmcview-core", "bmcview", "bmcview-driver-api"] {
        let root = crates.join(krate);
        let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
        if manifest.contains("bmcview-driver-") && krate != "bmcview-driver-api" {
            let named: Vec<_> = manifest
                .lines()
                .filter(|l| l.contains("bmcview-driver-") && !l.contains("bmcview-driver-api"))
                .collect();
            if !named.is_empty() {
                problems.push(format!("{krate}/Cargo.toml depends on a driver: {named:?}"));
            }
        }
        let mut files = Vec::new();
        rust_files(&root.join("src"), &mut files);
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for (n, line) in text.lines().enumerate() {
                for w in words(line) {
                    if VENDOR_WORDS
                        .iter()
                        .any(|v| w == *v || (v.len() > 4 && w.starts_with(v)))
                    {
                        problems.push(format!("{}:{}: {w:?}", file.display(), n + 1));
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "vendor names outside drivers:\n{}",
        problems.join("\n")
    );
}
