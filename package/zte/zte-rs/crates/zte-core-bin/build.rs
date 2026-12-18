// SPDX-License-Identifier: GPL-2.0-only
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=applets.list");
    let mut table = String::from("&[\n");
    let mut names = std::collections::BTreeSet::new();
    for line in include_str!("applets.list").lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<_> = line.split_whitespace().collect();
        let [feature, name, entry, _] = cols.as_slice() else { panic!("bad applet definition: {line}") };
        assert!(names.insert(*name), "duplicate applet: {name}");
        let flag = feature.to_ascii_uppercase().replace('-', "_");
        if env::var_os(format!("CARGO_FEATURE_{flag}")).is_some() {
            table.push_str(&format!("Applet {{ name: {name:?}, entry: {entry} }},\n"));
        }
    }
    table.push(']');
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("applets.rs"), table).unwrap();
}
