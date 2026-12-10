use std::{env, fs, path::PathBuf};
fn main() {
    let root =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).join("../../backend/migrations");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files: Vec<_> = fs::read_dir(&root)
        .expect("original migration directory required")
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "sql"))
        .collect();
    files.sort();
    assert!(
        files.len() <= 1024,
        "migration catalog exceeds runtime bound"
    );
    let mut generated = String::from("pub(crate) const EMBEDDED:&[(&str,&str)]=&[\n");
    for p in files {
        let name = p.file_name().unwrap().to_str().unwrap();
        let abs = fs::canonicalize(&p).unwrap();
        generated.push_str(&format!(
            "({name:?},include_str!({:?})),\n",
            abs.to_str().unwrap()
        ));
    }
    generated.push_str("];\n");
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("catalog.rs"),
        generated,
    )
    .unwrap();
}
