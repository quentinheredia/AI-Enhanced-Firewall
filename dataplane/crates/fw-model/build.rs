fn main() {
    println!("cargo:rerun-if-changed=../../../harness/c");
    println!("cargo:rerun-if-changed=../../../harness/include");
    if std::env::var_os("CARGO_FEATURE_C_REFERENCE").is_some() {
        cc::Build::new()
            .file("../../../harness/c/tree_eval.c")
            .std("c11")
            .compile("fw_tree_reference");
    }
}
