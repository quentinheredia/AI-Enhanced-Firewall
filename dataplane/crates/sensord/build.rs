//! Compiles bpf/sensor.bpf.c with clang. NGFW_SKIP_BPF=1 embeds an empty object instead,
//! which is only useful for type-checking on a machine without clang's BPF target.
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=../../bpf");
    println!("cargo:rerun-if-env-changed=NGFW_SKIP_BPF");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let object = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("sensor.bpf.o");
    if env::var_os("NGFW_SKIP_BPF").is_some() {
        std::fs::write(object, []).unwrap();
        println!("cargo:warning=NGFW_SKIP_BPF is set: this sensord cannot run");
        return;
    }
    let status = Command::new("clang")
        .args([
            "-O2", "-g", "-Wall", "-Werror", "-target", "bpf", "-mcpu=v3",
        ])
        .arg(format!("-I/usr/include/{}-linux-gnu", env::consts::ARCH)) // asm/types.h
        .args(["-c", "../../bpf/sensor.bpf.c", "-o"])
        .arg(&object)
        .status()
        .expect("clang is needed to build the eBPF program");
    assert!(status.success(), "clang failed");
}
