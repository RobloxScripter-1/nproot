// Compiles the C runtime in csrc/ into a static library that the Rust binary
// links. Built with the same toolchain as the Rust target, so the release
// workflow produces one uproot-rs binary.
fn main() {
    println!("cargo:rerun-if-changed=csrc");
    cc::Build::new()
        .files(["csrc/elfexec.c", "csrc/sys.c", "csrc/stage2.c", "csrc/supervisor/csup.c"])
        .include("csrc")
        .include("csrc/compat")
        .std("gnu11")
        .opt_level(2)
        .warnings(true)
        .compile("uproot_c");
}
