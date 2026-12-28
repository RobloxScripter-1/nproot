// Compiles the C code in csrc/ into static libraries linked into uproot-rs.
//
// aarch64: the svc runtime (csrc/svc) is the --image fallback.
// Other targets: the in-process runtime (csrc/stage2.c) and its helpers.
// The seccomp supervisor (csrc/supervisor) is built for every target.
// The two runtimes define the same helper names, so each set is built alone.
fn main() {
    println!("cargo:rerun-if-changed=csrc");
    let target = std::env::var("TARGET").unwrap_or_default();

    // Supervisor (all targets).
    cc::Build::new()
        .include("csrc")
        .include("csrc/compat")
        .std("gnu11")
        .opt_level(2)
        .warnings(true)
        .file("csrc/supervisor/csup.c")
        .compile("uproot_csup");

    if target.starts_with("aarch64") {
        // svc runtime. Its sources include compat.h first (it declares getenv).
        cc::Build::new()
            .include("csrc/svc")
            .std("gnu11")
            .opt_level(2)
            .warnings(true)
            .flag("-include")
            .flag("compat.h")
            .file("csrc/svc/sys.c")
            .file("csrc/svc/elfexec.c")
            .file("csrc/svc/svcpatch.c")
            .file("csrc/svc/svcrun.c")
            .compile("uproot_svc");
    } else {
        // In-process runtime.
        cc::Build::new()
            .include("csrc")
            .include("csrc/compat")
            .std("gnu11")
            .opt_level(2)
            .warnings(true)
            .file("csrc/elfexec.c")
            .file("csrc/sys.c")
            .file("csrc/stage2.c")
            .compile("uproot_c");
    }
}
