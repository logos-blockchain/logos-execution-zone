fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The library exports its dependencies' `#[no_mangle]` symbols too, such as risc0's `sys_*`
    // stubs, and rustc gives no way to hide them. Binding the library's references to its own
    // definitions keeps them from resolving to another risc0's copy in the same process. Mach-O's
    // two-level namespace and Windows DLLs already bind that way.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-Bsymbolic");
    }
}
