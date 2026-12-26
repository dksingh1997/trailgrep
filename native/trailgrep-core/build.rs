//! The name the library carries in itself on macOS. Without this it is the path of
//! the folder it was built in, which says where that was and helps nobody: the
//! library is loaded by its path (`native.py`), never looked up by that name.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libtrailgrep_core.dylib");
    }
}
