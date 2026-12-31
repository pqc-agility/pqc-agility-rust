//! Link options of the C library.

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/abi.rs");
    let major = abi_major()?;
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("linux") => {
            // A program may unload the library (PHP does) while a connection attempt still runs on
            // its own thread. The code then has to stay in memory.
            println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
            // The versioned name a C program records when it links the library: a library with
            // another ABI major version is then never loaded in its place.
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libpqc_agility.so.{major}");
        }
        Ok("macos") => {
            println!(
                "cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libpqc_agility.{major}.dylib"
            );
        }
        _ => {}
    }
    Ok(())
}

/// `PQCA_ABI_MAJOR` from src/abi.rs, so the versioned name cannot drift from the ABI version.
fn abi_major() -> Result<u32, String> {
    let abi = std::fs::read_to_string("src/abi.rs").map_err(|e| format!("src/abi.rs: {e}"))?;
    abi.lines()
        .find_map(|line| {
            line.strip_prefix("pub const PQCA_ABI_MAJOR: c_int = ")
                .and_then(|rest| rest.strip_suffix(';'))
        })
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| {
            "src/abi.rs declares no `pub const PQCA_ABI_MAJOR: c_int = <number>;`".into()
        })
}
