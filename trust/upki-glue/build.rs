extern crate cbindgen;

use std::env;

fn main() {
    let src = env::current_dir().expect("current directly should be set");
    let include = src.join("upki-glue.h");

    cbindgen::generate(&src)
        .map_or_else(
            |error| match error {
                cbindgen::Error::ParseSyntaxError { .. } => {}
                e => panic!("{:?}", e),
            },
            |bindings| {
                bindings.write_to_file(&include);
            },
        );

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
}
