//! Compile the Cap'n Proto schemas into Rust bindings. The schemas live in
//! the repository's top-level `policy/` and `vsapi/` directories.
fn main() {
    // The schemas are outside this package, where cargo's default build-script
    // tracking does not look, and capnpc does not register them; watch them
    // explicitly so editing a schema regenerates the bindings.
    println!("cargo:rerun-if-changed=../policy/policy.capnp");
    println!("cargo:rerun-if-changed=../vsapi/vs.capnp");
    println!("cargo:rerun-if-changed=build.rs");

    capnpc::CompilerCommand::new()
        .src_prefix("../policy")
        .file("../policy/policy.capnp")
        .run()
        .expect("failed to compile policy capnp schema");

    capnpc::CompilerCommand::new()
        .src_prefix("../vsapi")
        .file("../vsapi/vs.capnp")
        .run()
        .expect("failed to compile vsapi capnp schema");
}
