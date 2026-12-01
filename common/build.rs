//! Compile the Cap'n Proto schemas into Rust bindings. The schemas live in
//! the repository's top-level `policy/` and `vsapi/` directories.
fn main() {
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
