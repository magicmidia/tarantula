use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let proto_root = manifest.join("../../protocol");
    let output = manifest.join("src/generated");
    std::fs::create_dir_all(&output)?;
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    // SAFETY: this process is a developer-only code generator; the setting is
    // inherited only by protoc invoked here and contains no secret material.
    unsafe {
        std::env::set_var("PROTOC", protoc);
    }
    tonic_prost_build::configure()
        .out_dir(output)
        .compile_protos(
            &[
                proto_root.join("agent_session.proto"),
                proto_root.join("artifact.proto"),
            ],
            &[proto_root],
        )?;
    Ok(())
}
