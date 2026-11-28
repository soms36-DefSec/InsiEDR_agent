use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os("PROTOC").is_none() {
        let protoc_path = protoc_bin_vendored::protoc_bin_path()?;
        std::env::set_var("PROTOC", protoc_path);
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let local_proto_dir = manifest_dir.join("shared").join("proto");
    let proto_dir = if local_proto_dir.is_dir() {
        local_proto_dir
    } else {
        manifest_dir
            .parent()
            .map(|p| p.join("InsiEDR_Server").join("shared").join("proto"))
            .filter(|p| p.is_dir())
            .ok_or("Could not locate shared/proto directory")?
    };

    let protos = [
        proto_dir.join("telemetry.proto"),
        proto_dir.join("alert.proto"),
        proto_dir.join("config.proto"),
    ];
    for p in &protos {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    let mut config = prost_build::Config::new();
    config.compile_protos(&protos, &[&proto_dir])?;
    Ok(())
}
