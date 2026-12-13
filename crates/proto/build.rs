//! Compiles the protobuf definitions with protox, so that building does not
//! require an installed `protoc`.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = [
        "proto/WebSocketProtocol.proto",
        "proto/TextSecure.proto",
        "proto/Groups.proto",
        "proto/StorageService.proto",
    ];
    for file in files {
        println!("cargo:rerun-if-changed={file}");
    }
    let descriptors = protox::compile(files, ["proto"])?;
    prost_build::Config::new().compile_fds(descriptors)?;
    Ok(())
}
