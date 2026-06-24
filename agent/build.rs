use std::env;
use std::path::PathBuf;

fn main() {
    // Only regenerate protobufs when the generate-proto feature is enabled
    // or when the proto files change.
    println!("cargo:rerun-if-changed=../proto/sentinel/v1");

    let proto_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .parent()
        .unwrap()
        .join("proto/sentinel/v1");

    let proto_files: Vec<PathBuf> = std::fs::read_dir(&proto_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map(|ext| ext == "proto")
                .unwrap_or(false)
        })
        .map(|e| e.path())
        .collect();

    if env::var("CARGO_FEATURE_GENERATE_PROTO").is_ok() {
        tonic_build::configure()
            .build_client(true)
            .build_server(false)
            .out_dir("src/gen")
            .compile(&proto_files, &[&proto_dir])
            .expect("failed to compile protos");
    }
}
