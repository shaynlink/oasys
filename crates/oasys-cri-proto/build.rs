fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let cri = proto_root.join("cri/api.proto");
    let vmd = proto_root.join("vmd/v1/vmd.proto");
    let csi = proto_root.join("csi/csi.proto");
    let registration = proto_root.join("pluginregistration/api.proto");
    let agent = proto_root.join("guest/v1/agent.proto");
    for path in [&cri, &vmd, &csi, &registration, &agent] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[cri, vmd, csi, registration, agent], &[proto_root])?;
    Ok(())
}
