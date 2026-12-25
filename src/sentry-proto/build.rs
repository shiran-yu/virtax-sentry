fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto");
    let files = protox::compile(
        [
            "virtax/cluster/hosted.proto",
            "virtax/control/cluster.proto",
            "virtax/control/machine.proto",
            "virtax/control/point.proto",
            "virtax/control/inside.proto",
        ],
        ["proto"],
    )?;
    tonic_prost_build::configure()
        .generate_default_stubs(true)
        .compile_fds(files)?;
    Ok(())
}
