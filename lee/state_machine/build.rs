fn main() -> Result<(), Box<dyn std::error::Error>> {
    build_utils::include_artifacts("lee/privacy_preserving_circuit")?;
    // The signature program's guest, which test support runs for private signers.
    build_utils::include_artifacts("lez/programs")?;

    Ok(())
}
