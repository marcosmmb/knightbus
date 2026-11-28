pub fn version(base: &str, commit: Option<&str>, release: bool) -> Result<String, &'static str> {
    if release {
        return Ok(format!("v{base}"));
    }
    const SHORT_HASH: usize = 7;
    const FULL_HASH: usize = 40;
    let commit = match commit {
        Some(value)
            if (SHORT_HASH..=FULL_HASH).contains(&value.len())
                && value.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            &value[..SHORT_HASH]
        }
        Some(_) => return Err("commit must be 7–40 hexadecimal characters"),
        None => "unknown",
    };
    Ok(format!("v{base}-{}", commit.to_ascii_lowercase()))
}
