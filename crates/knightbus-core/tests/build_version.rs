//! Build metadata formatting is independent of optimization and protocol versions.
#[path = "../build_support.rs"]
mod build_support;

#[test]
fn development_versions_follow_the_project_version_and_commit() {
    for base in ["0.1.0", "1.2.3"] {
        assert_eq!(
            build_support::version(base, Some("512514d12345678"), false).unwrap(),
            format!("v{base}-512514d")
        );
        assert_eq!(
            build_support::version(base, None, true).unwrap(),
            format!("v{base}")
        );
        assert_eq!(
            build_support::version(base, None, false).unwrap(),
            format!("v{base}-unknown")
        );
    }
    for invalid in ["", "abcdef", "HEAD", "512514d\nFORGED"] {
        assert!(build_support::version("0.1.0", Some(invalid), false).is_err());
    }
}
