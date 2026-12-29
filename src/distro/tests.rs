use super::*;

#[test]
fn only_an_exact_distribution_id_selects_a_profile() {
    for s in [
        "ID=arch",
        "ID='arch'\n",
        "# ignored\nID=\"arch\"\r\nID_LIKE=debian\r\n",
        "ID=other\nID=arch\n",
        "ID=arch\n# ID=cachyos\n",
    ] {
        assert_eq!(select(s).unwrap().name, "Arch Linux");
    }
    for s in ["ID=cachyos", "ID=arch\nID='cachyos'\nID_LIKE=arch"] {
        let profile = select(s).unwrap();
        assert_eq!(profile.name, "CachyOS");
        assert!(profile.tracker.is_none());
    }
    for id in [
        "cachyos-test",
        "archlinux",
        "arch-foo",
        "other_1.2",
        "manjaro",
        "debian",
        "ubuntu",
        "fedora",
    ] {
        let s = format!("ID=arch\nID=\"{id}\"\nID_LIKE=arch\n");
        let err = select(&s).err().unwrap().to_string();
        assert!(
            err.contains(&format!("unsupported distribution '{id}'")),
            "{s}"
        );
    }
}

#[test]
fn malformed_or_absent_ids_cannot_select_arch_or_inject_diagnostics() {
    for s in [
        "",
        "NAME=arch\n",
        "ID_LIKE=arch",
        "BUILD_ID=arch",
        "# ID=arch",
        "ID=arch\nID=",
        "ID=\"\"",
        "ID='arch",
        "ID=arch'",
        "ID=arch linux",
        "ID=Arch",
        "ID=\"arch\"suffix",
        "ID=arch\x1b[0m",
        "ID=$(echo arch)",
        "ID=`echo arch`",
        "ID=arch\0",
    ] {
        let err = select(s).err().unwrap().to_string();
        assert!(
            matches!(
                err.as_str(),
                "missing ID in os-release" | "invalid ID in os-release"
            ),
            "{s}"
        );
    }
}

#[test]
fn only_a_missing_local_file_allows_the_vendor_fallback() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    assert_eq!(detect(&fixtures.join("vendor")).unwrap().id, "arch");
    assert_eq!(detect(&fixtures.join("cachyos")).unwrap().id, "cachyos");
    for (root, expected) in [
        ("etc-invalid", "invalid ID"),
        ("no-release", "could not open os-release"),
    ] {
        let err = detect(&fixtures.join(root)).err().unwrap().to_string();
        assert!(err.contains(expected), "{err}");
    }
}
