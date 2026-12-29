use super::*;
#[test]
fn pacman_inventory_preserves_full_versions() {
    let pkgs = packages(b"libfoo-git 1:2026.1.r5+ab-1\npython2 2.7.18-12\n").unwrap();
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs["libfoo-git"].version, "1:2026.1.r5+ab-1");
    assert_eq!(pkgs["python2"].version, "2.7.18-12");
}

#[test]
fn invalid_inventory_does_not_produce_a_partial_scan() {
    for data in [
        b"".as_slice(),
        b"foo 1-1\nbroken",
        b"foo 1-1 extra",
        b"foo 1-1\nfoo 2-1",
        b"foo \x1b[0m1-1",
        b"foo \xff",
    ] {
        assert!(packages(data).is_err());
    }
}

#[test]
fn info_uses_only_recorded_origins_and_ignores_unrelated_metadata() {
    let data = b"Installed From  : cachyos-znver4\nName : curl\nVersion : 1:8.23.0-1.1\nDescription : non-UTF-8 \xff\n\n\
        Name: my-pkg\nVersion: 1.0-2\nRepository : cachyos\nDescription: Installed From : cachyos\n\
        \tInstalled From : cachyos\n\nName: linux\r\nVersion: 7.3.arch1-1\r\nInstalled From: core";
    let pkgs = info(data).unwrap();
    assert_eq!(pkgs.len(), 3);
    assert_eq!(pkgs["curl"].origin, Origin::CachyOS("cachyos-znver4"));
    assert_eq!(pkgs["curl"].version, "1:8.23.0-1.1");
    assert_eq!(pkgs["my-pkg"].origin, Origin::Unknown);
    assert_eq!(pkgs["linux"].origin, Origin::Arch("core"));
}

#[test]
fn origins_use_exact_repository_names() {
    assert_eq!(origin("cachyos"), Origin::CachyOS("cachyos"));
    for tier in ["v3", "v4", "znver4"] {
        let custom = format!("cachyos-{tier}");
        assert_eq!(origin(&custom), Origin::CachyOS(&custom));
        for base in ["core", "extra"] {
            let repo = format!("cachyos-{base}-{tier}");
            assert_eq!(origin(&repo), Origin::CachyOSRebuild(&repo));
        }
    }
    for repo in ["core", "extra", "multilib", "core-testing"] {
        assert_eq!(origin(repo), Origin::Arch(repo));
    }
    for repo in [
        "cachyos-core-v4-untrusted",
        "cachyos-other",
        "my-cachyos",
        "localrepo",
    ] {
        assert_eq!(origin(repo), Origin::ThirdParty(repo));
    }
    for repo in [
        "",
        "None",
        "local",
        "unknown",
        "(null)",
        "cachyos v4",
        "cachyos\x1b[0m",
    ] {
        assert_eq!(origin(repo), Origin::Unknown);
    }
    let raw = b"Installed From: cachyos\xff\nName: curl\nVersion: 8.23.0-1\n";
    assert_eq!(info(raw).unwrap()["curl"].origin, Origin::Unknown);
}

#[test]
fn incomplete_or_ambiguous_info_never_produces_a_partial_inventory() {
    for data in [
        b"".as_slice(),
        b"Name: pkg\n",
        b"Version: 1-1\n",
        b"Name: a\nVersion: 1\n\nName: b\n",
        b"Name: a\nVersion: 1\n\nName: a\nVersion: 2\n",
        b"Name: a\nName: b\nVersion: 1\n",
        b"Name: a\nVersion: 1\nVersion: 2\n",
        b"Name: a\nVersion: 1\nInstalled From: None\nInstalled From: cachyos\n",
        b"Name: \xff\nVersion: 1\n",
        b"Name: a\nVersion: 1\x1b\n",
        b"Name: a\nVersion: 1\n\nbroken",
    ] {
        assert!(info(data).is_err(), "{data:?}");
    }
}
