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

#[test]
fn errors_that_may_skip_packages_are_never_notices() {
    for error in [
        "error: invalid name for database entry 'broken'",
        "error: duplicated database entry 'pam'",
        "error: corrupted database entry 'pam-1.7.0-2'",
        "error: could not open file /var/lib/pacman/local/pam-1.7.0-2/desc: Permission denied",
        "error: pam database is inconsistent: name mismatch on package pam-1.7.0-2",
        "error: invalid package metadata (name or version missing)",
        "error: an unfamiliar message",
        "error: unknown install date for package pam: 7",
        "error: unknown database 'core'",
        "error: core: an unfamiliar message",
        "error: : missing required signature",
        "error:",
        // Names of damaged entries can't pass for signature errors.
        "error: invalid name for database entry 'x: signature from \"y'",
        "error: corrupted database entry 'x: key \"y'",
        "error: duplicated database entry 'x: missing required signature'",
        "error: could not open file /var/lib/pacman/local/x: key \"y/desc: Not a directory",
        "error: local database is inconsistent: name mismatch on package x: key \"y",
        "error: 'x: key \"y'",
    ] {
        for stderr in [
            error.to_string(),
            format!("{error}\n"),
            format!("{error}\r\n"),
            format!(
                "warning: pam: unknown key 'X' in local database\n\
                 error: invalid metadata for package pam-1.7.0-2 (invalid architecture)\n\
                 error: core: missing required signature\n\
                 {error}\nerror: corrupted database entry 'later'\n"
            ),
        ] {
            for backend in [PACMAN, PACMAN_INFO] {
                let message = (backend.check)(stderr.as_bytes()).unwrap_err().to_string();
                assert_eq!(
                    message,
                    format!("package inventory may be incomplete, pacman reported: {error}")
                );
            }
        }
    }
    // Missing newlines can join messages. A long run of warnings can't hide an error.
    let joined = b"error: invalid package metadata (name or version missing)warning: x\n";
    assert!(diagnostics(joined).is_err());
    let late = "warning: x\n".repeat(1000) + "error: duplicated database entry 'pam'";
    assert!(diagnostics(late.as_bytes()).is_err());
    // An unanswered question doesn't end its line either.
    for entry in ["lost", "lost [Y/n] y"] {
        let asked = format!(
            "error: core: key \"0123ABCD\" is unknown\n:: Import PGP key 0123ABCD? [Y/n] \
             error: corrupted database entry '{entry}'\n"
        );
        let error = diagnostics(asked.as_bytes()).unwrap_err().to_string();
        assert!(error.contains("corrupted database entry"), "{error}");
    }
}

#[test]
fn messages_that_leave_the_list_intact_become_notices() {
    for line in [
        "error: invalid metadata for package pam-1.7.0-2 (invalid architecture)",
        "error: unknown install reason for package pam: 7",
        "error: core: missing required signature",
        "error: cachyos-extra-v3: signature from \"A <a@example.org>\" is marginal trust",
        "error: core: signature from \"A: B\" is unknown trust",
        "error: core: signature from \"A 'B'\" should never be trusted",
        "error: core: signature from \"A\" is expired",
        "error: my_repo.test: signature from \"(null)\" is invalid",
        "error: core: key \"0123ABCD\" is unknown",
        "error: core: key \"0123ABCD\" is disabled",
        "error: GPGME error: General error",
        "error: keyring is not writable",
        "error: key \"0123ABCD\" could not be imported",
        "error: key \"0123ABCD\" could not be looked up remotely",
        ":: Import PGP key 0123ABCD? [Y/n]",
        ":: Import PGP key 0123ABCD? [Y/n] error: extra: key \"4567CDEF\" is unknown",
        "warning: pam: unknown key '%INSTALLED_DB%' in local database",
        "warning: error: quoted",
        "unprefixed",
    ] {
        for stderr in [line.to_string(), format!("\n{line}\n \n\r\n")] {
            let notices = diagnostics(stderr.as_bytes()).unwrap();
            assert_eq!(notices.shown, [line]);
            assert_eq!(notices.hidden, 0);
        }
    }
    for empty in [b"".as_slice(), b"\n", b" \r\n\t\n"] {
        assert_eq!(diagnostics(empty).unwrap(), Notices::default());
    }
}

#[test]
fn notices_are_bounded_and_printable() {
    for (count, hidden) in [(5, 0), (6, 1), (900, 895)] {
        let lines: Vec<_> = (0..count).map(|n| format!("warning: {n}")).collect();
        let notices = diagnostics(lines.join("\n").as_bytes()).unwrap();
        assert_eq!(notices.shown, lines[..5]);
        assert_eq!(notices.hidden, hidden);
    }

    // An escape or multi-byte character can fall on the limit.
    for (start, unit) in [
        ("", "x"),
        ("", "\x1b"),
        ("y", "\u{e9}"),
        ("yy", "\u{1f980}"),
    ] {
        for prefix in ["warning: ", "error: "] {
            let line = format!("{prefix}{start}{}", unit.repeat(10_000));
            let text = match diagnostics(line.as_bytes()) {
                Ok(notices) => notices.shown[0].clone(),
                Err(e) => e.to_string(),
            };
            assert!(text.contains(prefix) && text.ends_with("..."));
            assert!(text.len() < 300, "{}", text.len());
        }
    }

    let unsafe_text = b"a\x1b[31m\x07\x00\x7f\tb\xff\xe2\x80\xae\xe2\x80\x8bc\xc2\x9b'\"";
    let safe = r#"a\x1b[31m\x07\x00\x7f\tb\xff\xe2\x80\xae\xe2\x80\x8bc\xc2\x9b'""#;
    let line = |prefix: &[u8]| [prefix, unsafe_text].concat();
    let notices = diagnostics(&line(b"warning: ")).unwrap();
    assert_eq!(notices.shown, [format!("warning: {safe}")]);
    let notices = diagnostics(&line(b"error: core: key \"")).unwrap();
    assert_eq!(notices.shown, [format!("error: core: key \"{safe}")]);
    let error = diagnostics(&line(b"error: ")).unwrap_err().to_string();
    assert!(error.ends_with(&format!("error: {safe}")), "{error}");
}
