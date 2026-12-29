//! Which keychain entries a `--home` uses. The homes of a test share one key store, as those
//! of a user share the OS keychain.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::*;

/// Every entry of `keystore` as `<service> <account>`, with its value unless it is a key.
fn entries(keystore: &Path) -> BTreeMap<String, String> {
    let text = |hex: &str| {
        let bytes = (0..hex.len()).step_by(2);
        let bytes = bytes.map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap());
        String::from_utf8(bytes.collect()).unwrap()
    };
    let files = std::fs::read_dir(keystore).unwrap().map(|entry| {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let (service, account) = name.split_once('.').unwrap();
        let value = std::fs::read(&path).unwrap();
        (
            format!("{} {}", text(service), text(account)),
            String::from_utf8(value).unwrap_or_default(),
        )
    });
    files.collect()
}

/// Puts an entry in `keystore` as an earlier toolweir named it.
fn put(keystore: &Path, service: &str, account: &str, value: &str) {
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    std::fs::create_dir_all(keystore).unwrap();
    let file = keystore.join(format!("{}.{}", hex(service), hex(account)));
    std::fs::write(file, value).unwrap();
}

fn canonical(path: &Path) -> String {
    path.canonicalize().unwrap().to_str().unwrap().to_owned()
}

fn set(home: &Home, value: &str) {
    let out = home.tw_with_stdin(&["secret", "set", "github"], value);
    assert!(out.status.success(), "{}", stderr(&out));
}

/// What `toolweir doctor` says of the secrets.
fn secrets_line(out: &Output) -> String {
    let line = stdout(out);
    let line = line.lines().find(|line| line.contains("secrets: "));
    line.unwrap().to_owned()
}

#[test]
fn homes_keep_their_own_secrets_and_leave_the_others_alone() {
    let keychain = tempfile::tempdir().unwrap();
    let keystore = keychain.path().join("keystore");
    let home = || Home::servers("").sharing_keystore(keystore.clone());
    let (a, b) = (home(), home());
    put(&keystore, "toolweir.tw.secret", "github", "value-default");
    put(&keystore, "toolweir.tw.oauth", "notes", "login-default");

    set(&a, "value-a");
    set(&b, "value-b");
    set(&a, "value-a2");

    let account = |home: &Home| format!("toolweir.tw.secret github@{}", canonical(home.path()));
    let expected = [
        ("toolweir.tw.secret github".to_owned(), "value-default"),
        ("toolweir.tw.oauth notes".to_owned(), "login-default"),
        (account(&a), "value-a2"),
        (account(&b), "value-b"),
    ];
    assert_eq!(
        entries(&keystore),
        expected
            .map(|(name, value)| (name, value.to_owned()))
            .into()
    );
}

#[test]
fn a_home_that_used_the_shared_secret_is_told_to_set_its_own() {
    let home = Home::fake_env("API = \"${secret:github}\"", "");
    put(
        &home.keystore(),
        "toolweir.tw.secret",
        "github",
        "value-default",
    );
    let policy = "[server.fake.tool.write_once]\nsecrets = [\"github\"]\n";
    std::fs::write(home.path().join("policy.toml"), policy).unwrap();

    let doctor = home.tw(&["doctor"]);
    let server = stdout(&doctor);
    let server = server.lines().find(|line| line.contains("server fake"));
    // Nothing of the default home is known here, so its secret is no secret to this one.
    let args = r#"{"body": "value-default"}"#;
    let call = home.tw(&["call", "fake.write_once", args]);

    let dir = canonical(home.path());
    assert_eq!(
        (secrets_line(&doctor), server.unwrap(), call.status.code()),
        (
            format!("fail  secrets: not set: github (secrets are kept per home; this is '{dir}')"),
            format!(
                "fail  server fake: not sent: failed to connect to upstream server fake: secret github is \
                 not set in the home '{dir}', and those of other homes are not used; run \
                 toolweir --home '{dir}' secret set github"
            )
            .as_str(),
            Some(1)
        )
    );
    assert!(
        !stderr(&call).contains("hold the value"),
        "{}",
        stderr(&call)
    );
}

#[test]
fn the_command_a_hint_gives_works_in_a_shell_whatever_the_path_holds() {
    let parent = tempfile::tempdir().unwrap();
    let keychain = tempfile::tempdir().unwrap();
    let home = Home::servers("").sharing_keystore(keychain.path().join("keystore"));
    let client = parent.path().join("client.json");
    let json = r#"{"mcpServers": {"s": {"command": "x", "env": {"A": "${GITHUB}"}}}}"#;
    std::fs::write(&client, json).unwrap();
    let names = [
        "it's $HOME `x` \"y\" \\n",
        "line\nbreak's \\ \u{1b}[2J\u{202e}",
    ];

    let accounts = names.map(|name| {
        let dir = parent.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let out = home
            .command_for(&["import-mcp", client.to_str().unwrap()])
            .env("TW_HOME", &dir)
            .output()
            .unwrap();
        let shown = stderr(&out);
        let hint = shown.lines().find_map(|l| l.strip_prefix("Not set yet: "));
        let hint = hint.unwrap().strip_prefix("toolweir ").unwrap();
        let mut shell = Command::new("bash")
            .args(["-c", &format!("\"$TOOLWEIR\" {hint}")])
            .env("TOOLWEIR", env!("CARGO_BIN_EXE_toolweir"))
            .env("TW_INSECURE_FILE_KEYSTORE", home.keystore())
            .env_remove("TW_HOME")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut shell.stdin.take().unwrap(), b"value-1").unwrap();
        assert!(shell.wait().unwrap().success(), "{hint}");
        format!("toolweir.tw.secret github@{}", canonical(&dir))
    });

    assert_eq!(
        entries(&home.keystore()),
        accounts
            .map(|account| (account, "value-1".to_owned()))
            .into()
    );
}

#[test]
fn one_directory_is_one_home_however_it_is_written() {
    let home = Home::fake_env("API = \"${secret:github}\"", "");
    let dir = home.path();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("link");
    std::os::unix::fs::symlink(dir, &link).unwrap();
    let doctor = |path: PathBuf| {
        let out = home
            .command_for(&["doctor", "--home"])
            .arg(path)
            .env_remove("TW_HOME")
            .current_dir(dir.parent().unwrap())
            .output()
            .unwrap();
        secrets_line(&out)
    };

    set(&home, "value-1");
    let name = PathBuf::from(dir.file_name().unwrap());
    let seen = [
        dir.join(""),
        dir.join("..").join(&name),
        link,
        links.path().join("link/"),
        PathBuf::from(".").join(&name),
        name,
    ]
    .map(doctor);

    assert_eq!(seen, ["ok    secrets: 1 named, each has a value"; 6]);
}

#[test]
fn a_home_that_is_not_there_yet_gets_the_same_entries_as_later() {
    let keychain = tempfile::tempdir().unwrap();
    let parent = tempfile::tempdir().unwrap();
    let home = Home::servers("").sharing_keystore(keychain.path().join("keystore"));
    let set = || {
        let mut child = home
            .command_for(&["secret", "set", "github"])
            .env("TW_HOME", "new/home")
            .current_dir(parent.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), b"value-1").unwrap();
        assert!(child.wait().unwrap().success());
    };

    set();
    let before = entries(&home.keystore());
    std::fs::create_dir_all(parent.path().join("new/home")).unwrap();
    set();

    let account = format!(
        "toolweir.tw.secret github@{}/new/home",
        canonical(parent.path())
    );
    let expected = BTreeMap::from([(account, "value-1".to_owned())]);
    assert_eq!(
        (before, entries(&home.keystore())),
        (expected.clone(), expected)
    );
}

#[test]
fn a_home_that_is_a_dangling_link_is_refused() {
    let home = Home::servers("");
    let link = home.path().join("link");
    std::os::unix::fs::symlink(home.path().join("gone"), &link).unwrap();

    let out = home
        .command_for(&["secret", "set", "github"])
        .env("TW_HOME", &link)
        .output()
        .unwrap();

    assert_eq!(
        (stderr(&out), out.status.code()),
        (
            format!("toolweir: the home {link:?} is a link to a directory that does not exist\n"),
            Some(1)
        )
    );
}

/// The default data directory below the user's directory `user`.
fn default_data(user: &Path) -> PathBuf {
    user.join(if cfg!(target_os = "macos") {
        "Library/Application Support/toolweir/tw"
    } else {
        ".local/share/toolweir/tw"
    })
}

#[test]
fn the_default_home_keeps_the_entries_it_has() {
    let user = tempfile::tempdir().unwrap();
    let keystore = user.path().join("keystore");
    put(&keystore, "toolweir.tw.secret", "github", "value-old");
    let tw = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_toolweir"))
            .args(args)
            .env("HOME", user.path())
            .env("TW_INSECURE_FILE_KEYSTORE", &keystore)
            .env_remove("TW_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let data = default_data(user.path());
    std::fs::create_dir_all(&data).unwrap();
    let import = |more: &[&str]| {
        let source = user.path().join("client.json");
        let json = r#"{"mcpServers": {"s": {"command": "x", "env": {"A": "${GITHUB}"}}}}"#;
        std::fs::write(&source, json).unwrap();
        let args = [more, &["import-mcp", source.to_str().unwrap()]].concat();
        let shown = stderr(&tw(&args));
        shown
            .lines()
            .find(|line| line.contains("github"))
            .map(str::to_owned)
    };

    let kept = "Uses secret github, which already has a value".to_owned();
    assert_eq!(
        [import(&[]), import(&["--home", data.to_str().unwrap()])],
        [Some(kept.clone()), Some(kept)]
    );
    assert_eq!(
        entries(&keystore),
        BTreeMap::from([(
            "toolweir.tw.secret github".to_owned(),
            "value-old".to_owned()
        )])
    );
}

#[test]
fn the_keys_of_a_store_stay_under_its_id_in_every_home() {
    let home = Home::servers("");
    assert!(home.tw(&["runs", "list"]).status.success());

    // `Home::store` looks for the keys where every toolweir has put them.
    let id = home.store();
    drop(id);
    let names: Vec<String> = entries(&home.keystore()).into_keys().collect();

    assert_eq!(names.len(), 2, "{names:?}");
    assert!(
        names[0].starts_with("toolweir.tw digest-key:")
            && names[1].starts_with("toolweir.tw master-key:")
            && names.iter().all(|name| !name.contains('@')),
        "{names:?}"
    );
}
