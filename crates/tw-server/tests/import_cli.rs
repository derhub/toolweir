//! `toolweir import-mcp`, from the configuration of other MCP clients.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::PathBuf;

use common::*;
use serde_json::json;
use tw_model::SecretName;
use tw_secrets::{FileKeyStore, Resolved, SecretsFile, Vault};

const EMPTY: &str = "# kept as it is\n";

const CLAUDE: &str = r#"{"mcpServers": {
    "GitHub-Server": {
        "command": "npx",
        "args": ["-y", "server-github", "--api-key", "literal-flag-1", "--header=Authorization: Bearer literal-arg-2"],
        "env": {"GITHUB_TOKEN": "ghp_literal123", "LOG_LEVEL": "debug", "PORT": 8080, "SHARED": "${TEAM_ID}"}
    },
    "remote": {
        "type": "http",
        "url": "https://mcp.example/v1?api_key=literal%2Bquery&mode=full",
        "headers": {"Authorization": "Bearer literal-header", "X-Team": "${TEAM_ID}"}
    },
    "toolweir": {"command": "toolweir", "args": ["mcp"]}
}}"#;

const CLAUDE_SERVERS: &str = r#"[servers.github_server]
transport = "stdio"
command = "npx"
args = [
    "-y",
    "server-github",
    "--api-key",
    "${secret:github_server_api_key}",
    "--header=Authorization: Bearer ${secret:github_server_authorization}",
]

[servers.github_server.env]
GITHUB_TOKEN = "${secret:github_server_github_token}"
LOG_LEVEL = "debug"
PORT = "8080"
SHARED = "${secret:team_id}"

[servers.remote]
transport = "http"
url = "https://mcp.example/v1?api_key=${secret:remote_api_key}&mode=full"

[servers.remote.headers]
Authorization = "Bearer ${secret:remote_authorization}"
X-Team = "${secret:team_id}"
"#;

fn source(home: &Home, json: &str) -> PathBuf {
    let path = home.path().join("client.json");
    std::fs::write(&path, json).unwrap();
    path
}

fn import(home: &Home, json: &str, more: &[&str]) -> std::process::Output {
    let path = source(home, json);
    home.tw(&[&["import-mcp", path.to_str().unwrap()], more].concat())
}

fn servers(home: &Home) -> String {
    std::fs::read_to_string(home.path().join("servers.toml")).unwrap()
}

fn vault(home: &Home) -> Vault {
    let dir = home.path().canonicalize().unwrap();
    Vault::new(
        Box::new(FileKeyStore::new(home.keystore())),
        home.path().join("keys.lock"),
        SecretsFile::default(),
    )
    .in_home(Some(dir.to_str().unwrap().to_owned()))
}

fn secret(home: &Home, name: &str) -> Option<String> {
    match vault(home).resolve(&SecretName::parse(name).unwrap()) {
        Ok(Resolved::Value(value)) => Some(value.expose().to_owned()),
        _ => None,
    }
}

#[test]
fn a_preview_writes_nothing_and_shows_no_value() {
    let home = Home::servers(EMPTY);

    let out = import(&home, CLAUDE, &[]);

    assert_eq!(
        (stdout(&out), stderr(&out), out.status.code()),
        (
            CLAUDE_SERVERS.to_owned(),
            format!(
                "Skipped toolweir: it is toolweir itself\n\
             Stays plain text in github_server: args \"-y\", \"server-github\", \"--api-key\"; env LOG_LEVEL, PORT\n\
             Stays plain text in remote: query mode\n\
             Would store secret github_server_api_key\n\
             Would store secret github_server_authorization\n\
             Would store secret github_server_github_token\n\
             Would store secret remote_api_key\n\
             Would store secret remote_authorization\n\
             Not set yet: {} secret set team_id\n\
             Nothing is written yet. Look for credentials left in the text above, then run it again with --apply.\n",
                home.toolweir()
            ),
            Some(0)
        )
    );
    assert_eq!(servers(&home), EMPTY);
    assert_eq!(secret(&home, "remote_api_key"), None);
}

#[test]
fn apply_stores_the_values_and_appends_the_servers_once() {
    let home = Home::servers(EMPTY);

    let first = import(&home, CLAUDE, &["--apply"]);
    let written = servers(&home);
    let again = import(&home, CLAUDE, &["--apply"]);

    assert_eq!(written, format!("{EMPTY}\n{CLAUDE_SERVERS}"));
    assert!(
        stderr(&first).ends_with(
            "Look for credentials left in the servers added to servers.toml.\n\
             The imported file still holds the values of the stored secrets.\n"
        ),
        "{}",
        stderr(&first)
    );
    assert_eq!(
        stderr(&again).lines().last(),
        Some("Skipped toolweir: it is toolweir itself"),
        "nothing was added"
    );
    let names = [
        "github_server_api_key",
        "github_server_authorization",
        "github_server_github_token",
        "remote_api_key",
        "remote_authorization",
        "team_id",
    ];
    assert_eq!(
        names.map(|name| secret(&home, name)),
        [
            Some("literal-flag-1".to_owned()),
            Some("literal-arg-2".to_owned()),
            Some("ghp_literal123".to_owned()),
            Some("literal+query".to_owned()),
            Some("literal-header".to_owned()),
            None
        ]
    );
    assert_eq!(
        stdout(&first),
        "added github_server\nadded remote\n",
        "{}",
        stderr(&first)
    );
    assert_eq!(
        (stdout(&again), servers(&home)),
        (String::new(), written),
        "{}",
        stderr(&again)
    );
}

#[test]
fn an_opencode_file_is_read_too() {
    let home = Home::servers("");
    let json = r#"{"mcp": {
        "notes": {"type": "local", "command": ["bun", "x", "notes"], "environment": {"KEY": "{env:NOTES_KEY}"}, "enabled": true},
        "wiki": {"type": "remote", "url": "https://wiki.example/mcp", "enabled": false}
    }}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        (servers(&home), stderr(&out)),
        (
            "[servers.notes]\ntransport = \"stdio\"\ncommand = \"bun\"\nargs = [\n    \"x\",\n    \"notes\",\n]\n\n\
             [servers.notes.env]\nKEY = \"${secret:notes_key}\"\n"
                .to_owned(),
            format!("Skipped wiki: it is disabled\n\
             Stays plain text in notes: args \"x\", \"notes\"\n\
             Not set yet: {} secret set notes_key\n\
             Look for credentials left in the servers added to servers.toml.\n", home.toolweir())
        )
    );
}

#[test]
fn an_entry_that_cannot_be_carried_over_whole_is_skipped() {
    let home = Home::servers("[servers.mine]\ntransport = \"stdio\"\ncommand = \"x\"\n");
    let json = r#"{"mcpServers": {
        "a.b": {"command": "x"},
        "a-b": {"command": "x"},
        "dir": {"command": "x", "cwd": "/srv"},
        "fallback": {"command": "x", "args": ["${A:-s3cret-default}"]},
        "mine": {"command": "y"},
        "mixed": {"command": "x", "env": {"DB": "postgres://u:s3cret@${HOST}/db"}},
        "nothing": {},
        "path": {"url": "https://u:s3cret@mcp.example/mcp"},
        "plain": {"url": "http://mcp.example/mcp"},
        "short": {"command": "x", "env": {"API_KEY": "abc"}},
        "sse": {"type": "sse", "url": "https://mcp.example/sse"},
        "timed": {"command": "x", "timeout": 5}
    }}"#;

    let out = import(&home, json, &[]);

    assert_eq!(
        (stdout(&out), stderr(&out)),
        (
            "[servers.a_b]\ntransport = \"stdio\"\ncommand = \"x\"\n\n\
             [servers.timed]\ntransport = \"stdio\"\ncommand = \"x\"\n"
                .to_owned(),
            "Skipped a.b: another server took the name a_b\n\
             Skipped dir: toolweir has nothing for its cwd\n\
             Skipped fallback: an argument uses ${...} in a way that cannot be carried over\n\
             Skipped mine: servers.toml already has mine\n\
             Skipped mixed: DB holds both a credential and a variable\n\
             Skipped nothing: it has no command and no url\n\
             Skipped path: its url has a credential or a variable outside of the query\n\
             Skipped plain: `url` must be https, or http to a loopback host\n\
             Skipped short: API_KEY is too short to be kept as a secret\n\
             Skipped sse: the sse transport is not supported\n\
             Left out of timed: timeout\n\
             Nothing is written yet. Look for credentials left in the text above, then run it again with --apply.\n"
                .to_owned()
        )
    );
}

#[test]
fn a_secret_with_another_value_is_not_overwritten() {
    let home = Home::servers(EMPTY);
    let name = SecretName::parse("one_api_key").unwrap();
    vault(&home).set_secret(&name, "the users own").unwrap();
    let json = r#"{"mcpServers": {"one": {"command": "x", "env": {"API_KEY": "literal-1"}}}}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        (stderr(&out), servers(&home), secret(&home, "one_api_key")),
        (
            "Skipped one: secret one_api_key already has another value\n".to_owned(),
            EMPTY.to_owned(),
            Some("the users own".to_owned())
        )
    );
}

#[test]
fn a_file_that_cannot_be_appended_to_is_left_alone() {
    let text = "servers = { mine = { transport = \"stdio\", command = \"x\" } }\n";
    let home = Home::servers(text);
    let json = r#"{"mcpServers": {"one": {"command": "x", "env": {"API_KEY": "literal-1"}}}}"#;

    let out = import(&home, json, &["--apply"]);
    let other = import(&home, "{\"servers\": {}}", &[]);

    assert_eq!(
        (
            stderr(&out),
            out.status.code(),
            servers(&home),
            secret(&home, "one_api_key")
        ),
        (
            "toolweir: servers.toml cannot be appended to; write its servers as [servers.<name>] tables first\n"
                .to_owned(),
            Some(1),
            text.to_owned(),
            None
        )
    );
    assert_eq!(
        stderr(&other),
        "toolweir: the file has neither an \"mcpServers\" nor an \"mcp\" object\n"
    );
}

#[test]
fn headers_without_a_space_and_short_password_names_are_not_written() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {"one": {
        "command": "npx",
        "args": ["mcp-remote", "--header", "Authorization:Bearer opaque-1", "-H", "X-Api-Key:opaque-2"],
        "env": {"AZURE_PAT": "opaque-3", "MYSQL_PWD": "opaque-4"}
    }}}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        servers(&home),
        r#"[servers.one]
transport = "stdio"
command = "npx"
args = [
    "mcp-remote",
    "--header",
    "Authorization:Bearer ${secret:one_authorization}",
    "-H",
    "X-Api-Key:${secret:one_x_api_key}",
]

[servers.one.env]
AZURE_PAT = "${secret:one_azure_pat}"
MYSQL_PWD = "${secret:one_mysql_pwd}"
"#,
        "{}",
        stderr(&out)
    );
    let names = [
        "one_authorization",
        "one_x_api_key",
        "one_azure_pat",
        "one_mysql_pwd",
    ];
    assert_eq!(
        names.map(|name| secret(&home, name)),
        ["opaque-1", "opaque-2", "opaque-3", "opaque-4"].map(|value| Some(value.to_owned()))
    );
}

#[test]
fn a_header_in_an_argument_is_stored_by_the_rules_for_headers() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {"one": {
        "command": "npx",
        "args": [
            "mcp-remote",
            "--header", "X-Invite-Code: opaqueone",
            "--header=X-Access-Code: opaquetwo",
            "-H", "X-Seed:opaquethree",
            "-HX-Pin: 482913",
            "--header", "X-Team: correct horse battery staple",
            "--header=X-Account: 12345678901234567890",
            "-H", "X-Trace: Bearer h7k2opaque"
        ]
    }}}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        servers(&home),
        r#"[servers.one]
transport = "stdio"
command = "npx"
args = [
    "mcp-remote",
    "--header",
    "X-Invite-Code: ${secret:one_x_invite_code}",
    "--header=X-Access-Code: ${secret:one_x_access_code}",
    "-H",
    "X-Seed:${secret:one_x_seed}",
    "-HX-Pin: ${secret:one_x_pin}",
    "--header",
    "X-Team: ${secret:one_x_team}",
    "--header=X-Account: ${secret:one_x_account}",
    "-H",
    "X-Trace: Bearer ${secret:one_x_trace}",
]
"#,
        "{}",
        stderr(&out)
    );
    let names = [
        "one_x_invite_code",
        "one_x_access_code",
        "one_x_seed",
        "one_x_pin",
        "one_x_team",
        "one_x_account",
        "one_x_trace",
    ];
    let values = [
        "opaqueone",
        "opaquetwo",
        "opaquethree",
        "482913",
        "correct horse battery staple",
        "12345678901234567890",
        "h7k2opaque",
    ];
    assert_eq!(
        names.map(|name| secret(&home, name)),
        values.map(|value| Some(value.to_owned()))
    );
}

#[test]
fn an_ordinary_header_stays_text_in_an_argument_too() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {
        "local": {
            "command": "npx",
            "args": [
                "--header", "X-Mode: full",
                "--header=X-MCP-Toolsets: issues,pull_requests",
                "-H", "X-Country-Code: Denmark",
                "-HX-Org: 12345",
                "--header=X-Token-Expires-In: 3600",
                "-H", "X-MCP-Readonly: true",
                "--invite-code", "opaque", "INVITE_CODE=opaque", "X-Invite-Code: opaque"
            ]
        },
        "remote": {
            "url": "https://mcp.example/v1",
            "headers": {"X-Country-Code": "Denmark", "X-MCP-Readonly": "true", "X-MCP-Toolsets": "issues,pull_requests", "X-Mode": "full", "X-Org": "12345", "X-Token-Expires-In": "3600"}
        }
    }}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        servers(&home),
        r#"[servers.local]
transport = "stdio"
command = "npx"
args = [
    "--header",
    "X-Mode: full",
    "--header=X-MCP-Toolsets: issues,pull_requests",
    "-H",
    "X-Country-Code: Denmark",
    "-HX-Org: 12345",
    "--header=X-Token-Expires-In: 3600",
    "-H",
    "X-MCP-Readonly: true",
    "--invite-code",
    "opaque",
    "INVITE_CODE=opaque",
    "X-Invite-Code: opaque",
]

[servers.remote]
transport = "http"
url = "https://mcp.example/v1"

[servers.remote.headers]
X-Country-Code = "Denmark"
X-MCP-Readonly = "true"
X-MCP-Toolsets = "issues,pull_requests"
X-Mode = "full"
X-Org = "12345"
X-Token-Expires-In = "3600"
"#,
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_script_with_true_and_false_runs_after_an_import() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {
        "local": {"command": "x", "env": {"TOKENIZERS_PARALLELISM": "false"}},
        "remote": {"url": "https://mcp.example/v1", "headers": {"X-MCP-Readonly": "true"}}
    }}"#;

    let out = import(&home, json, &["--apply"]);
    let answer = home
        .mcp(&[], &[])
        .initialize()
        .execute("return [true, false];");

    assert_eq!(stdout(&out), "added local\nadded remote\n");
    assert_eq!(answer["result"], json!([true, false]), "{answer}");
}

#[test]
fn ordinary_words_and_numbers_are_not_stored_and_scripts_with_them_run() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {
        "local": {
            "command": "x",
            "args": ["--max-tokens", "512", "--auth=Bearer false", "--token", "true", "--password", "87654321"],
            "env": {"API_KEY": "opaque-1", "API_TOKEN": "none", "AUTH_ENABLED": 1, "MAX_TOKENS": 800, "TOKENIZERS_PARALLELISM": false}
        },
        "remote": {
            "url": "https://mcp.example/v1?max_tokens=4096&token=false",
            "headers": {"X-Api-Key": "opaque-2", "X-MCP-Readonly": "true", "X-Org": "12345", "X-Mode": "Bearer true"}
        }
    }}"#;

    let out = import(&home, json, &["--apply"]);
    let answer = home
        .mcp(&[], &[])
        .initialize()
        .execute("return [true, false, 512, 4096, 12345];");

    // The query and header values stay plain text, and are redacted like any other.
    assert_eq!(
        answer["result"],
        json!([true, false, 512, "[REDACTED]", "[REDACTED]"]),
        "{answer}"
    );
    assert_eq!(
        servers(&home),
        r#"[servers.local]
transport = "stdio"
command = "x"
args = [
    "--max-tokens",
    "512",
    "--auth=Bearer false",
    "--token",
    "true",
    "--password",
    "${secret:local_password}",
]

[servers.local.env]
API_KEY = "${secret:local_api_key}"
API_TOKEN = "none"
AUTH_ENABLED = "1"
MAX_TOKENS = "800"
TOKENIZERS_PARALLELISM = "false"

[servers.remote]
transport = "http"
url = "https://mcp.example/v1?max_tokens=4096&token=false"

[servers.remote.headers]
X-Api-Key = "${secret:remote_x_api_key}"
X-MCP-Readonly = "true"
X-Mode = "Bearer true"
X-Org = "12345"
"#,
        "{}",
        stderr(&out)
    );
    assert_eq!(
        stderr(&out),
        "Stays plain text in local: args \"--max-tokens\", \"512\", \"--auth=Bearer false\", \"--token\", \"true\", \"--password\"; env API_TOKEN, AUTH_ENABLED, MAX_TOKENS, TOKENIZERS_PARALLELISM\n\
         Stays plain text in remote: headers X-MCP-Readonly, X-Mode, X-Org; query max_tokens, token\n\
         Stored secret local_api_key\n\
         Stored secret local_password\n\
         Stored secret remote_x_api_key\n\
         Look for credentials left in the servers added to servers.toml.\n\
         The imported file still holds the values of the stored secrets.\n"
    );
}

#[test]
fn a_capitalised_scheme_is_kept_and_headers_toolweir_sets_are_left_out() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {
        "one": {
            "url": "https://one.example/mcp",
            "headers": {"Accept": "application/json", "Authorization": "Token opaque-1", "content-type": "${KIND}"}
        },
        "two": {"url": "https://two.example/mcp", "headers": {"Authorization": "Token ${TWO_KEY}"}}
    }}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        (
            servers(&home),
            stderr(&out),
            secret(&home, "one_authorization")
        ),
        (
            "[servers.one]\ntransport = \"http\"\nurl = \"https://one.example/mcp\"\n\n\
             [servers.one.headers]\nAuthorization = \"Token ${secret:one_authorization}\"\n\n\
             [servers.two]\ntransport = \"http\"\nurl = \"https://two.example/mcp\"\n\n\
             [servers.two.headers]\nAuthorization = \"Token ${secret:two_key}\"\n"
                .to_owned(),
            format!(
                "Left out of one: header Accept, header content-type\n\
             Stored secret one_authorization\n\
             Not set yet: {} secret set two_key\n\
             Look for credentials left in the servers added to servers.toml.\n\
             The imported file still holds the values of the stored secrets.\n",
                home.toolweir()
            ),
            Some("opaque-1".to_owned())
        )
    );
}

#[test]
fn settings_named_after_credentials_and_plain_headers_stay_text() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {
        "local": {
            "command": "x",
            "env": {"API_KEY": "opaque-1", "KEY_VERSION": 2024, "MAX_TOKEN": "4096", "SSH_KEY_BITS": "4096", "TOKEN_EXPIRES_IN": "3600", "USE_API_KEY": "1"}
        },
        "remote": {
            "url": "https://mcp.example/v1",
            "headers": {"Authorization": "opaque-2", "X-Log": "info", "X-MCP-Toolsets": "issues", "X-Mode": "full", "X-Org": "Bearer ${ORG}", "X-Trace": "h7k2opaque"}
        }
    }}"#;

    let preview = import(&home, json, &[]);
    let applied = import(&home, json, &["--apply"]);
    let answer = home
        .mcp(&[], &[])
        .initialize()
        .execute("const issues = { mode: 'full', log: 'info' }; return 3600 + 4096;");

    assert_eq!(answer["result"], json!(7696), "{answer}");
    assert_eq!(
        stderr(&applied),
        format!(
            "Stays plain text in local: env KEY_VERSION, MAX_TOKEN, SSH_KEY_BITS, TOKEN_EXPIRES_IN, USE_API_KEY\n\
             Stays plain text in remote: headers X-Log, X-MCP-Toolsets, X-Mode\n\
             Stored secret local_api_key\n\
             Stored secret remote_authorization\n\
             Stored secret remote_x_trace\n\
             Not set yet: {} secret set org\n\
             Look for credentials left in the servers added to servers.toml.\n\
             The imported file still holds the values of the stored secrets.\n",
            home.toolweir()
        )
    );
    assert_eq!(
        (stderr(&preview), servers(&home)),
        (
            format!(
                "Stays plain text in local: env KEY_VERSION, MAX_TOKEN, SSH_KEY_BITS, TOKEN_EXPIRES_IN, USE_API_KEY\n\
             Stays plain text in remote: headers X-Log, X-MCP-Toolsets, X-Mode\n\
             Would store secret local_api_key\n\
             Would store secret remote_authorization\n\
             Would store secret remote_x_trace\n\
             Not set yet: {} secret set org\n\
             Nothing is written yet. Look for credentials left in the text above, then run it again with --apply.\n",
                home.toolweir()
            ),
            r#"[servers.local]
transport = "stdio"
command = "x"

[servers.local.env]
API_KEY = "${secret:local_api_key}"
KEY_VERSION = "2024"
MAX_TOKEN = "4096"
SSH_KEY_BITS = "4096"
TOKEN_EXPIRES_IN = "3600"
USE_API_KEY = "1"

[servers.remote]
transport = "http"
url = "https://mcp.example/v1"

[servers.remote.headers]
Authorization = "${secret:remote_authorization}"
X-Log = "info"
X-MCP-Toolsets = "issues"
X-Mode = "full"
X-Org = "Bearer ${secret:org}"
X-Trace = "${secret:remote_x_trace}"
"#
            .to_owned()
        ),
        "{}",
        stderr(&applied)
    );
}

#[test]
fn a_numeric_credential_in_a_header_is_not_written() {
    let home = Home::servers("");
    let json = r#"{"mcpServers": {"one": {
        "url": "https://one.example/mcp?session=482914",
        "headers": {"X-Account": "12345678901234567890", "X-Org": "12345", "X-Pin": "482913", "X-Token-Expires-In": "3600"}
    }}}"#;

    let out = import(&home, json, &["--apply"]);

    assert_eq!(
        servers(&home),
        r#"[servers.one]
transport = "http"
url = "https://one.example/mcp?session=${secret:one_session}"

[servers.one.headers]
X-Account = "${secret:one_x_account}"
X-Org = "12345"
X-Pin = "${secret:one_x_pin}"
X-Token-Expires-In = "3600"
"#,
        "{}",
        stderr(&out)
    );
    assert_eq!(
        ["one_session", "one_x_account", "one_x_pin"].map(|name| secret(&home, name)),
        ["482914", "12345678901234567890", "482913"].map(|value| Some(value.to_owned()))
    );
}
