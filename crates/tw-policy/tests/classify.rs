#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::json;
use std::collections::BTreeSet;

use tw_model::{
    Class, Decision, PromptName, ResourceUri, SchemaHash, SecretName, ServerName, Target, ToolName,
};
use tw_policy::{Annotations, Classification, Policy, classify, disallowed_secret};

fn target(tool: &str) -> Target {
    Target::Tool {
        server: ServerName::parse("github").unwrap(),
        tool: ToolName::parse(tool).unwrap(),
    }
}

fn schema_x() -> SchemaHash {
    SchemaHash::of_tool(Some("List issues"), &json!({"type": "object"}))
}

fn schema_y() -> SchemaHash {
    SchemaHash::of_tool(
        Some("List issues, now with labels"),
        &json!({"type": "object"}),
    )
}

fn policy_pinned_to_x(class: &str, decision: &str) -> Policy {
    Policy::parse(&format!(
        "[server.github.tool.list_issues]\nclass = \"{class}\"\ndecision = \"{decision}\"\nschema = \"{}\"\n",
        schema_x()
    ))
    .unwrap()
}

const WRITE_APPROVE: Classification = Classification {
    class: Class::Write,
    decision: Decision::Approve,
};

#[test]
fn unannotated_tool_is_write() {
    let policy = Policy::parse("").unwrap();
    let claims_read_only = Annotations {
        read_only_hint: Some(true),
        destructive_hint: None,
    };

    let got = classify(
        &policy,
        &target("list_issues"),
        &schema_x(),
        &claims_read_only,
    );

    assert_eq!(got, WRITE_APPROVE);
}

#[test]
fn schema_change_resets_class() {
    let policy = policy_pinned_to_x("read", "allow");

    let got = classify(
        &policy,
        &target("list_issues"),
        &schema_y(),
        &Annotations::default(),
    );

    assert_eq!(got, WRITE_APPROVE);
}

#[test]
fn matching_pin_applies_entry() {
    let policy = policy_pinned_to_x("read", "allow");

    let got = classify(
        &policy,
        &target("list_issues"),
        &schema_x(),
        &Annotations::default(),
    );

    assert_eq!(
        got,
        Classification {
            class: Class::Read,
            decision: Decision::Allow
        }
    );
}

#[test]
fn destructive_hint_raises_allow_to_approve() {
    let policy = policy_pinned_to_x("write", "allow");
    let destructive = Annotations {
        read_only_hint: None,
        destructive_hint: Some(true),
    };

    let got = classify(&policy, &target("list_issues"), &schema_x(), &destructive);

    assert_eq!(got, WRITE_APPROVE);
}

#[test]
fn deny_survives_schema_change() {
    let policy = policy_pinned_to_x("read", "deny");

    let got = classify(
        &policy,
        &target("list_issues"),
        &schema_y(),
        &Annotations::default(),
    );

    assert_eq!(
        got,
        Classification {
            class: Class::Write,
            decision: Decision::Deny
        }
    );
}

#[test]
fn unpinned_entry_is_unclassified() {
    let policy =
        Policy::parse("[server.github.tool.list_issues]\nclass = \"read\"\ndecision = \"allow\"\n")
            .unwrap();

    let got = classify(
        &policy,
        &target("list_issues"),
        &schema_x(),
        &Annotations::default(),
    );

    assert_eq!(got, WRITE_APPROVE);
}

#[test]
fn contract_example_parses_with_unused_fields() {
    let text = format!(
        r#"
[server.github.tool.create_issue]
class        = "write"
decision     = "approve"
schema       = "{}"
secrets      = ["github"]
upstream_key = {{ arg = "/idempotency_key", window_hours = 24 }}
compensate   = {{ tool = "close_issue", args = {{ repo = "$args/repo", number = "$result/number" }} }}
probe        = {{ tool = "search_issues", args = {{ q = "$upstream_key" }}, done_if = "$result/items/0" }}
dry_run      = {{ result = {{ number = 0 }} }}
"#,
        schema_x()
    );

    let policy = Policy::parse(&text).unwrap();
    let entry = policy.entry(&target("create_issue")).unwrap();

    assert_eq!(
        (
            entry.secrets.clone(),
            entry
                .upstream_key
                .as_ref()
                .map(|slot| (slot.arg.as_str(), slot.window_hours)),
            entry.compensate.as_ref().map(|c| c.tool.as_str()),
            entry.probe.as_ref().map(|p| p.done_if.as_str()),
            entry.dry_run.is_some(),
        ),
        (
            vec![SecretName::parse("github").unwrap()],
            Some(("/idempotency_key", 24)),
            Some("close_issue"),
            Some("$result/items/0"),
            true,
        )
    );
}

#[test]
fn unknown_policy_key_is_refused() {
    let err = Policy::parse("[server.github.tool.list_issues]\nclas = \"read\"\n").unwrap_err();

    assert!(
        err.to_string().contains("unknown field `clas`"),
        "got {err}"
    );
}

fn names(raw: &[&str]) -> BTreeSet<SecretName> {
    raw.iter().map(|n| SecretName::parse(n).unwrap()).collect()
}

fn policy_allowing_github_on_x() -> Policy {
    Policy::parse(&format!(
        "[server.github.tool.list_issues]\nschema = \"{}\"\nsecrets = [\"github\"]\n",
        schema_x()
    ))
    .unwrap()
}

#[test]
fn allowlisted_secret_on_pinned_schema_is_allowed() {
    let wanted = names(&["github"]);

    let got = disallowed_secret(
        &policy_allowing_github_on_x(),
        &target("list_issues"),
        &schema_x(),
        &wanted,
    );

    assert_eq!(got, None);
}

#[test]
fn secret_not_in_allowlist_is_disallowed() {
    let wanted = names(&["github", "npm"]);

    let got = disallowed_secret(
        &policy_allowing_github_on_x(),
        &target("list_issues"),
        &schema_x(),
        &wanted,
    );

    assert_eq!(got, Some(&SecretName::parse("npm").unwrap()));
}

#[test]
fn allowlisted_secret_on_changed_schema_is_disallowed() {
    let wanted = names(&["github"]);

    let got = disallowed_secret(
        &policy_allowing_github_on_x(),
        &target("list_issues"),
        &schema_y(),
        &wanted,
    );

    assert_eq!(got, Some(&SecretName::parse("github").unwrap()));
}

#[test]
fn invalid_secret_name_in_policy_is_refused() {
    let err =
        Policy::parse("[server.github.tool.list_issues]\nsecrets = [\"Bad Name\"]\n").unwrap_err();

    assert!(
        err.to_string()
            .contains(r#"secret name "Bad Name" must match"#),
        "got {err}"
    );
}

#[test]
fn retrieval_is_read_and_allowed_unless_the_server_says_otherwise() {
    let policy = Policy::parse("[server.github]\nread = \"approve\"\nprompt = \"deny\"\n").unwrap();
    let of = |server: &str| {
        let server = ServerName::parse(server).unwrap();
        [
            Target::Resource {
                server: server.clone(),
                uri: ResourceUri::parse("file:///notes").unwrap(),
            },
            Target::Prompt {
                server,
                prompt: PromptName::parse("greet").unwrap(),
            },
        ]
        .map(|target| {
            let got = classify(
                &policy,
                &target,
                &SchemaHash::UNLISTED,
                &Annotations::default(),
            );
            (got.class, got.decision)
        })
    };

    assert_eq!(
        [of("github"), of("jira")],
        [
            [
                (Class::Read, Decision::Approve),
                (Class::Read, Decision::Deny)
            ],
            [
                (Class::Read, Decision::Allow),
                (Class::Read, Decision::Allow)
            ],
        ]
    );
}

#[test]
fn reference_inside_other_text_is_refused() {
    let parse = |table: &str| {
        Policy::parse(&format!("[server.github.tool.create_issue]\n{table}\n"))
            .map_err(|err| err.to_string())
    };
    let probe = |args: &str| {
        format!("{KEY_SLOT}\nprobe = {{ tool = \"t\", args = {args}, done_if = \"$result/x\" }}")
    };

    for (args, refused) in [
        (r#"{ q = "title:$args/title" }"#, "title:$args/title"),
        (r#"{ q = "$args/a $args/b" }"#, "$args/a $args/b"),
        (r#"{ q = "key=$upstream_key" }"#, "key=$upstream_key"),
        (r#"{ q = [{ r = "n $result/n" }] }"#, "n $result/n"),
        (r#"{ q = "$args" }"#, "$args"),
        (r#"{ "$args/title" = 1 }"#, "$args/title"),
    ] {
        let compensate = format!("compensate = {{ tool = \"t\", args = {args} }}");
        for table in [probe(args), compensate] {
            let err = parse(&table).unwrap_err();
            let expected = format!("args text {refused:?} would be sent as written");
            assert!(err.contains(&expected), "{table}: {err}");
        }
    }
    for args in [
        r#"{ q = "$args/first name", k = ["$upstream_key"], n = "$result/n" }"#,
        r#"{ q = "costs $5, $argsort", k = "$upstream_key" }"#,
    ] {
        assert!(parse(&probe(args)).is_ok(), "{args}");
    }
}

#[test]
fn reference_that_would_name_a_secret_is_refused() {
    let parse = |args: &str| {
        Policy::parse(&format!(
            "[server.github.tool.create_issue]\ncompensate = {{ tool = \"t\", args = {args} }}\n"
        ))
        .map(|_| ())
        .map_err(|err| err.to_string())
    };

    for (args, refused) in [
        (r#"{ t = { "$secret" = "$result/id" } }"#, "$result/id"),
        (r#"{ t = [{ "$secret" = "$args/id" }] }"#, "$args/id"),
        (r#"{ "$secret" = "$upstream_key" }"#, "$upstream_key"),
        (r#"{ t = { "$secret" = ["$args/id"] } }"#, "$args/id"),
    ] {
        let err = parse(args).unwrap_err();
        let expected = format!("args text {refused:?} would name a secret");
        assert!(err.contains(&expected), "{args}: {err}");
    }
    assert_eq!(parse(r#"{ t = { "$secret" = "github" } }"#), Ok(()));
}

const KEY_SLOT: &str = r#"upstream_key = { arg = "/key", window_hours = 24 }"#;

#[test]
fn probe_that_cannot_ask_for_the_upstream_key_is_refused() {
    let parse = |slot: &str, args: &str| {
        let probe = format!("probe = {{ tool = \"t\", args = {args}, done_if = \"$result/x\" }}");
        Policy::parse(&format!(
            "[server.github.tool.create_issue]\n{slot}\n{probe}\n"
        ))
        .map(|_| ())
        .map_err(|err| err.to_string())
    };
    let no_slot = "invalid policy file: probe of github.create_issue needs an upstream_key entry: \
                   only the key tells this write from an equal one";
    let not_asked = "invalid policy file: probe of github.create_issue must pass \"$upstream_key\" \
                     in its args: only the key tells this write from an equal one";

    assert_eq!(
        [
            parse("", r#"{ q = "$upstream_key" }"#),
            parse(KEY_SLOT, r#"{ q = "$args/title" }"#),
            parse(KEY_SLOT, "{}"),
            parse(KEY_SLOT, r#"{ q = [{ is = "$upstream_key" }] }"#),
        ],
        [
            Err(no_slot.to_owned()),
            Err(not_asked.to_owned()),
            Err(not_asked.to_owned()),
            Ok(()),
        ]
    );
}

fn file(root: &str) -> Target {
    Target::Fs {
        root: tw_model::RootName::parse(root).unwrap(),
        path: tw_model::FilePath::parse("a.txt").unwrap(),
    }
}

#[test]
fn file_writes_ask_unless_policy_allows_and_need_a_granted_root() {
    let policy = Policy::parse(
        "[fs.root.work]\npath = \"/srv/work\"\n[fs.root.out]\npath = \"/srv/out\"\nwrite = \"allow\"\n",
    )
    .unwrap();

    let decided = ["work", "out", "other"].map(|root| {
        let call = classify(
            &policy,
            &file(root),
            &SchemaHash::UNLISTED,
            &Annotations::default(),
        );
        (call.class, call.decision)
    });

    assert_eq!(
        decided,
        [
            (Class::Write, Decision::Approve),
            (Class::Write, Decision::Allow),
            (Class::Write, Decision::Deny),
        ]
    );
}

#[test]
fn a_relative_fs_root_is_refused() {
    let err = Policy::parse("[fs.root.work]\npath = \"~/work\"\n").unwrap_err();

    assert!(
        err.to_string()
            .contains("fs root path \"~/work\" must be absolute; ~ and variables are not expanded"),
        "{err}"
    );
}

#[test]
fn a_tool_named_with_a_server_is_refused_with_the_name_to_write() {
    let refusal = |more: &str| {
        let create = format!("[server.tracker.tool.create_issue]\n{more}\n");
        let mail = "[server.mail.tool.send]\nclass = \"write\"\n";
        Policy::parse(&format!("{create}{mail}")).map_err(|err| err.to_string())
    };
    let compensate = |tool: &str| format!("compensate = {{ tool = \"{tool}\" }}");
    let probe = |tool: &str| {
        format!(
            "{KEY_SLOT}\nprobe = {{ tool = \"{tool}\", args = {{ q = \"$upstream_key\" }}, done_if = \"$result/x\" }}"
        )
    };

    assert_eq!(
        [
            refusal(&compensate("tracker.close_issue")),
            refusal(&probe("tracker.find_issue")),
            refusal(&compensate("mail.delete")),
        ],
        [
            "compensate.tool \"tracker.close_issue\" of tracker.create_issue must be written without the server name, as \"close_issue\"",
            "probe.tool \"tracker.find_issue\" of tracker.create_issue must be written without the server name, as \"find_issue\"",
            "compensate.tool \"mail.delete\" of tracker.create_issue must be a tool of tracker, not of mail",
        ]
        .map(|why| Err(format!("invalid policy file: {why}")))
    );
    // A dot alone is no server name.
    for fine in ["close_issue", "issues.close", "trackers.close"] {
        assert!(refusal(&compensate(fine)).is_ok(), "{fine}");
        assert!(refusal(&probe(fine)).is_ok(), "{fine}");
    }
}

#[test]
fn a_tool_whose_own_name_starts_with_a_server_name_can_be_used() {
    let own = |tool: &str, more: &str| {
        format!(
            "[server.tracker.tool.\"{tool}\"]\ncompensate = {{ tool = \"tracker.close\" }}\n{more}"
        )
    };

    let prefixed = Policy::parse(&own("tracker.create", ""));
    let declared = Policy::parse(&own("create", "[server.tracker.tool.\"tracker.close\"]\n"));

    assert!(prefixed.is_ok(), "{prefixed:?}");
    assert!(declared.is_ok(), "{declared:?}");
}

#[test]
fn ask_every_time_raises_allow_and_nothing_else_while_the_schema_matches() {
    let decided = |ask: &str, decision: &str, schema: &SchemaHash| {
        let policy = Policy::parse(&format!(
            "[server.github.tool.list_issues]\nclass = \"write\"\ndecision = \"{decision}\"\nask = \"{ask}\"\nschema = \"{}\"\n",
            schema_x()
        ))
        .unwrap();
        classify(
            &policy,
            &target("list_issues"),
            schema,
            &Annotations::default(),
        )
        .decision
    };

    assert_eq!(
        [
            decided("every_time", "allow", &schema_x()),
            decided("every_time", "approve", &schema_x()),
            decided("every_time", "deny", &schema_x()),
            decided("once", "allow", &schema_x()),
            decided("once", "approve", &schema_x()),
            decided("once", "allow", &schema_y()),
        ],
        [
            Decision::Approve,
            Decision::Approve,
            Decision::Deny,
            Decision::Allow,
            Decision::Approve,
            Decision::Approve,
        ]
    );
}
