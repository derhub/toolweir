#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::json;
use tw_model::{SchemaHash, ScriptHash, ScriptName, ServerName, Target, ToolName};
use tw_policy::{Annotations, Ask, Grant, Manifest, Review, ReviewKind};

const HEAD: &str = "name = \"pay\"\ndescription = \"Pays.\"\nfile = \"pay.js\"\n";

fn schema(description: &str) -> SchemaHash {
    SchemaHash::of_tool(Some(description), &json!({"type": "object"}))
}

fn tool(name: &str) -> Target {
    Target::Tool {
        server: ServerName::parse("bank").unwrap(),
        tool: ToolName::parse(name).unwrap(),
    }
}

fn hinted(destructive: Option<bool>) -> Annotations {
    Annotations {
        destructive_hint: destructive,
        ..Annotations::default()
    }
}

#[test]
fn a_grant_holds_for_one_tool_as_it_was_reviewed() {
    let review = |schema, destructive| Review {
        name: ScriptName::parse("pay").unwrap(),
        kind: ReviewKind::Script,
        description: "Pays.".to_owned(),
        script: ScriptHash::of(b"return 1;"),
        grants: vec![Grant {
            server: ServerName::parse("bank").unwrap(),
            tool: ToolName::parse("pay").unwrap(),
            schema,
            destructive,
            ask: None,
            compensate: None,
        }],
        runs: Default::default(),
    };
    let seen = schema("v1");
    let mild = review(seen, false);
    let granted = |review: &Review, target, schema, destructive| {
        review
            .grant(&tool(target), &schema, &hinted(destructive))
            .is_some()
    };

    assert_eq!(
        [
            granted(&mild, "pay", seen, None),
            granted(&mild, "pay", seen, Some(false)),
            granted(&review(seen, true), "pay", seen, Some(true)),
            granted(&mild, "refund", seen, None),
            granted(&mild, "pay", schema("v2"), None),
            granted(&mild, "pay", seen, Some(true)),
            granted(
                &review(SchemaHash::UNLISTED, false),
                "pay",
                SchemaHash::UNLISTED,
                None
            ),
        ],
        [true, true, true, false, false, false, false]
    );
}

#[test]
fn a_manifest_that_asks_for_something_odd_is_refused() {
    let refusal = |more: &str| Manifest::parse(&format!("{HEAD}{more}")).map_err(|e| e.to_string());
    let grant = "[[grant]]\ntool = \"bank.pay\"\n";

    assert!(refusal(grant).is_ok());
    assert_eq!(
        [
            refusal("kind = \"skill\"\nruns = [\"other\"]"),
            refusal("runs = [\"pay\"]"),
            refusal(&format!("{grant}{grant}")),
        ],
        [
            "a skill is text and takes neither grant nor runs",
            "a script cannot run itself",
            "a tool is granted more than once",
        ]
        .map(|why| Err(format!("invalid review manifest: {why}")))
    );
    let empty = HEAD.replace("Pays.", "");
    assert_eq!(
        Manifest::parse(&empty).unwrap_err().to_string(),
        "invalid review manifest: description must be 1 to 2000 bytes"
    );
    for wrong in ["[[grant]]\ntool = \"pay\"\n", "allow = true\n"] {
        assert!(refusal(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn a_compensator_named_with_a_server_is_refused_with_the_name_to_write() {
    let refusal = |tool: &str, compensator: &str| {
        Manifest::parse(&format!(
            "{HEAD}[[grant]]\ntool = \"{tool}\"\ncompensate = {{ tool = \"{compensator}\" }}\n\
             [[grant]]\ntool = \"mail.send\"\n"
        ))
        .map(|_| ())
        .map_err(|err| err.to_string())
    };

    assert_eq!(
        [
            refusal("bank.pay", "bank.refund"),
            refusal("bank.pay", "mail.refund"),
            refusal("bank.pay", "refund"),
            refusal("bank.pay", "pay.refund"),
            // The server itself puts its name in front.
            refusal("bank.bank.pay", "bank.refund"),
        ],
        [
            Err("invalid review manifest: compensate.tool \"bank.refund\" of bank.pay must be written without the server name, as \"refund\"".to_owned()),
            Err("invalid review manifest: compensate.tool \"mail.refund\" of bank.pay must be a tool of bank, not of mail".to_owned()),
            Ok(()),
            Ok(()),
            Ok(()),
        ]
    );
}

#[test]
fn a_grant_says_when_it_asks_and_one_that_does_not_is_stored_as_before() {
    let ask = |line: &str| {
        let text = format!("{HEAD}[[grant]]\ntool = \"bank.pay\"\n{line}");
        Manifest::parse(&text).map(|manifest| manifest.grants[0].ask)
    };
    let seen = schema("v1");
    let grant = |ask| Grant {
        server: ServerName::parse("bank").unwrap(),
        tool: ToolName::parse("pay").unwrap(),
        schema: seen,
        destructive: false,
        ask,
        compensate: None,
    };
    let old = json!({
        "server": "bank", "tool": "pay", "schema": seen, "destructive": false, "compensate": null
    });

    assert_eq!(
        [
            ask("").unwrap(),
            ask("ask = \"once\"\n").unwrap(),
            ask("ask = \"every_time\"\n").unwrap()
        ],
        [None, Some(Ask::Once), Some(Ask::EveryTime)]
    );
    assert!(ask("ask = \"never\"\n").is_err());
    assert_eq!(serde_json::to_value(grant(None)).unwrap(), old);
    assert_eq!(serde_json::from_value::<Grant>(old).unwrap(), grant(None));
    assert_eq!(
        serde_json::to_value(grant(Some(Ask::EveryTime))).unwrap()["ask"],
        "every_time"
    );
}
