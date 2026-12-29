#![allow(clippy::unwrap_used, clippy::expect_used)]

use tw_sandbox::Sandbox;

#[tokio::test]
async fn a_reviewed_script_is_compiled_and_not_run() {
    let sandbox = Sandbox::new(|line| panic!("the script ran: {line}")).unwrap();
    let mut found = Vec::new();
    for source in [
        "console.log(input.a); return await tw.call(\"fake.read_thing\");",
        "while (true) {}",
        "// `${\"}\"}` and a comment at the end",
        "return 1 +;",
        "let input = 1;",
    ] {
        found.push(sandbox.syntax_error(source).await.unwrap());
    }

    assert_eq!(
        found,
        [
            None,
            None,
            None,
            Some("SyntaxError: unexpected token in expression: ';'".to_owned()),
            Some("SyntaxError: invalid redefinition of lexical identifier".to_owned()),
        ]
    );
}
