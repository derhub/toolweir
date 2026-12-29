//! Commands the user is told to run, as text to paste into a shell.

/// `toolweir <args>` for `home`, or for the default home for `None`.
pub fn command(home: Option<&str>, args: &str) -> String {
    match home {
        Some(home) => format!("toolweir --home {} {args}", quoted(home)),
        None => format!("toolweir {args}"),
    }
}

/// `text` as one word of a shell (sh, bash, zsh). What a terminal might hide or act on is
/// written as `$'\033'`, which bash and zsh read.
pub fn quoted(text: &str) -> String {
    let is_hidden = |c: char| c.is_control() || !c.is_ascii() && !c.is_alphanumeric();
    if !text.contains(is_hidden) {
        return format!("'{}'", text.replace('\'', r"'\''"));
    }
    let mut word = String::from("$'");
    for c in text.chars() {
        if is_hidden(c) {
            let mut bytes = [0; 4];
            let bytes = c.encode_utf8(&mut bytes).bytes();
            word.extend(bytes.map(|byte| format!("\\{byte:03o}")));
        } else {
            if matches!(c, '\'' | '\\') {
                word.push('\\');
            }
            word.push(c);
        }
    }
    word.push('\'');
    word
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_names_a_home_that_is_not_the_default_one() {
        let homes = [
            None,
            Some("/a b"),
            Some("/it's $x"),
            Some("/a\n\\'\u{202e}é"),
        ];

        assert_eq!(
            homes.map(|home| command(home, "oauth login n")),
            [
                "toolweir oauth login n",
                "toolweir --home '/a b' oauth login n",
                r"toolweir --home '/it'\''s $x' oauth login n",
                r"toolweir --home $'/a\012\\\'\342\200\256é' oauth login n",
            ]
        );
    }
}
