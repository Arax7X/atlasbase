//! Splits a SQL file into statements.
//!
//! Comments, quoted strings and dollar-quoted bodies (`$$ ... $$`, `$fn$ ... $fn$`)
//! are understood, so a `;` inside them doesn't end a statement. Each statement
//! keeps the line it starts on, a "masked" copy where string and body contents
//! are blanked out (so rules never match text inside them), and any
//! `-- atlasbase: allow <rule>` comments written just above it.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// 1-based line where the statement starts.
    pub line: usize,
    /// The statement as written, trimmed.
    pub text: String,
    /// Lower-cased, with comments removed, string and body contents replaced by
    /// spaces and whitespace collapsed. Rules match against this.
    pub masked: String,
    /// Rule ids allowed by `-- atlasbase: allow ...` comments before the statement.
    pub allow: Vec<String>,
}

pub fn split(source: &str) -> Vec<Statement> {
    // Some Windows editors start a file with a byte order mark. It is not SQL.
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let chars: Vec<char> = source.chars().collect();
    let mut out = Vec::new();
    let mut text = String::new();
    let mut masked = String::new();
    let mut allow: Vec<String> = Vec::new();
    let mut line = 1usize;
    let mut start_line: Option<usize> = None;
    let mut i = 0;

    let mut finish = |text: &mut String,
                      masked: &mut String,
                      allow: &mut Vec<String>,
                      start: &mut Option<usize>| {
        let t = text.trim();
        if !t.is_empty() {
            out.push(Statement {
                line: start.unwrap_or(1),
                text: t.to_string(),
                masked: collapse(masked),
                allow: std::mem::take(allow),
            });
        } else {
            allow.clear();
        }
        text.clear();
        masked.clear();
        *start = None;
    };

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();

        // -- line comment
        if c == '-' && next == Some('-') {
            let end = chars[i..]
                .iter()
                .position(|&ch| ch == '\n')
                .map_or(chars.len(), |p| i + p);
            let comment: String = chars[i + 2..end].iter().collect();
            if let Some(rest) = comment.trim().strip_prefix("atlasbase:") {
                if let Some(rules) = rest.trim().strip_prefix("allow") {
                    allow.extend(
                        rules
                            .split([',', ' '])
                            .map(str::trim)
                            .filter(|r| !r.is_empty())
                            .map(String::from),
                    );
                }
            }
            if start_line.is_some() {
                text.extend(&chars[i..end]);
            }
            i = end;
            continue;
        }

        // /* block comment */
        if c == '/' && next == Some('*') {
            // Unlike in C, Postgres comments nest.
            let (mut j, mut depth) = (i + 2, 1);
            while j < chars.len() && depth > 0 {
                match (chars[j], chars.get(j + 1)) {
                    ('*', Some('/')) => (depth, j) = (depth - 1, j + 2),
                    ('/', Some('*')) => (depth, j) = (depth + 1, j + 2),
                    _ => j += 1,
                }
            }
            let end = j.min(chars.len());
            line += chars[i..end].iter().filter(|&&ch| ch == '\n').count();
            if start_line.is_some() {
                text.extend(&chars[i..end]);
            }
            masked.push(' ');
            i = end;
            continue;
        }

        if !c.is_whitespace() && start_line.is_none() {
            start_line = Some(line);
        }

        // 'string' or "identifier" (doubled quote escapes)
        if c == '\'' || c == '"' {
            let escapes = c == '\''
                && i > 0
                && matches!(chars[i - 1], 'e' | 'E')
                && (i < 2 || !(chars[i - 2].is_alphanumeric() || chars[i - 2] == '_'));
            let mut j = i + 1;
            loop {
                match chars.get(j) {
                    None => break,
                    // E'...' strings may escape a quote with a backslash.
                    Some('\\') if escapes => j += 2,
                    Some(&q) if q == c && chars.get(j + 1) == Some(&c) => j += 2,
                    Some(&q) if q == c => {
                        j += 1;
                        break;
                    }
                    Some(_) => j += 1,
                }
            }
            let j = j.min(chars.len());
            let piece: String = chars[i..j].iter().collect();
            line += piece.matches('\n').count();
            text.push_str(&piece);
            if c == '"' {
                // Keep identifiers readable for rules, without the quotes. Spaces
                // and signs that mean something in SQL become "·" so that a
                // name stays one word.
                let name = piece.trim_matches('"').replace("\"\"", "\"").to_lowercase();
                masked.extend(name.chars().map(|c| match c {
                    '.' | '(' | ')' | ',' | ';' | '=' | '\'' => '·',
                    c if c.is_whitespace() => '·',
                    c => c,
                }));
            } else {
                masked.push_str("''");
            }
            i = j;
            continue;
        }

        // $tag$ dollar-quoted body $tag$
        if c == '$' {
            let tag_end = chars[i + 1..]
                .iter()
                .position(|&ch| !(ch.is_alphanumeric() || ch == '_'))
                .map(|p| i + 1 + p);
            if let Some(te) = tag_end {
                if chars[te] == '$' {
                    let tag: String = chars[i..=te].iter().collect();
                    let tag_chars: Vec<char> = tag.chars().collect();
                    let mut j = te + 1;
                    let close = loop {
                        if j + tag_chars.len() > chars.len() {
                            break chars.len();
                        }
                        if chars[j..j + tag_chars.len()] == tag_chars[..] {
                            break j + tag_chars.len();
                        }
                        j += 1;
                    };
                    let piece: String = chars[i..close].iter().collect();
                    line += piece.matches('\n').count();
                    text.push_str(&piece);
                    masked.push_str(" $body$ ");
                    i = close;
                    continue;
                }
            }
        }

        if c == ';' {
            finish(&mut text, &mut masked, &mut allow, &mut start_line);
            i += 1;
            continue;
        }

        if c == '\n' {
            line += 1;
        }
        if start_line.is_some() {
            text.push(c);
        }
        masked.extend(c.to_lowercase());
        i += 1;
    }
    finish(&mut text, &mut masked, &mut allow, &mut start_line);
    out
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn splits_on_semicolons_with_lines() {
        let s = split("create table a (id int);\n\n-- note\nDROP TABLE b;");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].line, 1);
        assert_eq!(s[0].masked, "create table a (id int)");
        assert_eq!(s[1].line, 4);
        assert_eq!(s[1].masked, "drop table b");
    }

    #[test]
    fn ignores_semicolons_in_strings_comments_and_bodies() {
        let sql = "insert into t values ('a;b', 'it''s');\n/* x; y */\ncreate function f() returns void as $fn$ begin delete from t; end; $fn$ language plpgsql;";
        let s = split(sql);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].masked, "insert into t values ('', '')");
        assert!(s[1].masked.contains("$body$"));
        assert!(!s[1].masked.contains("delete from t"));
        assert_eq!(s[1].line, 3);
    }

    #[test]
    fn block_comments_nest() {
        let s = split("/* old:\n /* seeds */\n drop table users;\n*/\nselect 1;");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].masked, "select 1");
        assert_eq!(s[0].line, 5);
    }

    #[test]
    fn reads_allow_comments() {
        let s =
            split("-- atlasbase: allow drop-table, truncate\ndrop table old;\ndrop table other;");
        assert_eq!(s[0].allow, vec!["drop-table", "truncate"]);
        assert!(s[1].allow.is_empty());
    }

    #[test]
    fn unquotes_identifiers() {
        let s = split("ALTER TABLE \"Public\".\"Users\" ENABLE ROW LEVEL SECURITY");
        assert_eq!(
            s[0].masked,
            "alter table public.users enable row level security"
        );
    }
}
