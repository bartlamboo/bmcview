//! Just enough CSV (RFC 4180) for import and export: quoted fields, doubled
//! quotes, line breaks inside quotes, and `,`, `;` or tab as the separator.

/// One record and the line its first field starts on (1-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    pub line: usize,
    pub fields: Vec<String>,
}

/// The separator of a file: whichever of `,` `;` tab occurs most in the
/// header line outside quotes (spreadsheets in many locales write `;`).
fn separator(text: &str) -> char {
    let mut counts = [(',', 0usize), (';', 0), ('\t', 0)];
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            '\n' if !quoted => break,
            _ if !quoted => {
                if let Some(slot) = counts.iter_mut().find(|(s, _)| *s == c) {
                    slot.1 += 1;
                }
            }
            _ => {}
        }
    }
    let mut best = counts[0];
    for c in &counts[1..] {
        if c.1 > best.1 {
            best = *c;
        }
    }
    best.0
}

/// Parses a whole file. Empty lines are skipped. The error is
/// `(line, message)`.
pub(crate) fn parse(text: &str) -> Result<Vec<Record>, (usize, String)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let sep = separator(text);
    let mut records = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut line = 1usize;
    let mut record_line = 1usize;
    let mut quoted = false;
    // True once the current field had a quoted part (so `""` is a field).
    let mut was_quoted = false;
    let mut quote_line = 0usize;
    let mut chars = text.chars().peekable();
    let mut finish_record =
        |fields: &mut Vec<String>, field: &mut String, was_quoted: &mut bool, at: usize| {
            let blank = fields.is_empty() && field.is_empty() && !*was_quoted;
            if !blank {
                fields.push(std::mem::take(field));
                records.push(Record {
                    line: at,
                    fields: std::mem::take(fields),
                });
            }
            *was_quoted = false;
        };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = false,
                _ => {
                    if c == '\n' {
                        line += 1;
                    }
                    field.push(c);
                }
            }
            continue;
        }
        match c {
            '"' if field.is_empty() && !was_quoted => {
                quoted = true;
                was_quoted = true;
                quote_line = line;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                finish_record(&mut fields, &mut field, &mut was_quoted, record_line);
                line += 1;
                record_line = line;
            }
            c if c == sep => {
                fields.push(std::mem::take(&mut field));
                was_quoted = false;
            }
            _ => field.push(c),
        }
    }
    if quoted {
        return Err((quote_line, "a quoted field is never closed".into()));
    }
    finish_record(&mut fields, &mut field, &mut was_quoted, record_line);
    Ok(records)
}

/// Appends one record, quoting only where needed.
pub(crate) fn write_row<S: AsRef<str>>(out: &mut String, fields: &[S]) {
    for (i, f) in fields.iter().enumerate() {
        let f = f.as_ref();
        if i > 0 {
            out.push(',');
        }
        let needs_quotes = f.contains([',', ';', '"', '\n', '\r', '\t'])
            || f.starts_with(' ')
            || f.ends_with(' ')
            || (f.is_empty() && fields.len() == 1);
        if needs_quotes {
            out.push('"');
            out.push_str(&f.replace('"', "\"\""));
            out.push('"');
        } else {
            out.push_str(f);
        }
    }
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(text: &str) -> Vec<(usize, Vec<String>)> {
        parse(text)
            .unwrap()
            .into_iter()
            .map(|r| (r.line, r.fields))
            .collect()
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn quotes_line_breaks_and_line_numbers() {
        let text = "a,b\r\n\"x, \"\"y\"\"\",\"two\nlines\"\n\n,\nlast,";
        assert_eq!(
            rows(text),
            vec![
                (1, s(&["a", "b"])),
                (2, s(&["x, \"y\"", "two\nlines"])),
                (5, s(&["", ""])),
                (6, s(&["last", ""])),
            ]
        );
    }

    #[test]
    fn semicolon_and_tab_files_and_bom() {
        assert_eq!(rows("\u{feff}a;b\n1,5;2\n")[1].1, s(&["1,5", "2"]));
        assert_eq!(rows("a\tb\n1\t2\n")[1].1, s(&["1", "2"]));
    }

    #[test]
    fn unclosed_quote_names_its_line() {
        assert_eq!(parse("a\nb\n\"open\nmore\n").unwrap_err().0, 3);
    }

    #[test]
    fn written_rows_parse_back() {
        let nasty = s(&[
            "plain",
            "",
            "a,b",
            "say \"hi\"",
            "two\nlines",
            " pad ",
            "x;y",
        ]);
        let mut out = String::new();
        write_row(&mut out, &nasty);
        write_row(&mut out, &[""]);
        let back = rows(&out);
        assert_eq!(back[0].1, nasty);
        assert_eq!(back[1].1, s(&[""]));
    }
}
