//! Text normalization, homoglyph folding, JSONC stripping, and terminal-safe display sanitization.

/// A normalized view of a document where invisible obfuscation characters are removed,
/// shell line continuations are collapsed, and confusable homoglyphs / fullwidth forms
/// are folded to ASCII, while preserving a byte-offset map back to the original string.
#[derive(Debug, Clone)]
pub struct NormalizedText {
    pub text: String,
    /// For every byte index in `text`, the starting byte offset in the original string.
    byte_map: Vec<usize>,
    original_len: usize,
}

impl NormalizedText {
    pub fn original_offset(&self, norm_byte_offset: usize) -> usize {
        if self.byte_map.is_empty() {
            return 0;
        }
        if norm_byte_offset >= self.byte_map.len() {
            return self.original_len;
        }
        self.byte_map[norm_byte_offset]
    }
}

/// Returns true for Unicode bidirectional override/embedding/isolate characters (Trojan Source).
pub const fn is_bidi_override(c: char) -> bool {
    matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069)
}

/// Returns true for implicit directional marks (LRM, RLM, ALM).
pub const fn is_bidi_mark(c: char) -> bool {
    matches!(c as u32, 0x061C | 0x200E | 0x200F)
}

/// Returns true for any Unicode bidirectional control character.
pub const fn is_any_bidi(c: char) -> bool {
    is_bidi_override(c) || is_bidi_mark(c)
}

/// Returns true for Unicode Tag Block codepoints (U+E0000..=U+E007F).
pub const fn is_tag_block(c: char) -> bool {
    matches!(c as u32, 0xE0000..=0xE007F)
}

/// Returns true for Variation Selectors Supplement (U+E0100..=U+E01EF), used in emoji smuggling.
pub const fn is_variation_selector_supplement(c: char) -> bool {
    matches!(c as u32, 0xE0100..=0xE01EF)
}

/// Returns true for BMP Variation Selectors (U+FE00..=U+FE0F).
pub const fn is_bmp_variation_selector(c: char) -> bool {
    matches!(c as u32, 0xFE00..=0xFE0F)
}

/// Returns true for invisible / zero-width / filler characters that should never appear raw
/// in terminal output or bypass pattern matching.
pub const fn is_invisible_or_filler(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180E
            | 0x200B..=0x200D
            | 0x2060..=0x2064
            | 0x3164
            | 0xFEFF
            | 0xFFA0
    )
}

/// Returns true if a character should be stripped when producing the normalized scan view.
const fn is_stripped_in_normalized(c: char) -> bool {
    c == '\0'
        || is_any_bidi(c)
        || is_tag_block(c)
        || is_variation_selector_supplement(c)
        || is_bmp_variation_selector(c)
        || is_invisible_or_filler(c)
}

/// Escapes all control characters (including ANSI ESC, CR, LF, C1 controls),
/// Unicode Bidi controls, invisible zero-width/filler chars, Tag Block, and
/// Variation Selectors Supplement so untrusted input cannot hijack terminals
/// or visually reorder scanner output (Trojan Source).
pub fn sanitize_for_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '\t' {
            out.push(' ');
        } else if ch.is_control()
            || is_any_bidi(ch)
            || is_tag_block(ch)
            || is_variation_selector_supplement(ch)
            || is_invisible_or_filler(ch)
        {
            out.push_str(&format!("\\u{{{:04X}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Maps confusable Cyrillic, Greek, fullwidth ASCII, and mathematical alphanumeric
/// lookalikes to their ASCII skeleton for evasion-resistant pattern matching.
pub const fn fold_confusable_to_ascii(c: char) -> Option<char> {
    let cp = c as u32;
    // Fullwidth ASCII variants (U+FF01..=U+FF5E -> '!'..'~')
    if matches!(cp, 0xFF01..=0xFF5E) {
        return char::from_u32(cp - 0xFF01 + 0x21);
    }
    // Ideographic space / NBSP / other Unicode whitespace -> ASCII space
    if matches!(
        cp,
        0x00A0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000
    ) {
        return Some(' ');
    }
    // Mathematical Alphanumeric Symbols (bold/italic/monospace/sans-serif A-Z, a-z, 0-9)
    if let Some(mapped) = fold_math_alnum(cp) {
        return Some(mapped);
    }

    match c {
        // Cyrillic lowercase confusables
        '\u{0430}' => Some('a'), // а
        '\u{0435}' => Some('e'), // е
        '\u{043E}' => Some('o'), // о
        '\u{0440}' => Some('p'), // р
        '\u{0441}' => Some('c'), // с
        '\u{0443}' => Some('y'), // у
        '\u{0445}' => Some('x'), // х
        '\u{0456}' => Some('i'), // і
        '\u{0458}' => Some('j'), // ј
        '\u{0455}' => Some('s'), // ѕ
        '\u{0475}' => Some('v'), // ѵ
        '\u{051D}' => Some('w'), // ԝ
        '\u{04CF}' => Some('l'), // ӏ
        '\u{0501}' => Some('d'), // ԁ
        '\u{051B}' => Some('q'), // ԛ
        '\u{043A}' => Some('k'), // к
        // Cyrillic uppercase confusables
        '\u{0410}' => Some('A'), // А
        '\u{0412}' => Some('B'), // В
        '\u{0415}' => Some('E'), // Е
        '\u{041A}' => Some('K'), // К
        '\u{041C}' => Some('M'), // М
        '\u{041D}' => Some('H'), // Н
        '\u{041E}' => Some('O'), // О
        '\u{0420}' => Some('P'), // Р
        '\u{0421}' => Some('C'), // С
        '\u{0422}' => Some('T'), // Т
        '\u{0425}' => Some('X'), // Х
        '\u{0406}' => Some('I'), // І
        '\u{0408}' => Some('J'), // Ј
        '\u{0405}' => Some('S'), // Ѕ
        '\u{04C0}' => Some('I'), // Ӏ
        // Greek lowercase confusables
        '\u{03B1}' => Some('a'), // α
        '\u{03B5}' => Some('e'), // ε
        '\u{03B9}' => Some('i'), // ι
        '\u{03BD}' => Some('v'), // ν
        '\u{03BF}' => Some('o'), // ο
        '\u{03C1}' => Some('p'), // ρ
        '\u{03C4}' => Some('t'), // τ
        '\u{03C5}' => Some('u'), // υ
        '\u{03C7}' => Some('x'), // χ
        // Greek uppercase confusables
        '\u{0391}' => Some('A'), // Α
        '\u{0392}' => Some('B'), // Β
        '\u{0395}' => Some('E'), // Ε
        '\u{0396}' => Some('Z'), // Ζ
        '\u{0397}' => Some('H'), // Η
        '\u{0399}' => Some('I'), // Ι
        '\u{039A}' => Some('K'), // Κ
        '\u{039C}' => Some('M'), // Μ
        '\u{039D}' => Some('N'), // Ν
        '\u{039F}' => Some('O'), // Ο
        '\u{03A1}' => Some('P'), // Ρ
        '\u{03A4}' => Some('T'), // Τ
        '\u{03A5}' => Some('Y'), // Υ
        '\u{03A7}' => Some('X'), // Χ
        // Armenian / Latin-lookalike confusables
        '\u{0570}' => Some('h'), // հ
        '\u{0578}' => Some('n'), // ո
        '\u{0585}' => Some('o'), // օ
        '\u{0261}' => Some('g'), // ɡ
        '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2212}' => Some('-'),
        _ => None,
    }
}

const fn fold_math_alnum(cp: u32) -> Option<char> {
    // Bold/Italic/BoldItalic/Script/Fraktur/Double-struck/Sans-serif/Monospace Latin blocks
    const UPPER_BASES: &[u32] = &[
        0x1D400, 0x1D434, 0x1D468, 0x1D49C, 0x1D4D0, 0x1D504, 0x1D538, 0x1D56C, 0x1D5A0, 0x1D5D4,
        0x1D608, 0x1D63C, 0x1D670,
    ];
    const LOWER_BASES: &[u32] = &[
        0x1D41A, 0x1D44E, 0x1D482, 0x1D4B6, 0x1D4EA, 0x1D51E, 0x1D552, 0x1D586, 0x1D5BA, 0x1D5EE,
        0x1D622, 0x1D656, 0x1D68A,
    ];
    const DIGIT_BASES: &[u32] = &[0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6];

    let mut i = 0;
    while i < UPPER_BASES.len() {
        let base = UPPER_BASES[i];
        if cp >= base && cp < base + 26 {
            return char::from_u32(b'A' as u32 + (cp - base));
        }
        i += 1;
    }
    let mut j = 0;
    while j < LOWER_BASES.len() {
        let base = LOWER_BASES[j];
        if cp >= base && cp < base + 26 {
            return char::from_u32(b'a' as u32 + (cp - base));
        }
        j += 1;
    }
    let mut k = 0;
    while k < DIGIT_BASES.len() {
        let base = DIGIT_BASES[k];
        if cp >= base && cp < base + 10 {
            return char::from_u32(b'0' as u32 + (cp - base));
        }
        k += 1;
    }
    None
}

/// Returns true if `c` is a Cyrillic, Greek, or Armenian confusable lookalike for an ASCII letter.
pub const fn is_non_latin_confusable_letter(c: char) -> bool {
    let cp = c as u32;
    let is_non_latin_script = matches!(cp, 0x0370..=0x058F);
    is_non_latin_script && fold_confusable_to_ascii(c).is_some()
}

/// Finds the first word token on `line` that mixes ASCII Latin letters with Cyrillic/Greek
/// confusable homoglyphs (e.g., `іgnore` using Cyrillic `U+0456` or `curӏ` using `U+04CF`).
/// Returns `(1-based column, offending_token, first_confusable_char)`.
pub fn find_mixed_script_homoglyph(line: &str) -> Option<(usize, String, char)> {
    let chars: Vec<char> = line.chars().collect();
    let mut idx = 0;
    while idx < chars.len() {
        if !chars[idx].is_alphabetic() {
            idx += 1;
            continue;
        }
        let start = idx;
        let mut has_ascii_latin = false;
        let mut first_confusable: Option<char> = None;

        while idx < chars.len() && (chars[idx].is_alphanumeric() || chars[idx] == '_') {
            let ch = chars[idx];
            if ch.is_ascii_alphabetic() {
                has_ascii_latin = true;
            } else if first_confusable.is_none() && is_non_latin_confusable_letter(ch) {
                first_confusable = Some(ch);
            }
            idx += 1;
        }

        if has_ascii_latin {
            if let Some(conf) = first_confusable {
                let token: String = chars[start..idx].iter().collect();
                return Some((start + 1, token, conf));
            }
        }
    }
    None
}

/// Builds a normalized view of `raw` for evasion-resistant regex matching while keeping
/// a byte offset map back to `raw`.
pub fn normalize_for_matching(raw: &str) -> NormalizedText {
    normalize(raw, true)
}

/// Like [`normalize_for_matching`], but joins the lines around a `\<newline>` without a space,
/// as a shell does, so a command name split over two lines (`cu\` above `rl`) is whole again.
/// Returns `None` when no word in `raw` is split that way.
pub fn normalize_with_joined_lines(raw: &str) -> Option<NormalizedText> {
    let is_word = |c: Option<char>| c.is_some_and(|c| !c.is_whitespace());
    let splits_word = raw.match_indices('\\').any(|(at, _)| {
        let rest = &raw[at + 1..];
        rest.strip_prefix("\r\n")
            .or_else(|| rest.strip_prefix('\n'))
            .is_some_and(|next| {
                is_word(next.chars().next()) && is_word(raw[..at].chars().next_back())
            })
    });
    splits_word.then(|| normalize(raw, false))
}

fn normalize(raw: &str, space_at_continuation: bool) -> NormalizedText {
    let mut text = String::with_capacity(raw.len());
    let mut byte_map = Vec::with_capacity(raw.len());
    let mut iter = raw.char_indices().peekable();

    while let Some((orig_off, ch)) = iter.next() {
        if is_stripped_in_normalized(ch) {
            continue;
        }

        // Collapse shell line-continuation `\<newline>` or `\<crlf>` into a single space.
        if ch == '\\' {
            if let Some(&(_, next_ch)) = iter.peek() {
                if next_ch == '\n' {
                    iter.next();
                    if space_at_continuation {
                        text.push(' ');
                        byte_map.push(orig_off);
                    }
                    continue;
                }
                if next_ch == '\r' {
                    let mut clone = iter.clone();
                    clone.next();
                    if let Some((_, '\n')) = clone.peek() {
                        iter.next();
                        iter.next();
                        if space_at_continuation {
                            text.push(' ');
                            byte_map.push(orig_off);
                        }
                        continue;
                    }
                }
            }
        }

        let mapped = fold_confusable_to_ascii(ch).unwrap_or(ch);
        let mut buf = [0u8; 4];
        let encoded = mapped.encode_utf8(&mut buf);
        text.push_str(encoded);
        for _ in 0..encoded.len() {
            byte_map.push(orig_off);
        }
    }

    NormalizedText {
        text,
        byte_map,
        original_len: raw.len(),
    }
}

/// Strips JSONC `//` line comments, `/* ... */` block comments, and trailing commas
/// before `}` or `]` outside double-quoted strings, while preserving newlines so
/// line numbers remain aligned with the original file.
pub fn strip_jsonc(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < len {
        let ch = chars[i];
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }

        if ch == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        if ch == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i < len {
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    i += 2;
                    break;
                }
                if chars[i] == '\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            continue;
        }

        no_comments.push(ch);
        i += 1;
    }

    // Second pass: remove trailing commas before `}` or `]` outside strings.
    let chars2: Vec<char> = no_comments.chars().collect();
    let len2 = chars2.len();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0;
    in_string = false;
    escaped = false;

    while j < len2 {
        let ch = chars2[j];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            j += 1;
            continue;
        }

        if ch == ',' {
            let mut look = j + 1;
            while look < len2 && chars2[look].is_whitespace() {
                look += 1;
            }
            if look < len2 && matches!(chars2[look], '}' | ']') {
                j += 1;
                continue;
            }
        }

        out.push(ch);
        j += 1;
    }

    out
}
