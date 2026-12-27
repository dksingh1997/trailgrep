//! JSON read as bytes, with the grammar of Python's `json.loads`.
//!
//! The text of a chunk is UTF-8 written with `surrogatepass`, so a string can hold a
//! lone surrogate, which is not valid UTF-8: nothing here is ever a `str`. Three
//! readers share one scanner:
//!
//! * `parse` builds a small tree, for the directory and one skeleton; `items` reads
//!   a list through as `parse` does and says where its items are, so that the
//!   skeletons are held to the grammar at once and each is built when it is needed;
//! * `Walker` gives the tokens of a document one by one without recursion, for the
//!   rows that are kept whole;
//! * `scan_scalar` and `unescape` read one literal.

use memchr::memchr2;

use crate::bad;
use crate::error::{Result, JSON_DEPTH};

/// A string of a JSON document: the bytes between its quotes as they are written,
/// and its value (the same bytes when no escape is in it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub lit: Box<[u8]>,
    decoded: Option<Box<[u8]>>,
}

impl Text {
    pub fn value(&self) -> &[u8] {
        match &self.decoded {
            Some(value) => value,
            None => &self.lit,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// A whole number that fits 128 bits.
    Int(i128),
    /// A whole number that does not: never a size or an index.
    Big,
    Float,
    Str(Text),
    List(Vec<Value>),
    Dict(Vec<(Text, Value)>),
}

impl Value {
    pub fn list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&Text> {
        match self {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }

    /// A count or a length: a whole number that is not negative (and no boolean).
    pub fn size(&self) -> Option<u64> {
        match self {
            Value::Int(number) if *number >= 0 && *number <= u64::MAX as i128 => {
                Some(*number as u64)
            }
            _ => None,
        }
    }

    pub fn index(&self) -> Option<usize> {
        self.size().and_then(|number| usize::try_from(number).ok())
    }
}

/// What a scalar literal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Str,
    Null,
    True,
    False,
    Int,
    Float,
}

/// Is `data` UTF-8 as Python reads it with `surrogatepass`: valid UTF-8, where the
/// three bytes of a surrogate (U+D800 to U+DFFF) are let through as well?
pub fn check_utf8(data: &[u8]) -> Result<()> {
    // Nearly all text has no surrogate, and for that the check of the standard
    // library is several times faster.
    if std::str::from_utf8(data).is_ok() {
        return Ok(());
    }
    let size = data.len();
    let mut at = 0;
    while at < size {
        let first = data[at];
        if first < 0x80 {
            at += 1;
            continue;
        }
        let (more, low, high) = match first {
            0xc2..=0xdf => (1, 0x80, 0xbf),
            0xe0 => (2, 0xa0, 0xbf),
            0xe1..=0xef => (2, 0x80, 0xbf),     // 0xed with 0xa0.. is a surrogate
            0xf0 => (3, 0x90, 0xbf),
            0xf1..=0xf3 => (3, 0x80, 0xbf),
            0xf4 => (3, 0x80, 0x8f),
            _ => bad!("text that is not UTF-8 at byte {}", at),
        };
        if at + more >= size {
            bad!("text that is not UTF-8 at byte {}", at);
        }
        let second = data[at + 1];
        if second < low || second > high {
            bad!("text that is not UTF-8 at byte {}", at);
        }
        for &byte in &data[at + 2..at + 1 + more] {
            if byte & 0xc0 != 0x80 {
                bad!("text that is not UTF-8 at byte {}", at);
            }
        }
        at += 1 + more;
    }
    Ok(())
}

#[inline]
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

#[inline]
fn skip_space(text: &[u8], mut at: usize) -> usize {
    while at < text.len() && is_space(text[at]) {
        at += 1;
    }
    at
}

fn hex4(text: &[u8], at: usize) -> Result<u32> {
    // Python wants a character after the four digits too (the string must go on).
    if at + 4 >= text.len() {
        bad!("bad JSON: a \\u escape that is cut short at byte {}", at);
    }
    let mut code = 0u32;
    for &digit in &text[at..at + 4] {
        let value = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => bad!("bad JSON: a \\u escape without four hex digits at byte {}", at),
        };
        code = code << 4 | value as u32;
    }
    Ok(code)
}

/// Append a code point as UTF-8; a surrogate takes its three bytes (`surrogatepass`).
pub fn push_code(code: u32, out: &mut Vec<u8>) {
    if code < 0x80 {
        out.push(code as u8);
    } else if code < 0x800 {
        out.push(0xc0 | (code >> 6) as u8);
        out.push(0x80 | (code & 0x3f) as u8);
    } else if code < 0x10000 {
        out.push(0xe0 | (code >> 12) as u8);
        out.push(0x80 | (code >> 6 & 0x3f) as u8);
        out.push(0x80 | (code & 0x3f) as u8);
    } else {
        out.push(0xf0 | (code >> 18) as u8);
        out.push(0x80 | (code >> 12 & 0x3f) as u8);
        out.push(0x80 | (code >> 6 & 0x3f) as u8);
        out.push(0x80 | (code & 0x3f) as u8);
    }
}

/// Scan the string that opens at `text[start]` (a quote). Gives the index after its
/// closing quote and whether it holds an escape. With `out`, the value of the string
/// is appended to it. As in Python: a control character must be escaped, and the
/// escapes are `\" \\ \/ \b \f \n \r \t \uXXXX`, two `\u` escapes of a surrogate pair
/// making one character.
pub fn scan_string(text: &[u8], start: usize, mut out: Option<&mut Vec<u8>>)
                   -> Result<(usize, bool)> {
    let size = text.len();
    let mut at = start + 1;
    let mut escaped = false;
    loop {
        let stop = match memchr2(b'"', b'\\', &text[at.min(size)..]) {
            Some(found) => at + found,
            None => bad!("bad JSON: a string without its end at byte {}", start),
        };
        let run = &text[at..stop];
        if run.iter().any(|&byte| byte < 0x20) {
            bad!("bad JSON: a control character in a string at byte {}", at);
        }
        if let Some(buffer) = out.as_deref_mut() {
            buffer.extend_from_slice(run);
        }
        if text[stop] == b'"' {
            return Ok((stop + 1, escaped));
        }
        escaped = true;
        let Some(&letter) = text.get(stop + 1) else {
            bad!("bad JSON: a string without its end at byte {}", start);
        };
        at = stop + 2;
        let code = match letter {
            b'"' | b'\\' | b'/' => letter as u32,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => 0x0a,
            b'r' => 0x0d,
            b't' => 0x09,
            b'u' => {
                let mut code = hex4(text, at)?;
                at += 4;
                if (0xd800..0xdc00).contains(&code) && at + 6 < size
                    && text[at] == b'\\' && text[at + 1] == b'u'
                {
                    let second = hex4(text, at + 2)?;
                    if (0xdc00..0xe000).contains(&second) {
                        code = 0x10000 + ((code - 0xd800) << 10) + (second - 0xdc00);
                        at += 6;
                    }
                }
                code
            }
            _ => bad!("bad JSON: an escape that JSON does not have at byte {}", stop),
        };
        if let Some(buffer) = out.as_deref_mut() {
            push_code(code, buffer);
        }
    }
}

/// The value of a string literal (`"..."`, the whole of `literal`).
pub fn unescape(literal: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if literal.first() != Some(&b'"') {
        bad!("a literal that is no string");
    }
    let (end, _) = scan_string(literal, 0, Some(out))?;
    if skip_space(literal, end) != literal.len() {
        bad!("bad JSON: text after a string");
    }
    Ok(())
}

fn digits(text: &[u8], mut at: usize) -> usize {
    while at < text.len() && text[at].is_ascii_digit() {
        at += 1;
    }
    at
}

/// Scan the scalar that starts at `text[start]`: a string, `null`, `true`, `false`,
/// `NaN`, `Infinity`, `-Infinity` or a number. Gives the index after it and its kind.
pub fn scan_scalar(text: &[u8], start: usize) -> Result<(usize, Kind)> {
    let rest = &text[start.min(text.len())..];
    let word = |name: &[u8], kind: Kind| -> Result<(usize, Kind)> {
        if rest.starts_with(name) {
            Ok((start + name.len(), kind))
        } else {
            bad!("bad JSON: no value at byte {}", start)
        }
    };
    match rest.first() {
        Some(b'"') => Ok((scan_string(text, start, None)?.0, Kind::Str)),
        Some(b'n') => word(b"null", Kind::Null),
        Some(b't') => word(b"true", Kind::True),
        Some(b'f') => word(b"false", Kind::False),
        Some(b'N') => word(b"NaN", Kind::Float),
        Some(b'I') => word(b"Infinity", Kind::Float),
        Some(b'-') if rest.get(1) == Some(&b'I') => word(b"-Infinity", Kind::Float),
        Some(_) => {
            let mut at = start;
            if text[at] == b'-' {
                at += 1;
            }
            match text.get(at) {
                Some(b'0') => at += 1,
                Some(b'1'..=b'9') => at = digits(text, at),
                _ => bad!("bad JSON: no value at byte {}", start),
            }
            let mut float = false;
            if text.get(at) == Some(&b'.') && text.get(at + 1).map_or(false, u8::is_ascii_digit) {
                float = true;
                at = digits(text, at + 2);
            }
            if matches!(text.get(at), Some(b'e') | Some(b'E')) {
                let mut after = at + 1;
                if matches!(text.get(after), Some(b'-') | Some(b'+')) {
                    after += 1;
                }
                let end = digits(text, after);
                if end > after {
                    float = true;
                    at = end;
                }
            }
            Ok((at, if float { Kind::Float } else { Kind::Int }))
        }
        None => bad!("bad JSON: no value at byte {}", start),
    }
}

/// A whole number literal (`-?digits`, as `scan_scalar` lets it through) as a value.
fn whole(literal: &[u8]) -> Value {
    let (negative, body) = match literal.first() {
        Some(b'-') => (true, &literal[1..]),
        _ => (false, literal),
    };
    if body.len() > 38 {
        return Value::Big;
    }
    let mut number: i128 = 0;
    for &digit in body {
        number = number * 10 + (digit - b'0') as i128;
    }
    Value::Int(if negative { -number } else { number })
}

/// A non-negative whole number written with digits only, as a list length is.
pub fn plain_size(literal: &[u8]) -> Option<usize> {
    if literal.is_empty() || literal.len() > 18 || (literal.len() > 1 && literal[0] == b'0') {
        return None;
    }
    let mut number = 0usize;
    for &digit in literal {
        if !digit.is_ascii_digit() {
            return None;
        }
        number = number * 10 + (digit - b'0') as usize;
    }
    Some(number)
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Parser<'a> {
    fn string(&mut self) -> Result<Text> {
        let start = self.at;
        let mut value = Vec::new();
        let (end, escaped) = scan_string(self.text, start, Some(&mut value))?;
        self.at = end;
        let lit: Box<[u8]> = self.text[start + 1..end - 1].into();
        Ok(Text { lit, decoded: if escaped { Some(value.into()) } else { None } })
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        let text = self.text;
        match text.get(self.at) {
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'[') => {
                if depth >= JSON_DEPTH {
                    bad!("bad JSON: lists inside each other beyond {} levels", JSON_DEPTH);
                }
                self.at = skip_space(text, self.at + 1);
                let mut items = Vec::new();
                if text.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Value::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.at = skip_space(text, self.at);
                    match text.get(self.at) {
                        Some(b',') => self.at = skip_space(text, self.at + 1),
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Value::List(items));
                        }
                        _ => bad!("bad JSON: a list that does not go on at byte {}", self.at),
                    }
                }
            }
            Some(b'{') => {
                if depth >= JSON_DEPTH {
                    bad!("bad JSON: objects inside each other beyond {} levels", JSON_DEPTH);
                }
                self.at = skip_space(text, self.at + 1);
                let mut pairs = Vec::new();
                if text.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Value::Dict(pairs));
                }
                loop {
                    if text.get(self.at) != Some(&b'"') {
                        bad!("bad JSON: no key at byte {}", self.at);
                    }
                    let key = self.string()?;
                    self.at = skip_space(text, self.at);
                    if text.get(self.at) != Some(&b':') {
                        bad!("bad JSON: no colon at byte {}", self.at);
                    }
                    self.at = skip_space(text, self.at + 1);
                    let value = self.value(depth + 1)?;
                    pairs.push((key, value));
                    self.at = skip_space(text, self.at);
                    match text.get(self.at) {
                        Some(b',') => self.at = skip_space(text, self.at + 1),
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Value::Dict(pairs));
                        }
                        _ => bad!("bad JSON: an object that does not go on at byte {}", self.at),
                    }
                }
            }
            _ => {
                let start = self.at;
                let (end, kind) = scan_scalar(text, start)?;
                self.at = end;
                Ok(match kind {
                    Kind::Null => Value::Null,
                    Kind::True => Value::Bool(true),
                    Kind::False => Value::Bool(false),
                    Kind::Float => Value::Float,
                    Kind::Int => whole(&text[start..end]),
                    Kind::Str => unreachable!("a string is read above"),
                })
            }
        }
    }
}

impl<'a> Parser<'a> {
    /// Read past one value: what `value` reads, refused where `value` refuses it,
    /// and nothing built.
    fn pass(&mut self, depth: usize) -> Result<()> {
        let text = self.text;
        match text.get(self.at) {
            Some(b'"') => {
                self.at = scan_string(text, self.at, None)?.0;
                Ok(())
            }
            Some(b'[') => {
                if depth >= JSON_DEPTH {
                    bad!("bad JSON: lists inside each other beyond {} levels", JSON_DEPTH);
                }
                self.at = skip_space(text, self.at + 1);
                if text.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(());
                }
                loop {
                    self.pass(depth + 1)?;
                    self.at = skip_space(text, self.at);
                    match text.get(self.at) {
                        Some(b',') => self.at = skip_space(text, self.at + 1),
                        Some(b']') => {
                            self.at += 1;
                            return Ok(());
                        }
                        _ => bad!("bad JSON: a list that does not go on at byte {}", self.at),
                    }
                }
            }
            Some(b'{') => {
                if depth >= JSON_DEPTH {
                    bad!("bad JSON: objects inside each other beyond {} levels", JSON_DEPTH);
                }
                self.at = skip_space(text, self.at + 1);
                if text.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(());
                }
                loop {
                    if text.get(self.at) != Some(&b'"') {
                        bad!("bad JSON: no key at byte {}", self.at);
                    }
                    self.at = skip_space(text, scan_string(text, self.at, None)?.0);
                    if text.get(self.at) != Some(&b':') {
                        bad!("bad JSON: no colon at byte {}", self.at);
                    }
                    self.at = skip_space(text, self.at + 1);
                    self.pass(depth + 1)?;
                    self.at = skip_space(text, self.at);
                    match text.get(self.at) {
                        Some(b',') => self.at = skip_space(text, self.at + 1),
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(());
                        }
                        _ => bad!("bad JSON: an object that does not go on at byte {}", self.at),
                    }
                }
            }
            _ => {
                self.at = scan_scalar(text, self.at)?.0;
                Ok(())
            }
        }
    }
}

/// Where the items of the list in `text` are: `parse` of the text from the start of
/// one to its end gives that item. None for a document that is no list. The whole
/// text is read through, so this fails exactly where `parse` of it fails.
pub fn items(text: &[u8]) -> Result<Option<Vec<(usize, usize)>>> {
    check_utf8(text)?;
    let mut parser = Parser { text, at: skip_space(text, 0) };
    let mut found = Vec::new();
    let listed = text.get(parser.at) == Some(&b'[');
    if listed {
        parser.at = skip_space(text, parser.at + 1);
        if text.get(parser.at) == Some(&b']') {
            parser.at += 1;
        } else {
            loop {
                let start = parser.at;
                parser.pass(1)?;
                found.push((start, parser.at));
                parser.at = skip_space(text, parser.at);
                match text.get(parser.at) {
                    Some(b',') => parser.at = skip_space(text, parser.at + 1),
                    Some(b']') => {
                        parser.at += 1;
                        break;
                    }
                    _ => bad!("bad JSON: a list that does not go on at byte {}", parser.at),
                }
            }
        }
    } else {
        parser.pass(0)?;
    }
    if skip_space(text, parser.at) != text.len() {
        bad!("bad JSON: text after the document at byte {}", parser.at);
    }
    Ok(if listed { Some(found) } else { None })
}

/// The document in `text` as a tree. Refuses what `json.loads` refuses.
pub fn parse(text: &[u8]) -> Result<Value> {
    check_utf8(text)?;
    let mut parser = Parser { text, at: skip_space(text, 0) };
    let value = parser.value(0)?;
    if skip_space(text, parser.at) != text.len() {
        bad!("bad JSON: text after the document at byte {}", parser.at);
    }
    Ok(value)
}

/// One token of a document, as `Walker` gives them. A key and a scalar are the bytes
/// of their literal (a string with its quotes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token<'a> {
    OpenDict,
    CloseDict,
    OpenList,
    CloseList,
    Key(&'a [u8]),
    Scalar(&'a [u8], Kind),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Value,
    ValueOrClose,
    Key,
    KeyOrClose,
    CommaOrClose,
    End,
}

/// The tokens of one JSON document in order. No recursion: the open containers are a
/// list of bytes, so a document may nest as deep as it has bytes.
pub struct Walker<'a> {
    text: &'a [u8],
    at: usize,
    open: Vec<u8>,
    expect: Expect,
}

impl<'a> Walker<'a> {
    pub fn new(text: &'a [u8]) -> Walker<'a> {
        Walker { text, at: 0, open: Vec::new(), expect: Expect::Value }
    }

    /// How many containers are open.
    pub fn depth(&self) -> usize {
        self.open.len()
    }

    /// Where the last token ended in the text.
    pub fn at(&self) -> usize {
        self.at
    }

    fn after_value(&mut self) {
        self.expect = if self.open.is_empty() { Expect::End } else { Expect::CommaOrClose };
    }

    fn close(&mut self, token: Token<'a>) -> Token<'a> {
        self.open.pop();
        self.at += 1;
        self.after_value();
        token
    }

    pub fn next(&mut self) -> Result<Option<Token<'a>>> {
        let text = self.text;
        loop {
            self.at = skip_space(text, self.at);
            let byte = text.get(self.at).copied();
            match self.expect {
                Expect::End => {
                    if byte.is_some() {
                        bad!("bad JSON: text after the document at byte {}", self.at);
                    }
                    return Ok(None);
                }
                Expect::Value | Expect::ValueOrClose => {
                    if self.expect == Expect::ValueOrClose && byte == Some(b']') {
                        return Ok(Some(self.close(Token::CloseList)));
                    }
                    match byte {
                        Some(b'{') => {
                            self.open.push(b'{');
                            self.at += 1;
                            self.expect = Expect::KeyOrClose;
                            return Ok(Some(Token::OpenDict));
                        }
                        Some(b'[') => {
                            self.open.push(b'[');
                            self.at += 1;
                            self.expect = Expect::ValueOrClose;
                            return Ok(Some(Token::OpenList));
                        }
                        _ => {
                            let start = self.at;
                            let (end, kind) = scan_scalar(text, start)?;
                            self.at = end;
                            self.after_value();
                            return Ok(Some(Token::Scalar(&text[start..end], kind)));
                        }
                    }
                }
                Expect::Key | Expect::KeyOrClose => {
                    if self.expect == Expect::KeyOrClose && byte == Some(b'}') {
                        return Ok(Some(self.close(Token::CloseDict)));
                    }
                    if byte != Some(b'"') {
                        bad!("bad JSON: no key at byte {}", self.at);
                    }
                    let start = self.at;
                    let (end, _) = scan_string(text, start, None)?;
                    self.at = skip_space(text, end);
                    if text.get(self.at) != Some(&b':') {
                        bad!("bad JSON: no colon at byte {}", self.at);
                    }
                    self.at += 1;
                    self.expect = Expect::Value;
                    return Ok(Some(Token::Key(&text[start..end])));
                }
                Expect::CommaOrClose => {
                    let inside = self.open.last().copied();
                    match (byte, inside) {
                        (Some(b','), Some(b'{')) => {
                            self.at += 1;
                            self.expect = Expect::Key;
                        }
                        (Some(b','), Some(_)) => {
                            self.at += 1;
                            self.expect = Expect::Value;
                        }
                        (Some(b'}'), Some(b'{')) => {
                            return Ok(Some(self.close(Token::CloseDict)));
                        }
                        (Some(b']'), Some(b'[')) => {
                            return Ok(Some(self.close(Token::CloseList)));
                        }
                        _ => bad!("bad JSON: a container that does not go on at byte {}", self.at),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_of(literal: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        unescape(literal, &mut out).unwrap();
        out
    }

    #[test]
    fn utf8_with_surrogates_is_let_through() {
        for good in [&b"plain"[..], "h\u{e9}llo \u{65e5}\u{672c} \u{1f600}".as_bytes(),
                     b"\xed\xa0\x80", b"a\xed\xbf\xbfb", b"\xed\x9f\xbf", b""] {
            assert!(check_utf8(good).is_ok(), "{:?}", good);
        }
        for bad in [&b"\xff"[..], b"\xc0\x80", b"\xc3", b"\xe0\x80\x80", b"\xed\xa0", b"\x80",
                    b"\xf4\x90\x80\x80", b"\xf0\x80\x80\x80", b"\xe2\x28\xa1", b"a\xc3\x28"] {
            assert!(check_utf8(bad).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn strings_are_unescaped_as_python_does() {
        assert_eq!(value_of(br#""plain""#), b"plain");
        assert_eq!(value_of(br#""a\"b\\c\/d""#), b"a\"b\\c/d");
        assert_eq!(value_of(br#""\b\f\n\r\t""#), b"\x08\x0c\n\r\t");
        assert_eq!(value_of(br#""\u0041\u00e9\u65e5""#), "A\u{e9}\u{65e5}".as_bytes());
        // A pair of escapes is one character; a lone one keeps its three bytes.
        assert_eq!(value_of(br#""\ud83d\ude00""#), "\u{1f600}".as_bytes());
        assert_eq!(value_of(br#""\ud83d""#), b"\xed\xa0\xbd");
        assert_eq!(value_of(br#""\ud83dx""#), b"\xed\xa0\xbdx");
        assert_eq!(value_of(br#""\ude00\ud83d""#), b"\xed\xb8\x80\xed\xa0\xbd");
        assert_eq!(value_of(br#""\ud83d\u0041""#), b"\xed\xa0\xbdA");
        // Raw surrogate bytes stay as they are, also two in a row.
        assert_eq!(value_of(b"\"\xed\xa0\xbd\xed\xb8\x80\""), b"\xed\xa0\xbd\xed\xb8\x80");
        for bad in [&br#""\x""#[..], br#""\u12""#, br#""\u12g4""#, b"\"a\nb\"", br#""open"#,
                    br#""a" b"#, br#"plain"#, br#""\"#, br#""\ud83d\uzzzz""#] {
            let mut out = Vec::new();
            assert!(unescape(bad, &mut out).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn scalars_end_where_python_ends_them() {
        let cases: [(&[u8], usize, Kind); 16] = [
            (b"null,", 4, Kind::Null), (b"true]", 4, Kind::True), (b"false", 5, Kind::False),
            (b"NaN", 3, Kind::Float), (b"Infinity}", 8, Kind::Float),
            (b"-Infinity", 9, Kind::Float), (b"0", 1, Kind::Int), (b"-0", 2, Kind::Int),
            (b"12345678901234567890123,", 23, Kind::Int), (b"1.5e+300", 8, Kind::Float),
            (b"1e-05", 5, Kind::Float), (b"-0.0", 4, Kind::Float), (b"1.", 1, Kind::Int),
            (b"1e", 1, Kind::Int), (b"01", 1, Kind::Int), (b"\"a\\\"b\" ", 6, Kind::Str),
        ];
        for (text, end, kind) in cases {
            assert_eq!(scan_scalar(text, 0).unwrap(), (end, kind), "{:?}", text);
        }
        for bad in [&b""[..], b"-", b"nul", b"tru", b".5", b"+1", b"nan", b"inf", b"-I", b"x"] {
            assert!(scan_scalar(bad, 0).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn documents_are_parsed_or_refused() {
        let found = parse(br#" [1, -2, 1.5, "a\tb", null, true, [], {"k": [0]}, 1e3] "#).unwrap();
        let items = found.list().unwrap();
        assert_eq!(items[0], Value::Int(1));
        assert_eq!(items[1], Value::Int(-2));
        assert_eq!(items[2], Value::Float);
        assert_eq!(items[3].text().unwrap().value(), b"a\tb");
        assert_eq!(&*items[3].text().unwrap().lit, br"a\tb");
        assert_eq!(items[4], Value::Null);
        assert_eq!(items[5], Value::Bool(true));
        assert_eq!(items[0].size(), Some(1));
        assert_eq!(items[1].size(), None);
        assert_eq!(items[5].size(), None);
        assert_eq!(parse(b"340282366920938463463374607431768211456").unwrap(), Value::Big);
        assert_eq!(parse(b"18446744073709551615").unwrap().size(), Some(u64::MAX));
        for bad in [&b""[..], b"[1,]", b"[1 2]", b"{\"a\":1,}", b"{a:1}", b"[01]", b"[1.]",
                    b"[1] x", b"\xef\xbb\xbf[]", b"[\"\xff\"]", b"[", b"{\"a\"}", b"[-]", b"nul"] {
            assert!(parse(bad).is_err(), "{:?}", bad);
        }
        let mut deep = vec![b'['; JSON_DEPTH + 2];
        deep.extend(vec![b']'; JSON_DEPTH + 2]);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn the_items_of_a_list_are_where_parse_finds_them() {
        fn message(result: Result<Value>) -> String {
            match result {
                Ok(_) => String::new(),
                Err(error) => format!("{:?}", error),
            }
        }
        let mut deep = vec![b'['; JSON_DEPTH];
        deep.extend(vec![b']'; JSON_DEPTH]);
        let mut deeper = vec![b'['; JSON_DEPTH + 1];
        deeper.extend(vec![b']'; JSON_DEPTH + 1]);
        let mut keyed = b"[".to_vec();
        for _ in 0..JSON_DEPTH {
            keyed.extend_from_slice(b"{\"k\":");
        }
        keyed.extend_from_slice(b"1");
        keyed.extend(vec![b'}'; JSON_DEPTH]);
        keyed.push(b']');
        let documents: Vec<&[u8]> = vec![
            b"[]", b" [ ] ", b"[1]", br#" [1, -2, 1.5, "a\tb", null, true, [], {"k": [0]}, 1e3] "#,
            br#"[["a",0,["b","c"]],[{"x":{"y":[1,2,{"z":null}]}}], "s" ,[ ] ,{ }]"#,
            br#"["\ud83d\ude00", "\u00e9", "a\"b", "[", "]", ",", "{\"k\":1}"]"#,
            b"[\"\xed\xa0\x80\"]", b"[NaN, Infinity, -Infinity, 0, -0, 1E5, 2e-3]",
            b"7", b"\"text\"", b"{\"a\": [1, 2]}", b"null", b" {} ",
            b"", b"[1,]", b"[1 2]", b"[,1]", b"[1,,2]", b"{\"a\":1,}", b"{a:1}", b"[01]", b"[1.]",
            b"[1] x", b"[1]]", b"\xef\xbb\xbf[]", b"[\"\xff\"]", b"[", b"[[1]", b"{\"a\"}",
            b"[{\"a\" 1}]", b"[{\"a\":}]", b"[{1:2}]", b"[-]", b"nul", b"[nul]", b"[\"a]",
            b"[\"a\\x\"]", b"[\"a\nb\"]", b"[\"\\u12\"]", b"[1}", b"{\"a\":1]", b"1 2",
            &deep, &deeper, &keyed,
        ];
        for text in documents {
            let whole = parse(text);
            let listed = items(text);
            match (&whole, &listed) {
                (Ok(Value::List(values)), Ok(Some(spans))) => {
                    assert_eq!(values.len(), spans.len(), "{:?}", text);
                    for (value, &(start, end)) in values.iter().zip(spans) {
                        assert_eq!(&parse(&text[start..end]).unwrap(), value, "{:?}", text);
                    }
                }
                (Ok(value), Ok(None)) => assert!(value.list().is_none(), "{:?}", text),
                (Err(_), Err(error)) => {
                    assert_eq!(message(whole), format!("{:?}", error), "{:?}", text);
                }
                _ => panic!("parse and items differ on {:?}", text),
            }
        }
        assert!(parse(&deep).is_ok() && parse(&deeper).is_err() && parse(&keyed).is_err());
    }

    #[test]
    fn a_walk_gives_every_token() {
        let text = br#"{"a":[1,{"b":"x"},[]],"c":{},"d":null}"#;
        let mut walker = Walker::new(text);
        let mut seen = Vec::new();
        while let Some(token) = walker.next().unwrap() {
            seen.push(match token {
                Token::OpenDict => "{".to_string(),
                Token::CloseDict => "}".to_string(),
                Token::OpenList => "[".to_string(),
                Token::CloseList => "]".to_string(),
                Token::Key(key) => format!("k{}", String::from_utf8_lossy(key)),
                Token::Scalar(value, _) => format!("v{}", String::from_utf8_lossy(value)),
            });
        }
        assert_eq!(seen.join(" "),
                   "{ k\"a\" [ v1 { k\"b\" v\"x\" } [ ] ] k\"c\" { } k\"d\" vnull }");
        for bad in [&b"{\"a\":1,}"[..], b"[1,]", b"[1 2]", b"{\"a\" 1}", b"[1]]", b"{1:2}", b"",
                    b"[", b"{\"a\":}"] {
            let mut walker = Walker::new(bad);
            let mut failed = false;
            loop {
                match walker.next() {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            assert!(failed, "{:?}", bad);
        }
        // Deeper than any recursion would go.
        let mut deep = vec![b'['; 200_000];
        deep.extend(vec![b']'; 200_000]);
        let mut walker = Walker::new(&deep);
        let mut count = 0;
        while walker.next().unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, 400_000);
    }

    #[test]
    fn list_lengths_are_plain_numbers() {
        assert_eq!(plain_size(b"0"), Some(0));
        assert_eq!(plain_size(b"1234"), Some(1234));
        for bad in [&b""[..], b"-1", b"1.0", b"01", b"true", b"1e3", b"\"1\""] {
            assert_eq!(plain_size(bad), None, "{:?}", bad);
        }
    }
}
