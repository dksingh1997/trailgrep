//! The literals of numbers that a chunk keeps as integers, spelled as Python spells
//! them: whole numbers, decimals (`repr(float)`) and timestamps.

use std::io::Write;

use crate::bad;
use crate::error::Result;
use crate::json::Value;

/// How the integers of a number node are spelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Form {
    /// `["i"]`: whole numbers.
    Whole,
    /// `["f", digits]`: the integer is the value times `10**digits`.
    Decimal(u32),
    /// `["t", digits, mark, tail]`: `10**-digits` seconds since 1970, written as
    /// `"YYYY-MM-DD<mark>hh:mm:ss[.<digits>]<tail>"`.
    Stamp { digits: u32, mark: Box<[u8]>, tail: Box<[u8]> },
    /// A form this code does not know: an error when its text is asked for.
    Unknown,
}

impl Form {
    /// The form a directory entry names. Nothing is refused here: as in Python, a
    /// form that cannot be spelled is an error when it is first spelled.
    pub fn read(entry: &[Value]) -> Form {
        let kind = match entry.first().and_then(Value::text) {
            Some(text) => text.value(),
            None => return Form::Unknown,
        };
        if kind == b"i" {
            return Form::Whole;
        }
        let digits = match entry.get(1) {
            Some(Value::Int(number)) if (0..=18).contains(number) => *number as u32,
            _ => return Form::Unknown,
        };
        if kind == b"f" {
            return Form::Decimal(digits);
        }
        if kind != b"t" {
            return Form::Unknown;
        }
        match (entry.get(2).and_then(Value::text), entry.get(3).and_then(Value::text)) {
            (Some(mark), Some(tail)) => Form::Stamp {
                digits,
                mark: mark.value().into(),
                tail: tail.value().into(),
            },
            _ => Form::Unknown,
        }
    }
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
pub fn days_of(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month <= 2 { 9 } else { -3 }) + 2) / 5 + day - 1;
    era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468
}

/// The date that many days after 1970-01-01: (year, month, day).
pub fn date_of(days: i64) -> (i64, i64, i64) {
    let days = days + 719468;
    let era = days.div_euclid(146097);
    let of_era = days - era * 146097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36524 - of_era / 146096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let turned = (5 * of_year + 2) / 153;
    let month = if turned < 10 { turned + 3 } else { turned - 9 };
    (year_of_era + era * 400 + if month <= 2 { 1 } else { 0 }, month,
     of_year - (153 * turned + 2) / 5 + 1)
}

const POWERS: [u64; 19] = [
    1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000,
    10_000_000_000, 100_000_000_000, 1_000_000_000_000, 10_000_000_000_000,
    100_000_000_000_000, 1_000_000_000_000_000, 10_000_000_000_000_000,
    100_000_000_000_000_000, 1_000_000_000_000_000_000,
];

/// Append a number that is not negative, with zeros in front up to `width` digits.
fn push_padded(out: &mut Vec<u8>, mut number: u64, width: usize) {
    let mut digits = [b'0'; 20];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            break;
        }
    }
    let used = digits.len() - at;
    for _ in used..width {
        out.push(b'0');
    }
    out.extend_from_slice(&digits[at..]);
}

/// Append a whole number as `str(int)` writes it.
pub fn push_whole(out: &mut Vec<u8>, number: i64) {
    if number < 0 {
        out.push(b'-');
    }
    push_padded(out, number.unsigned_abs(), 1);
}

/// Is `value` (positive and finite) exactly `odd * 10**power / 2`, for an odd number?
fn is_half(value: f64, odd: u128, power: i32) -> bool {
    let bits = value.to_bits();
    let raw = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    // value == mantissa * 2**exponent
    let (mut mantissa, mut exponent) = if raw == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), raw - 1075)
    };
    if mantissa == 0 {
        return false;
    }
    let spare = mantissa.trailing_zeros() as i32;
    mantissa >>= spare;
    exponent += spare;
    // 2 * value == mantissa * 2**(exponent + 1), with an odd mantissa, and
    // odd * 10**power == odd * 5**power * 2**power.
    if exponent + 1 != power || power.unsigned_abs() > 27 {
        return false;
    }
    let fives = 5u128.pow(power.unsigned_abs());
    if power >= 0 {
        odd.checked_mul(fives) == Some(mantissa as u128)
    } else {
        (mantissa as u128).checked_mul(fives) == Some(odd)
    }
}

/// The shortest digits that read back as `value` can be two numbers that are equally
/// far from it. `repr` of Python takes the one with an even last digit, the
/// formatting of Rust the larger one: make the digits those of Python. `digits` are
/// `d1 d2 ... dn` of `d1.d2...dn * 10**exponent`.
fn settle_tie(digits: &mut [u8], exponent: i32, value: f64) {
    let count = digits.len();
    let last = digits[count - 1];
    if count > 17 || !last.is_ascii_digit() || (last - b'0') % 2 == 0 {
        return;
    }
    let whole = digits.iter().fold(0u128, |sum, &digit| sum * 10 + (digit - b'0') as u128);
    let power = exponent - (count as i32 - 1);
    let other = if is_half(value, 2 * whole - 1, power) {
        last - 1
    } else if last < b'9' && is_half(value, 2 * whole + 1, power) {
        last + 1
    } else {
        return;
    };
    // The other one is as near; it is taken when it reads back as the same double
    // (below a power of two the doubles are closer together than above it).
    let mut text = [0u8; 40];
    let size = {
        let mut cursor = &mut text[..];
        let _ = cursor.write_all(&digits[..count - 1]);
        let _ = cursor.write_all(&[other]);
        let _ = write!(cursor, "e{}", power);
        40 - cursor.len()
    };
    let read = std::str::from_utf8(&text[..size]).ok().and_then(|text| text.parse::<f64>().ok());
    if read.map(f64::to_bits) == Some(value.to_bits()) {
        digits[count - 1] = other;
    }
}

/// Append `repr(value)` of a Python float that is finite: the shortest digits that
/// read back as the same double (of two that are equally near, the one with an even
/// last digit); positional when the decimal exponent is in [-4, 16), with `.0` on a
/// whole value; else `d.ddde+XX` with two exponent digits or more.
pub fn push_float(out: &mut Vec<u8>, value: f64) {
    if value.is_nan() {
        out.extend_from_slice(b"NaN");
        return;
    }
    if value.is_infinite() {
        out.extend_from_slice(if value > 0.0 { &b"Infinity"[..] } else { &b"-Infinity"[..] });
        return;
    }
    if value.is_sign_negative() {
        out.push(b'-');
    }
    // `{:e}` gives the shortest digits that round-trip: `d[.ddd]e[-]x`.
    let mut text = [0u8; 40];
    let size = {
        let mut cursor = &mut text[..];
        let _ = write!(cursor, "{:e}", value.abs());
        40 - cursor.len()
    };
    let text = &text[..size];
    let split = text.iter().position(|&byte| byte == b'e').unwrap_or(size);
    let mut digits = [0u8; 24];
    let mut count = 0;
    for &byte in &text[..split] {
        if byte != b'.' && count < digits.len() {
            digits[count] = byte;
            count += 1;
        }
    }
    let mut exponent: i32 = 0;
    let mut negative = false;
    for &byte in &text[(split + 1).min(size)..] {
        if byte == b'-' {
            negative = true;
        } else {
            exponent = exponent * 10 + (byte - b'0') as i32;
        }
    }
    if negative {
        exponent = -exponent;
    }
    if count > 0 {
        settle_tie(&mut digits[..count], exponent, value.abs());
    }
    let digits = &digits[..count];
    if (-4..16).contains(&exponent) {
        let point = exponent + 1;               // digits before the decimal point
        if point <= 0 {
            out.extend_from_slice(b"0.");
            for _ in point..0 {
                out.push(b'0');
            }
            out.extend_from_slice(digits);
        } else if point as usize >= count {
            out.extend_from_slice(digits);
            for _ in count..point as usize {
                out.push(b'0');
            }
            out.extend_from_slice(b".0");
        } else {
            out.extend_from_slice(&digits[..point as usize]);
            out.push(b'.');
            out.extend_from_slice(&digits[point as usize..]);
        }
    } else {
        out.push(digits[0]);
        if count > 1 {
            out.push(b'.');
            out.extend_from_slice(&digits[1..]);
        }
        out.push(b'e');
        out.push(if exponent < 0 { b'-' } else { b'+' });
        push_padded(out, exponent.unsigned_abs() as u64, 2);
    }
}

/// `number / 10**digits` as Python divides two integers: the double nearest to the
/// exact quotient.
pub fn quotient(number: i64, digits: u32) -> f64 {
    if number.unsigned_abs() <= 1 << 53 {
        // Both are doubles exactly (a power of ten up to 10**22 is), and the division
        // of two doubles is rounded correctly.
        return number as f64 / POWERS[digits as usize] as f64;
    }
    // Beyond 2**53 the integer is no double: let the decimal parser round once.
    let text = format!("{}e-{}", number, digits);
    text.parse::<f64>().unwrap_or(f64::NAN)
}

/// Spells numbers one by one into a buffer of lines.
pub struct Speller<'a> {
    form: &'a Form,
    scale: i64,
    last: Option<i64>,
    head: Vec<u8>,
}

impl<'a> Speller<'a> {
    pub fn new(form: &'a Form) -> Result<Speller<'a>> {
        let scale = match form {
            Form::Whole => 1,
            Form::Decimal(digits) | Form::Stamp { digits, .. } => POWERS[*digits as usize] as i64,
            Form::Unknown => bad!("a number form that this code does not know"),
        };
        Ok(Speller { form, scale, last: None, head: Vec::new() })
    }

    /// Append the literal of one number (no newline).
    pub fn push(&mut self, out: &mut Vec<u8>, number: i64) {
        match self.form {
            Form::Whole | Form::Unknown => push_whole(out, number),
            Form::Decimal(digits) => push_float(out, quotient(number, *digits)),
            Form::Stamp { digits, mark, tail } => {
                let second = number.div_euclid(self.scale);
                if self.last != Some(second) {
                    // Timestamps come in runs of one second: its text is kept.
                    let days = second.div_euclid(86400);
                    let rest = second.rem_euclid(86400) as u64;
                    let (year, month, day) = date_of(days);
                    self.head.clear();
                    self.head.push(b'"');
                    if year < 0 {
                        // `%04d` counts the sign as one of the four characters.
                        self.head.push(b'-');
                        push_padded(&mut self.head, year.unsigned_abs(), 3);
                    } else {
                        push_padded(&mut self.head, year as u64, 4);
                    }
                    self.head.push(b'-');
                    push_padded(&mut self.head, month as u64, 2);
                    self.head.push(b'-');
                    push_padded(&mut self.head, day as u64, 2);
                    self.head.extend_from_slice(mark);
                    push_padded(&mut self.head, rest / 3600, 2);
                    self.head.push(b':');
                    push_padded(&mut self.head, rest % 3600 / 60, 2);
                    self.head.push(b':');
                    push_padded(&mut self.head, rest % 60, 2);
                    self.last = Some(second);
                }
                out.extend_from_slice(&self.head);
                if *digits > 0 {
                    out.push(b'.');
                    push_padded(out, number.rem_euclid(self.scale) as u64, *digits as usize);
                }
                out.extend_from_slice(tail);
                out.push(b'"');
            }
        }
    }
}

/// The literals of `numbers`, one per line, and where each ends in the text (the
/// index of its newline, or of the end for the last one).
pub fn spell(form: &Form, numbers: &[i64]) -> Result<(Vec<u8>, Vec<u32>)> {
    let mut speller = Speller::new(form)?;
    let mut text = Vec::new();
    if text.try_reserve(numbers.len().saturating_mul(8)).is_err() {
        return Err(crate::error::corrupt("not enough memory to spell a column of numbers"));
    }
    let mut ends = crate::error::room(numbers.len())?;
    for (at, &number) in numbers.iter().enumerate() {
        if at > 0 {
            text.push(b'\n');
        }
        speller.push(&mut text, number);
        if text.len() > u32::MAX as usize {
            return Err(crate::error::declined("a column of numbers of more than 4 GiB of text"));
        }
        ends.push(text.len() as u32);
    }
    Ok((text, ends))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn float(value: f64) -> String {
        let mut out = Vec::new();
        push_float(&mut out, value);
        String::from_utf8(out).unwrap()
    }

    fn lines(form: &Form, numbers: &[i64]) -> String {
        String::from_utf8(spell(form, numbers).unwrap().0).unwrap()
    }

    #[test]
    fn dates_go_both_ways() {
        assert_eq!(date_of(0), (1970, 1, 1));
        assert_eq!(date_of(-1), (1969, 12, 31));
        assert_eq!(date_of(19782), (2024, 2, 29));
        assert_eq!(date_of(-719468), (0, 3, 1));
        assert_eq!(date_of(-719528), (0, 1, 1));
        assert_eq!(date_of(-719529), (-1, 12, 31));
        assert_eq!(date_of(2932896), (9999, 12, 31));
        assert_eq!(date_of(2932897), (10000, 1, 1));
        for days in (-800_000..3_000_000).step_by(997) {
            let (year, month, day) = date_of(days);
            assert!((1..=12).contains(&month) && (1..=31).contains(&day));
            assert_eq!(days_of(year, month, day), days);
        }
        assert_eq!(days_of(2026, 12, 20), 20807);
    }

    #[test]
    fn floats_are_written_as_python_writes_them() {
        let cases: [(f64, &str); 28] = [
            (0.0, "0.0"), (-0.0, "-0.0"), (1.0, "1.0"), (-1.5, "-1.5"), (0.1, "0.1"),
            (100.0, "100.0"), (1e15, "1000000000000000.0"), (1e16, "1e+16"),
            (1.5e16, "1.5e+16"), (9999999999999998.0, "9999999999999998.0"),
            (0.0001, "0.0001"), (0.00012, "0.00012"), (0.00001, "1e-05"),
            (1.234e-7, "1.234e-07"), (1e22, "1e+22"), (1e100, "1e+100"),
            (1.7976931348623157e308, "1.7976931348623157e+308"), (5e-324, "5e-324"),
            (2.2250738585072014e-308, "2.2250738585072014e-308"),
            (123456789.12345679, "123456789.12345679"), (0.30000000000000004,
                                                         "0.30000000000000004"),
            (1331901005.51, "1331901005.51"), (3.141592653589793, "3.141592653589793"),
            (1.2345678901234568e17, "1.2345678901234568e+17"), (12345678.9, "12345678.9"),
            (0.001, "0.001"), (123456789012345.67, "123456789012345.67"), (2.5e-5, "2.5e-05"),
        ];
        for (value, text) in cases {
            assert_eq!(float(value), text);
        }
        // Two shortest spellings that are equally near: the even last digit, when it
        // reads back as the same double.
        let ties: [(f64, &str); 8] = [
            (900719925474099.25, "900719925474099.2"), (-900719925474099.25, "-900719925474099.2"),
            (1125899906842624.25, "1125899906842624.2"), (1125899906842624.75, "1125899906842624.8"),
            (562949953421312.375, "562949953421312.4"), (562949953421312.125, "562949953421312.1"),
            (5.9604644775390625e-08, "5.960464477539063e-08"), (2.5, "2.5"),
        ];
        for (value, text) in ties {
            assert_eq!(float(value), text);
        }
        assert_eq!(float(f64::NAN), "NaN");
        assert_eq!(float(f64::INFINITY), "Infinity");
        assert_eq!(float(f64::NEG_INFINITY), "-Infinity");
    }

    #[test]
    fn quotients_are_rounded_once() {
        assert_eq!(quotient(125, 2), 1.25);
        assert_eq!(quotient(-5, 1), -0.5);
        assert_eq!(quotient(0, 9), 0.0);
        assert_eq!(quotient(1, 18), 1e-18);
        assert_eq!(quotient(i64::MAX, 0), 9.223372036854776e18);
        assert_eq!(quotient(i64::MIN, 0), -9.223372036854776e18);
        // 2**53 + 1 over ten: the double nearest to 900719925474099.3
        assert_eq!(quotient(9007199254740993, 1), 900719925474099.2);
        assert_eq!(quotient(9007199254740993, 18), 0.009007199254740993);
        assert_eq!(quotient(-9223372036854775807, 3), -9223372036854776.0);
    }

    #[test]
    fn numbers_are_spelled_in_every_form() {
        assert_eq!(lines(&Form::Whole, &[0, -1, 12, i64::MAX, i64::MIN]),
                   "0\n-1\n12\n9223372036854775807\n-9223372036854775808");
        assert_eq!(lines(&Form::Whole, &[]), "");
        assert_eq!(lines(&Form::Decimal(2), &[125, -5, 0, 100, 1]), "1.25\n-0.05\n0.0\n1.0\n0.01");
        assert_eq!(lines(&Form::Decimal(0), &[7, 10_000_000_000_000_000]), "7.0\n1e+16");
        let zulu = Form::Stamp { digits: 3, mark: (*b"T").into(), tail: (*b"Z").into() };
        assert_eq!(lines(&zulu, &[1797760800250, 1797760800999, 0, -1]),
                   "\"2026-12-20T10:00:00.250Z\"\n\"2026-12-20T10:00:00.999Z\"\n\
                    \"1970-01-01T00:00:00.000Z\"\n\"1969-12-31T23:59:59.999Z\"");
        let plain = Form::Stamp { digits: 0, mark: (*b" ").into(), tail: (*b"+05:30").into() };
        assert_eq!(lines(&plain, &[86399, 86400]),
                   "\"1970-01-01 23:59:59+05:30\"\n\"1970-01-02 00:00:00+05:30\"");
        // Years outside four digits are written as `%04d` writes them.
        assert_eq!(lines(&plain, &[-62198755200, 253402300800, -62135596800 - 86400]),
                   "\"-001-01-01 00:00:00+05:30\"\n\"10000-01-01 00:00:00+05:30\"\n\
                    \"0000-12-31 00:00:00+05:30\"");
        assert!(spell(&Form::Unknown, &[1]).is_err());
        let (text, ends) = spell(&Form::Whole, &[5, 66, 777]).unwrap();
        assert_eq!(text, b"5\n66\n777");
        assert_eq!(ends, vec![1, 4, 8]);
    }

    #[test]
    fn forms_are_read_from_a_directory() {
        let read = |text: &[u8]| Form::read(crate::json::parse(text).unwrap().list().unwrap());
        assert_eq!(read(br#"["i"]"#), Form::Whole);
        assert_eq!(read(br#"["i", 5]"#), Form::Whole);
        assert_eq!(read(br#"["f", 3]"#), Form::Decimal(3));
        assert_eq!(read(br#"["t", 0, "T", ""]"#),
                   Form::Stamp { digits: 0, mark: (*b"T").into(), tail: (*b"").into() });
        for bad in [&br#"["f"]"#[..], br#"["f", 19]"#, br#"["f", -1]"#, br#"["f", true]"#,
                    br#"["t", 3]"#, br#"["t", 3, "T"]"#, br#"["t", 3, 1, "Z"]"#, br#"["x", 1]"#,
                    br#"[1]"#, br#"["f", 1.0]"#] {
            assert_eq!(read(bad), Form::Unknown, "{:?}", bad);
        }
    }
}
