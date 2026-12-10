//! Providers ported from the PHP package: Cloudflare, IPStack, IPGeolocation,
//! and IP2Location.io.

mod cloudflare;
mod ip2locationio;
mod ipgeolocation;
mod ipstack;

pub use cloudflare::Cloudflare;
pub use ip2locationio::Ip2LocationIo;
pub use ipgeolocation::IpGeolocation;
pub use ipstack::IpStack;

use serde_json::Value;

/// Walk a JSON path, returning the value when every key exists.
pub(crate) fn at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |node, key| node.get(*key))
}

/// Read a string at `path`.
pub(crate) fn string_at(value: &Value, path: &[&str]) -> Option<String> {
    at(value, path).and_then(|v| v.as_str()).map(str::to_string)
}

/// Read a number at `path`, accepting numeric strings too.
pub(crate) fn number_at(value: &Value, path: &[&str]) -> Option<f64> {
    at(value, path).and_then(|v| {
        v.as_f64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}

/// Read a boolean at `path`.
pub(crate) fn bool_at(value: &Value, path: &[&str]) -> Option<bool> {
    at(value, path).and_then(|v| v.as_bool())
}

/// Read a value that may be a string or a number (e.g. an ASN).
pub(crate) fn stringish_at(value: &Value, path: &[&str]) -> Option<String> {
    match at(value, path)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Read a string, treating `"-"` and empty strings as absent.
pub(crate) fn clean_string_at(value: &Value, path: &[&str]) -> Option<String> {
    string_at(value, path).filter(|s| !s.is_empty() && s != "-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_read_nested_values() {
        let v = serde_json::json!({
            "a": { "b": "x", "n": 5, "ns": "6", "flag": true, "dash": "-" }
        });
        assert_eq!(string_at(&v, &["a", "b"]), Some("x".into()));
        assert_eq!(number_at(&v, &["a", "n"]), Some(5.0));
        assert_eq!(number_at(&v, &["a", "ns"]), Some(6.0));
        assert_eq!(bool_at(&v, &["a", "flag"]), Some(true));
        assert_eq!(clean_string_at(&v, &["a", "dash"]), None);
        assert_eq!(string_at(&v, &["a", "missing"]), None);
    }
}
