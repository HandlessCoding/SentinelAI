use crate::numbers::{nanoseconds, unsigned};
use serde::Serialize;
use serde_json::value::RawValue;
use std::{collections::HashMap, net::IpAddr};
use unicode_general_category::{GeneralCategory as Category, get_general_category};

const COUNTERS: [&str; 7] = [
    "orig_pkts",
    "resp_pkts",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "orig_bytes",
    "resp_bytes",
    "missed_bytes",
];
const MAX: u64 = i64::MAX as u64;

#[derive(Serialize)]
pub struct Flow {
    uid: String,
    timestamp_ns: String,
    proto: String,
    duration_ns: Option<String>,
    conn_state: Option<String>,
    service: Option<String>,
    history: Option<String>,
    orig_host: Option<String>,
    orig_port: Option<u16>,
    resp_host: Option<String>,
    resp_port: Option<u16>,
    orig_pkts: Option<String>,
    resp_pkts: Option<String>,
    orig_ip_bytes: Option<String>,
    resp_ip_bytes: Option<String>,
    orig_bytes: Option<String>,
    resp_bytes: Option<String>,
    missed_bytes: Option<String>,
}

fn optional<T>(
    row: &HashMap<String, &RawValue>,
    key: &str,
    decode: impl FnOnce(&str) -> Option<T>,
) -> Result<Option<T>, ()> {
    match row.get(key).map(|v| v.get()) {
        None | Some("null") => Ok(None),
        Some(raw) if raw.starts_with('"') && string(raw).as_deref() == Some("-") => Ok(None),
        Some(raw) => decode(raw).map(Some).ok_or(()),
    }
}

fn string(raw: &str) -> Option<String> {
    serde_json::from_str(raw).ok()
}

fn text(raw: &str) -> Option<String> {
    let value = string(raw)?;
    (value.chars().count() <= 1024
        && value
            .chars()
            .any(|c| !c.is_whitespace() && !matches!(c, '\u{001c}'..='\u{001f}')))
    .then_some(value)
}

fn printable(raw: &str) -> Option<String> {
    let value = text(raw)?;
    value
        .chars()
        .all(|c| {
            c == ' '
                || !matches!(
                    get_general_category(c),
                    Category::Control
                        | Category::Format
                        | Category::Unassigned
                        | Category::PrivateUse
                        | Category::Surrogate
                        | Category::SpaceSeparator
                        | Category::LineSeparator
                        | Category::ParagraphSeparator
                )
        })
        .then_some(value)
}

fn address(raw: &str) -> Option<String> {
    let ip = string(raw)?.parse::<IpAddr>().ok()?;
    // CPython 3.12.3 spells mapped addresses in hexadecimal.
    if let IpAddr::V6(v6) = ip
        && v6.to_ipv4_mapped().is_some()
    {
        let segments = v6.segments();
        return Some(format!("::ffff:{:x}:{:x}", segments[6], segments[7]));
    }
    Some(ip.to_string())
}

pub fn parse(bytes: &[u8]) -> Result<(Flow, Vec<&'static str>), ()> {
    let source = std::str::from_utf8(bytes).map_err(|_| ())?;
    let row: HashMap<String, &RawValue> = serde_json::from_str(source).map_err(|_| ())?;
    let uid = string(row.get("uid").ok_or(())?.get()).ok_or(())?;
    if !(1..=128).contains(&uid.len()) || !uid.bytes().all(|v| v.is_ascii_alphanumeric()) {
        return Err(());
    }
    let timestamp_ns = nanoseconds(row.get("ts").ok_or(())?.get(), false)
        .ok_or(())?
        .to_string();
    let proto = optional(&row, "proto", text)?.ok_or(())?;
    if !matches!(proto.as_str(), "tcp" | "udp" | "icmp" | "unknown_transport") {
        return Err(());
    }

    let mut missing = Vec::new();
    macro_rules! take {
        ($source:literal, $name:literal, $parser:expr) => {{
            let value = optional(&row, $source, $parser)?;
            if value.is_none() {
                missing.push($name);
            }
            value
        }};
    }
    let duration_ns = take!("duration", "duration_ns", |r| nanoseconds(r, true)
        .map(|n| n.to_string()));
    let conn_state = take!("conn_state", "conn_state", |r| text(r)
        .filter(|s| (1..=24).contains(&s.len())
            && s.bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')));
    let service = take!("service", "service", printable);
    let history = take!("history", "history", printable);
    let orig_host = take!("id.orig_h", "orig_host", address);
    let orig_port = take!("id.orig_p", "orig_port", |r| unsigned(r, 65_535)
        .and_then(|n| u16::try_from(n).ok()));
    let resp_host = take!("id.resp_h", "resp_host", address);
    let resp_port = take!("id.resp_p", "resp_port", |r| unsigned(r, 65_535)
        .and_then(|n| u16::try_from(n).ok()));
    let mut counter = |name: &'static str| {
        let value = optional(&row, name, |r| unsigned(r, MAX).map(|n| n.to_string()))?;
        if value.is_none() {
            missing.push(name);
        }
        Ok(value)
    };
    let flow = Flow {
        uid,
        timestamp_ns,
        proto,
        duration_ns,
        conn_state,
        service,
        history,
        orig_host,
        orig_port,
        resp_host,
        resp_port,
        orig_pkts: counter(COUNTERS[0])?,
        resp_pkts: counter(COUNTERS[1])?,
        orig_ip_bytes: counter(COUNTERS[2])?,
        resp_ip_bytes: counter(COUNTERS[3])?,
        orig_bytes: counter(COUNTERS[4])?,
        resp_bytes: counter(COUNTERS[5])?,
        missed_bytes: counter(COUNTERS[6])?,
    };
    Ok((flow, missing))
}
