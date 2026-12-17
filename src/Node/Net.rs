pub fn isIPImpl(value: &str) -> i64 {
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => 4,
        Ok(std::net::IpAddr::V6(_)) => 6,
        Err(_) => 0,
    }
}

pub fn isIPv4(value: &str) -> bool {
    value.parse::<std::net::Ipv4Addr>().is_ok()
}

pub fn isIPv6(value: &str) -> bool {
    value.parse::<std::net::Ipv6Addr>().is_ok()
}
