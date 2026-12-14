#[cfg(any(target_os = "linux", target_os = "windows", test))]
use std::collections::HashMap;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::client::acl::TargetAcl;
use crate::common::canonicalize_ip;
use crate::proto::{DiscoveredService, MAX_DISCOVERED_SERVICES, Proto};

/// Noisy local OS/LAN broadcast UDP ports that should not clutter forwarding propositions.
const IGNORED_UDP_PORTS: &[u16] = &[68, 137, 138, 1900, 5353, 5355];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawListeningSocket {
    pub proto: Proto,
    pub local_ip: IpAddr,
    pub port: u16,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
}

/// Discover locally running listening services on this client machine.
///
/// This function ONLY inspects the local OS socket table (`/proc/net/*` on Linux,
/// `netstat -ano` on Windows). It never probes or scans any other network device.
pub fn discover_local_services(acl: &TargetAcl, include_udp: bool) -> Vec<DiscoveredService> {
    let raw = collect_local_listening_sockets(include_udp);
    build_propositions(raw, acl)
}

#[cfg(target_os = "linux")]
fn collect_local_listening_sockets(include_udp: bool) -> Vec<RawListeningSocket> {
    let mut entries: Vec<(Proto, IpAddr, u16, u64)> = Vec::new();

    if let Ok(text) = std::fs::read_to_string("/proc/net/tcp") {
        entries.extend(parse_proc_net_table(&text, Proto::Tcp, false));
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/tcp6") {
        entries.extend(parse_proc_net_table(&text, Proto::Tcp, true));
    }
    if include_udp {
        if let Ok(text) = std::fs::read_to_string("/proc/net/udp") {
            entries.extend(parse_proc_net_table(&text, Proto::Udp, false));
        }
        if let Ok(text) = std::fs::read_to_string("/proc/net/udp6") {
            entries.extend(parse_proc_net_table(&text, Proto::Udp, true));
        }
    }

    let wanted_inodes: HashSet<u64> = entries
        .iter()
        .map(|(_, _, _, inode)| *inode)
        .filter(|inode| *inode != 0)
        .collect();
    let inode_map = resolve_linux_socket_inodes(&wanted_inodes);

    entries
        .into_iter()
        .map(|(proto, local_ip, port, inode)| {
            let (pid, process_name) = inode_map
                .get(&inode)
                .map(|(p, name)| (Some(*p), Some(name.clone())))
                .unwrap_or((None, None));
            RawListeningSocket {
                proto,
                local_ip,
                port,
                pid,
                process_name,
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn resolve_linux_socket_inodes(wanted: &HashSet<u64>) -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    if wanted.is_empty() {
        return map;
    }

    let Ok(proc_dir) = std::fs::read_dir("/proc") else {
        return map;
    };

    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };

        let mut comm_cache: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = link.to_str() else {
                continue;
            };
            let Some(rest) = target.strip_prefix("socket:[") else {
                continue;
            };
            let Some(inode_str) = rest.strip_suffix(']') else {
                continue;
            };
            let Ok(inode) = inode_str.parse::<u64>() else {
                continue;
            };
            if !wanted.contains(&inode) || map.contains_key(&inode) {
                continue;
            }

            let comm = comm_cache.get_or_insert_with(|| {
                std::fs::read_to_string(entry.path().join("comm"))
                    .map(|s| s.trim().to_owned())
                    .unwrap_or_default()
            });
            if !comm.is_empty() {
                map.insert(inode, (pid, comm.clone()));
            }
        }

        if map.len() == wanted.len() {
            break;
        }
    }

    map
}

#[cfg(target_os = "windows")]
fn collect_local_listening_sockets(include_udp: bool) -> Vec<RawListeningSocket> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let netstat_out = Command::new("netstat")
        .arg("-ano")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let Ok(output) = netstat_out else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);

    let pid_names = Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_windows_tasklist_csv(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();

    parse_windows_netstat_ano(&text, include_udp, &pid_names)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn collect_local_listening_sockets(_include_udp: bool) -> Vec<RawListeningSocket> {
    Vec::new()
}

/// Parse Linux `/proc/net/{tcp,tcp6,udp,udp6}` text into `(proto, local_ip, port, inode)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_net_table(
    text: &str,
    proto: Proto,
    is_ipv6: bool,
) -> Vec<(Proto, IpAddr, u16, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let local_raw = cols[1];
        let remote_raw = cols[2];
        let state = cols[3];
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        let is_listening = match proto {
            Proto::Tcp => state.eq_ignore_ascii_case("0A"),
            Proto::Udp => {
                if !state.eq_ignore_ascii_case("07") {
                    false
                } else {
                    match parse_proc_addr(remote_raw, is_ipv6) {
                        Some((rem_ip, rem_port)) => rem_port == 0 && rem_ip.is_unspecified(),
                        None => false,
                    }
                }
            }
            Proto::Both => false,
        };
        if !is_listening {
            continue;
        }

        if let Some((ip, port)) = parse_proc_addr(local_raw, is_ipv6)
            && port > 0
        {
            out.push((proto, ip, port, inode));
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_addr(raw: &str, is_ipv6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(ip_hex, 16).ok()?;
        Some((IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = &ip_hex[i * 8..(i + 1) * 8];
            let word = u32::from_str_radix(chunk, 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    }
}

/// Parse Windows `tasklist /FO CSV /NH` output into a `pid -> image_name` map.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_windows_tasklist_csv(text: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') {
            continue;
        }
        let mut fields = Vec::new();
        let mut rest = trimmed;
        while let Some(after_open) = rest.strip_prefix('"') {
            let Some(end_quote) = after_open.find('"') else {
                break;
            };
            fields.push(&after_open[..end_quote]);
            rest = &after_open[end_quote + 1..];
            if let Some(after_comma) = rest.strip_prefix(',') {
                rest = after_comma;
            } else {
                break;
            }
            if fields.len() >= 2 {
                break;
            }
        }
        if fields.len() >= 2
            && let Ok(pid) = fields[1].trim().parse::<u32>()
            && !fields[0].trim().is_empty()
        {
            map.insert(pid, fields[0].trim().to_owned());
        }
    }
    map
}

/// Parse Windows `netstat -ano` output into local listening sockets (locale-independent).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn parse_windows_netstat_ano(
    text: &str,
    include_udp: bool,
    pid_names: &HashMap<u32, String>,
) -> Vec<RawListeningSocket> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }

        let proto = if cols[0].eq_ignore_ascii_case("TCP") {
            Proto::Tcp
        } else if include_udp && cols[0].eq_ignore_ascii_case("UDP") {
            Proto::Udp
        } else {
            continue;
        };

        let local_str = cols[1];
        let foreign_str = cols[2];
        let is_unbound_foreign = matches!(foreign_str, "0.0.0.0:0" | "[::]:0" | "*:*" | "*:0");
        if !is_unbound_foreign {
            continue;
        }

        let pid_str = match proto {
            Proto::Tcp => {
                if cols.len() < 5 {
                    continue;
                }
                // Skip non-listening BOUND sockets if reported explicitly.
                if cols[3].eq_ignore_ascii_case("BOUND") {
                    continue;
                }
                cols[cols.len() - 1]
            }
            Proto::Udp => cols[cols.len() - 1],
            Proto::Both => continue,
        };

        let Some((local_ip, port)) = parse_windows_endpoint(local_str) else {
            continue;
        };
        if port == 0 {
            continue;
        }

        let pid = pid_str.parse::<u32>().ok().filter(|p| *p != 0);
        let process_name = pid.and_then(|p| pid_names.get(&p).cloned());

        out.push(RawListeningSocket {
            proto,
            local_ip,
            port,
            pid,
            process_name,
        });
    }
    out
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (ip_part, port_part) = rest.split_once("]:")?;
        let ip_clean = ip_part.split('%').next().unwrap_or(ip_part);
        let ip: IpAddr = ip_clean.parse().ok()?;
        let port: u16 = port_part.parse().ok()?;
        return Some((ip, port));
    }
    let (ip_part, port_part) = raw.rsplit_once(':')?;
    let ip: IpAddr = ip_part.parse().ok()?;
    let port: u16 = port_part.parse().ok()?;
    Some((ip, port))
}

/// Convert raw local OS listening sockets into deduplicated, ACL-filtered forwarding propositions.
pub(crate) fn build_propositions(
    raw: Vec<RawListeningSocket>,
    acl: &TargetAcl,
) -> Vec<DiscoveredService> {
    // Track which (proto, port) pairs also have an IPv4 listener so we can collapse
    // dual-stack IPv6 wildcard (`::`) duplicates into a single clean IPv4 loopback proposition.
    let mut has_v4_wildcard_or_loopback: HashSet<(Proto, u16)> = HashSet::new();
    for entry in &raw {
        let ip = canonicalize_ip(entry.local_ip);
        if matches!(ip, IpAddr::V4(v4) if v4.is_unspecified() || v4.is_loopback()) {
            has_v4_wildcard_or_loopback.insert((entry.proto, entry.port));
        }
    }

    // Group by (target_host, target_port) so TCP + UDP on the same local service merge into Both.
    struct Agg {
        has_tcp: bool,
        has_udp: bool,
        bind_addr: String,
        process_name: Option<String>,
        pid: Option<u32>,
    }

    let mut grouped: BTreeMap<(u16, String), Agg> = BTreeMap::new();

    for entry in raw {
        if entry.port == 0 {
            continue;
        }
        if entry.proto == Proto::Udp && IGNORED_UDP_PORTS.contains(&entry.port) {
            continue;
        }

        let ip = canonicalize_ip(entry.local_ip);
        if ip.is_multicast() {
            continue;
        }
        if matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
            continue;
        }

        let (bind_addr, target_ip) = match ip {
            IpAddr::V4(v4) if v4.is_unspecified() => {
                ("0.0.0.0".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST))
            }
            IpAddr::V6(v6) if v6.is_unspecified() => {
                if has_v4_wildcard_or_loopback.contains(&(entry.proto, entry.port)) {
                    // Collapse dual-stack `::` + `0.0.0.0` listener into the IPv4 loopback entry.
                    ("0.0.0.0".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST))
                } else {
                    ("::".to_owned(), IpAddr::V6(Ipv6Addr::LOCALHOST))
                }
            }
            other => (other.to_string(), other),
        };

        if !acl.is_ip_allowed(target_ip) {
            continue;
        }

        let target_host = target_ip.to_string();
        let clean_proc = entry
            .process_name
            .as_deref()
            .map(sanitize_label_text)
            .filter(|s| !s.is_empty());

        let agg = grouped
            .entry((entry.port, target_host))
            .or_insert_with(|| Agg {
                has_tcp: false,
                has_udp: false,
                bind_addr: bind_addr.clone(),
                process_name: clean_proc.clone(),
                pid: entry.pid,
            });

        match entry.proto {
            Proto::Tcp => agg.has_tcp = true,
            Proto::Udp => agg.has_udp = true,
            Proto::Both => {
                agg.has_tcp = true;
                agg.has_udp = true;
            }
        }
        if agg.process_name.is_none() && clean_proc.is_some() {
            agg.process_name = clean_proc;
        }
        if agg.pid.is_none() && entry.pid.is_some() {
            agg.pid = entry.pid;
        }
    }

    grouped
        .into_iter()
        .take(MAX_DISCOVERED_SERVICES)
        .map(|((target_port, target_host), agg)| {
            let proto = match (agg.has_tcp, agg.has_udp) {
                (true, true) => Proto::Both,
                (true, false) => Proto::Tcp,
                (false, true) => Proto::Udp,
                (false, false) => Proto::Tcp,
            };
            let suggested_public_port = suggest_public_port(target_port);
            let suggested_name =
                suggest_service_name(proto, target_port, agg.process_name.as_deref());
            DiscoveredService {
                proto,
                bind_addr: agg.bind_addr,
                target_host,
                target_port,
                suggested_public_port,
                suggested_name,
                process_name: agg.process_name,
                pid: agg.pid,
            }
        })
        .collect()
}

fn suggest_public_port(target_port: u16) -> u16 {
    if target_port >= 1024 {
        return target_port;
    }
    match target_port {
        22 => 2222,
        53 => 5353,
        80 => 8080,
        443 => 8443,
        other => 10_000u16.saturating_add(other),
    }
}

fn well_known_service_label(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("ftp"),
        22 => Some("ssh"),
        25 | 587 => Some("smtp"),
        53 => Some("dns"),
        80 | 8000 | 8080 => Some("http"),
        443 | 8443 => Some("https"),
        1883 => Some("mqtt"),
        3000 | 5173 => Some("web-dev"),
        3306 => Some("mysql"),
        3389 => Some("rdp"),
        5432 => Some("postgres"),
        5900 => Some("vnc"),
        6379 => Some("redis"),
        8096 => Some("jellyfin"),
        8123 => Some("homeassistant"),
        9000 => Some("app"),
        9090 => Some("prometheus"),
        11434 => Some("ollama"),
        19132 => Some("minecraft-bedrock"),
        25565 => Some("minecraft"),
        27017 => Some("mongodb"),
        32400 => Some("plex"),
        51820 => Some("wireguard"),
        _ => None,
    }
}

fn suggest_service_name(proto: Proto, port: u16, process_name: Option<&str>) -> String {
    if let Some(proc_name) = process_name {
        let base = proc_name
            .strip_suffix(".exe")
            .or_else(|| proc_name.strip_suffix(".EXE"))
            .unwrap_or(proc_name);
        let slug = slugify(base);
        if !slug.is_empty() {
            return format!("{slug}-{port}");
        }
    }
    if let Some(label) = well_known_service_label(port) {
        return format!("{label}-{port}");
    }
    format!("{}-{port}", proto.as_str())
}

fn sanitize_label_text(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect()
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AclConfig;

    #[test]
    fn parses_linux_proc_net_tcp_and_ignores_non_listening() {
        let tcp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:9000 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 100 0 0 10 0
";
        let rows = parse_proc_net_table(tcp_sample, Proto::Tcp, false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(rows[0].2, 8080);
        assert_eq!(rows[0].3, 12345);
        assert_eq!(rows[1].1, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(rows[1].2, 22);
        assert_eq!(rows[1].3, 22222);
    }

    #[test]
    fn parses_linux_proc_net_tcp6_and_udp() {
        let tcp6_sample = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1
   1: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 66666 1
";
        let rows = parse_proc_net_table(tcp6_sample, Proto::Tcp, true);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(rows[0].2, 3000);
        assert_eq!(rows[1].1, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(rows[1].2, 8080);

        let udp_sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77777 2 00000000 0
   1: 0100007F:9999 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 88888 2 00000000 0
";
        let udp_rows = parse_proc_net_table(udp_sample, Proto::Udp, false);
        assert_eq!(udp_rows.len(), 1);
        assert_eq!(udp_rows[0].2, 51820);
    }

    #[test]
    fn parses_windows_netstat_and_tasklist_including_non_english_states() {
        let tasklist = r#""node.exe","4120","Console","1","45,120 K"
"postgres.exe","2048","Services","0","18,400 K"
"#;
        let names = parse_windows_tasklist_csv(tasklist);
        assert_eq!(names.get(&4120).map(String::as_str), Some("node.exe"));
        assert_eq!(names.get(&2048).map(String::as_str), Some("postgres.exe"));

        let netstat = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:3000           0.0.0.0:0              LISTENING       4120
  TCP    [::1]:5432             [::]:0                 NASŁUCHIWANIE   2048
  TCP    192.168.1.10:51234     93.184.216.34:443      ESTABLISHED     4120
  UDP    0.0.0.0:3000           *:*                                    4120
  UDP    0.0.0.0:5353           *:*                                    1200
";
        let raw = parse_windows_netstat_ano(netstat, true, &names);
        assert_eq!(raw.len(), 4);

        let acl = TargetAcl::from_config(&AclConfig::default());
        let props = build_propositions(raw, &acl);
        assert_eq!(props.len(), 2);

        let lo = Ipv4Addr::LOCALHOST.to_string();
        // Port 3000 merged TCP + UDP into Proto::Both
        assert_eq!(props[0].target_port, 3000);
        assert_eq!(props[0].proto, Proto::Both);
        assert_eq!(props[0].target_host, lo);
        assert_eq!(props[0].suggested_name, "node-3000");

        // Port 5432 kept IPv6 loopback
        assert_eq!(props[1].target_port, 5432);
        assert_eq!(props[1].proto, Proto::Tcp);
        assert_eq!(props[1].target_host, "::1");
        assert_eq!(props[1].suggested_name, "postgres-5432");
    }

    #[test]
    fn build_propositions_dedups_dual_stack_and_enforces_acl() {
        let raw = vec![
            RawListeningSocket {
                proto: Proto::Tcp,
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 8080,
                pid: Some(100),
                process_name: Some("nginx".into()),
            },
            RawListeningSocket {
                proto: Proto::Tcp,
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                port: 8080,
                pid: Some(100),
                process_name: Some("nginx".into()),
            },
            // Link-local address should be denied by default ACL
            RawListeningSocket {
                proto: Proto::Tcp,
                local_ip: "169.254.10.20".parse().unwrap(),
                port: 9090,
                pid: None,
                process_name: None,
            },
            // Privileged port 22 gets non-privileged suggested public port 2222
            RawListeningSocket {
                proto: Proto::Tcp,
                local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 22,
                pid: None,
                process_name: None,
            },
        ];
        let acl = TargetAcl::from_config(&AclConfig::default());
        let props = build_propositions(raw, &acl);
        let lo = Ipv4Addr::LOCALHOST.to_string();
        assert_eq!(props.len(), 2);
        assert_eq!(props[0].target_port, 22);
        assert_eq!(props[0].suggested_public_port, 2222);
        assert_eq!(props[0].suggested_name, "ssh-22");
        assert_eq!(props[1].target_port, 8080);
        assert_eq!(props[1].target_host, lo);
        assert_eq!(props[1].suggested_name, "nginx-8080");
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn discovers_live_local_tcp_listener_without_scanning_network() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let lo = Ipv4Addr::LOCALHOST.to_string();
        let acl = TargetAcl::from_config(&AclConfig::default());
        let props = discover_local_services(&acl, false);
        assert!(
            props.iter().any(|p| {
                p.target_port == port && p.target_host == lo && p.proto.includes_tcp()
            }),
            "expected local listener on {lo}:{port} to be discovered, got {props:?}"
        );
    }
}
