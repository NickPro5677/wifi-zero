//! Descubrimiento de la LAN sin root: tabla ARP del kernel y conexiones TCP.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::Config;
use crate::db::Db;
use crate::runtime::{self, run_ip};

pub const WARM_PORTS: &[u16] = &[53, 80, 443];

#[derive(Clone, Debug)]
pub struct Iface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

#[derive(Clone, Debug)]
pub struct Neigh {
    pub mac: String,
    pub macs: HashSet<String>,
    pub state: bool,
}

pub fn list_interfaces() -> Vec<Iface> {
    let out = run_ip(&["-br", "addr"]);
    let mut ifaces = Vec::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || parts[0] == "lo" {
            continue;
        }
        for tok in parts.iter().skip(2) {
            if let Some((ip, pref)) = tok.split_once('/') {
                if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                    if let Ok(prefix) = pref.parse::<u8>() {
                        ifaces.push(Iface {
                            name: parts[0].to_string(),
                            ip,
                            prefix,
                        });
                        break;
                    }
                }
            }
        }
    }
    ifaces
}

pub fn resolve_iface(prefer: &str) -> Option<Iface> {
    let ifs = list_interfaces();
    if let Some(hit) = ifs.iter().find(|i| i.name == prefer) {
        return Some(hit.clone());
    }
    ifs.iter()
        .find(|i| is_private(i.ip))
        .cloned()
        .or_else(|| ifs.into_iter().next())
}

fn is_private(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16..=31).contains(&o[1]))
}

pub fn get_gateway(iface: Option<&str>) -> Option<String> {
    let mut args = vec!["route", "show", "default"];
    if let Some(iface) = iface {
        args.push("dev");
        args.push(iface);
    }
    if let Some(ip) = first_default(&run_ip(&args)) {
        return Some(ip);
    }
    first_default(&run_ip(&["route", "show", "table", "all"]))
}

fn first_default(text: &str) -> Option<String> {
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() == Some(&"default") && parts.get(1) == Some(&"via") {
            if let Some(ip) = parts.get(2) {
                if ip.parse::<Ipv4Addr>().is_ok() {
                    return Some((*ip).to_string());
                }
            }
        }
    }
    None
}

pub fn parse_neighbors(text: &str) -> HashMap<String, Neigh> {
    let mut alive = HashMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() || tokens[0].parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let Some(idx) = tokens.iter().position(|t| *t == "lladdr") else {
            continue;
        };
        let Some(mac) = tokens.get(idx + 1) else {
            continue;
        };
        let ip = tokens[0].to_string();
        let mac = mac.to_ascii_lowercase();
        let good = !line.contains("FAILED") && !line.contains("INCOMPLETE");
        let entry = alive.entry(ip).or_insert_with(|| Neigh {
            mac: mac.clone(),
            macs: HashSet::new(),
            state: false,
        });
        entry.macs.insert(mac.clone());
        if good && !entry.state {
            entry.mac = mac;
            entry.state = true;
        } else if good {
            entry.state = true;
        }
    }
    alive
}

pub fn read_neighbors(iface: &str) -> HashMap<String, Neigh> {
    let out = run_ip(&["neigh", "show", "dev", iface]);
    parse_neighbors(&out)
}

pub fn host_ips(ip: Ipv4Addr, prefix: u8) -> Vec<Ipv4Addr> {
    let bits = if !(20..=30).contains(&prefix) {
        24
    } else {
        prefix
    };
    ips_for_bits(ip, bits)
}

fn ips_for_bits(ip: Ipv4Addr, bits: u8) -> Vec<Ipv4Addr> {
    let shift = 32 - bits as u32;
    if shift >= 12 {
        // más de /20 ya se recortó; /24 del propio host si aún es enorme
        return ips_for_bits(ip, 24);
    }
    let mask = u32::MAX << shift;
    let net = u32::from(ip) & mask;
    let count = 1u32 << shift;
    let mut out = Vec::with_capacity(count.saturating_sub(2) as usize);
    if count >= 2 {
        for i in 1..count - 1 {
            out.push(Ipv4Addr::from(net + i));
        }
    }
    out
}

pub fn tcp_open(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

pub fn tcp_probe(ip: Ipv4Addr, ports: &[u16], timeout: Duration) -> Vec<u16> {
    ports
        .iter()
        .copied()
        .filter(|p| tcp_open(ip, *p, timeout))
        .collect()
}

pub fn tcp_sweep(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    timeout: Duration,
    workers: usize,
) -> HashMap<Ipv4Addr, Vec<u16>> {
    if hosts.is_empty() || ports.is_empty() {
        return HashMap::new();
    }
    let workers = workers.max(1).min(hosts.len());
    let chunk = hosts.len().div_ceil(workers);
    let ports = ports.to_vec();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for group in hosts.chunks(chunk) {
            let ports = ports.clone();
            handles.push(scope.spawn(move || {
                let mut local = HashMap::new();
                for ip in group {
                    let open = tcp_probe(*ip, &ports, timeout);
                    if !open.is_empty() {
                        local.insert(*ip, open);
                    }
                }
                local
            }));
        }
        let mut all = HashMap::new();
        for h in handles {
            if let Ok(part) = h.join() {
                all.extend(part);
            }
        }
        all
    })
}

pub fn mac_vendor(mac: &str) -> Option<String> {
    use std::sync::OnceLock;
    static OUI: OnceLock<HashMap<String, String>> = OnceLock::new();
    let map = OUI.get_or_init(load_oui);
    if map.is_empty() {
        return Some("?".into());
    }
    let key: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    for cut in [6usize, 4, 2] {
        if key.len() >= cut {
            if let Some(v) = map.get(&key[..cut]) {
                return Some(v.clone());
            }
        }
    }
    None
}

fn load_oui() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let path = runtime::oui_file();
    let Ok(text) = std::fs::read_to_string(path) else {
        return map;
    };
    for line in text.lines() {
        let line = line.trim();
        let mut it = line.splitn(2, char::is_whitespace);
        let Some(pref) = it.next() else { continue };
        let Some(name) = it.next() else { continue };
        if pref.len() == 6 && pref.chars().all(|c| c.is_ascii_hexdigit()) {
            map.insert(pref.to_ascii_uppercase(), name.trim().to_string());
        }
    }
    map
}

pub fn nmap_service_probe(
    ip: &str,
    ports: &[u16],
    iface: &str,
) -> HashMap<u16, (String, Option<String>, Option<String>)> {
    if ports.is_empty() {
        return HashMap::new();
    }
    let targets = ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let out = std::process::Command::new(runtime::nmap_bin())
        .args([
            "-sV", "-sT", "-Pn", "-n", "-e", iface, "-p", &targets, "-oN", "-", ip,
        ])
        .output();
    let Ok(out) = out else {
        return HashMap::new();
    };
    parse_nmap_sv(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_nmap_sv(text: &str) -> HashMap<u16, (String, Option<String>, Option<String>)> {
    let mut res = HashMap::new();
    let mut cur: Option<u16> = None;
    for line in text.lines() {
        let t = line.trim();
        let mut parts = t.split_whitespace();
        let head = parts.next().unwrap_or("");
        if let Some(port_s) = head.strip_suffix("/tcp") {
            if parts.next() == Some("open") {
                if let Ok(port) = port_s.parse::<u16>() {
                    let svc = parts.next().unwrap_or("unknown").to_string();
                    res.insert(port, (svc, None, None));
                    cur = Some(port);
                    continue;
                }
            }
        }
        if let Some(port) = cur {
            if let Some(slot) = res.get_mut(&port) {
                if let Some(rest) = t.strip_prefix("Product:") {
                    slot.1 = Some(rest.trim().to_string());
                } else if let Some(rest) = t.strip_prefix("Version:") {
                    slot.2 = Some(rest.trim().to_string());
                }
            }
        }
    }
    res
}

pub struct LanSnap {
    pub live: HashMap<String, Option<String>>,
    pub gateway: Option<String>,
    pub conflicts: HashMap<String, Vec<String>>,
}

pub fn scan_once(db: &Db, cfg: &Config, deep: bool, eco: bool) -> LanSnap {
    let Some(iface) = resolve_iface("wlan0") else {
        tracing::warn!("sin interfaz usable");
        return LanSnap {
            live: HashMap::new(),
            gateway: None,
            conflicts: HashMap::new(),
        };
    };
    let hosts = host_ips(iface.ip, iface.prefix);
    tracing::info!(
        "LAN {}/{} vía {} ({})",
        iface.ip,
        iface.prefix,
        iface.name,
        hosts.len()
    );
    let neigh = read_neighbors(&iface.name);
    let mut live: HashSet<String> = neigh
        .iter()
        .filter(|(_, n)| n.state)
        .map(|(ip, _)| ip.clone())
        .collect();
    let sweep = tcp_sweep(&hosts, WARM_PORTS, Duration::from_millis(400), 64);
    for ip in sweep.keys() {
        live.insert(ip.to_string());
    }
    let macs: HashMap<String, String> = neigh
        .iter()
        .map(|(ip, n)| (ip.clone(), n.mac.clone()))
        .collect();
    for ip in &live {
        let mac = macs.get(ip).map(|s| s.as_str());
        let vendor = mac.and_then(mac_vendor);
        let _ = db.upsert_host(ip, mac, vendor.as_deref(), None, None, 1);
    }
    for ip in neigh.keys() {
        if !live.contains(ip) {
            let mac = macs.get(ip).map(|s| s.as_str());
            let vendor = mac.and_then(mac_vendor);
            let _ = db.upsert_host(ip, mac, vendor.as_deref(), None, None, 0);
        }
    }
    let ports_scan = cfg.scanner_ports();
    let do_sv = cfg.service_versions() && deep && !eco;
    for ip in &live {
        let Ok(addr) = ip.parse::<Ipv4Addr>() else {
            continue;
        };
        let open = tcp_probe(addr, &ports_scan, Duration::from_millis(500));
        if open.is_empty() {
            continue;
        }
        for p in &open {
            let _ = db.upsert_port(ip, i64::from(*p), "tcp", None, None, None);
        }
        if do_sv {
            let sv = nmap_service_probe(ip, &open, &iface.name);
            for (p, (svc, product, version)) in sv {
                let _ = db.upsert_port(
                    ip,
                    i64::from(p),
                    "tcp",
                    Some(&svc),
                    product.as_deref(),
                    version.as_deref(),
                );
            }
        }
    }
    let _ = db.log_run(
        "lan",
        live.len() as i64,
        None,
        &format!("{} alive", live.len()),
    );
    let mut conflicts = HashMap::new();
    for (ip, n) in &neigh {
        if n.macs.len() > 1 {
            let mut v: Vec<String> = n.macs.iter().cloned().collect();
            v.sort();
            conflicts.insert(ip.clone(), v);
        }
    }
    let live_map = live
        .into_iter()
        .map(|ip| {
            let mac = macs.get(&ip).cloned();
            (ip, mac)
        })
        .collect();
    LanSnap {
        live: live_map,
        gateway: get_gateway(Some(&iface.name)),
        conflicts,
    }
}

pub fn interfaces_json() -> Value {
    json!(list_interfaces()
        .into_iter()
        .map(|i| json!({"iface": i.name, "ip": i.ip.to_string(), "prefix": i.prefix}))
        .collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbors_accumulate_macs() {
        let sample = "\
192.168.1.10 lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.1.10 lladdr aa:bb:cc:dd:ee:02 STALE
192.168.1.20 lladdr 11:22:33:44:55:66 REACHABLE
";
        let neigh = parse_neighbors(sample);
        assert_eq!(neigh["192.168.1.10"].macs.len(), 2);
        assert_eq!(neigh["192.168.1.20"].macs.len(), 1);
    }

    #[test]
    fn prefix_24_has_254_hosts() {
        let ips = host_ips("192.168.1.20".parse().unwrap(), 24);
        assert_eq!(ips.len(), 254);
        assert!(!ips
            .iter()
            .any(|i| i.octets()[3] == 0 || i.octets()[3] == 255));
    }
}
