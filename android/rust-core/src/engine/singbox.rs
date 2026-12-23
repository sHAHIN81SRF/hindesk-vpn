use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use url::Url;

use super::config::AppSettings;
use super::parser::{decode_base64_flexible, normalize_scheme, percent_decode, strip_ipv6_brackets};
use super::TUN_NAME;

fn build_sb_tls(
    security: &str,
    sni: &str,
    fp: &str,
    alpn: &str,
    pbk: &str,
    sid: &str,
    insecure: bool,
) -> Option<Value> {
    if security != "tls" && security != "reality" {
        return None;
    }
    let mut tls = json!({ "enabled": true });
    if !sni.is_empty() {
        tls["server_name"] = json!(sni);
    }
    if insecure && security == "tls" {
        tls["insecure"] = json!(true);
    }
    if !alpn.is_empty() {
        let alpn_list: Vec<&str> = alpn
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !alpn_list.is_empty() {
            tls["alpn"] = json!(alpn_list);
        }
    }
    let eff_fp = if !fp.is_empty() {
        fp
    } else if security == "reality" {
        "chrome"
    } else {
        ""
    };
    if !eff_fp.is_empty() {
        tls["utls"] = json!({
            "enabled": true,
            "fingerprint": eff_fp
        });
    }
    if security == "reality" && !pbk.is_empty() {
        tls["reality"] = json!({
            "enabled": true,
            "public_key": pbk,
            "short_id": sid
        });
    }
    Some(tls)
}

fn build_sb_transport(
    net: &str,
    host: &str,
    path: &str,
    service_name: &str,
    header_type: &str,
) -> Option<Value> {
    match net {
        "ws" => {
            let mut ws = json!({
                "type": "ws",
                "path": if path.is_empty() { "/" } else { path }
            });
            if !host.is_empty() {
                ws["headers"] = json!({ "Host": host });
            }
            Some(ws)
        }
        "grpc" => Some(json!({
            "type": "grpc",
            "service_name": service_name
        })),
        "httpupgrade" | "xhttp" | "splithttp" => {
            let mut hu = json!({
                "type": "httpupgrade",
                "path": if path.is_empty() { "/" } else { path }
            });
            if !host.is_empty() {
                hu["host"] = json!(host);
            }
            Some(hu)
        }
        "h2" | "http" => {
            let mut http = json!({
                "type": "http",
                "path": if path.is_empty() { "/" } else { path }
            });
            if !host.is_empty() {
                http["host"] = json!([host]);
            }
            Some(http)
        }
        "tcp" if header_type == "http" => {
            let mut http = json!({
                "type": "http",
                "path": if path.is_empty() { "/" } else { path }
            });
            if !host.is_empty() {
                http["host"] = json!([host]);
            }
            Some(http)
        }
        _ => None,
    }
}

fn param_insecure(params: &HashMap<String, String>) -> bool {
    params
        .get("allowInsecure")
        .or_else(|| params.get("insecure"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Converts a proxy URI (`vless://`, `vmess://`, `trojan://`, `ss://`) into a
/// sing-box v1.11+/v1.14+ outbound JSON object and returns `(outbound, server_host)`.
pub fn parse_singbox_outbound(uri: &str) -> Result<(Value, String), String> {
    let norm = normalize_scheme(uri).ok_or_else(|| "Unsupported server URI scheme.".to_string())?;
    let low = norm.to_ascii_lowercase();

    if low.starts_with("vless://") {
        let u = Url::parse(&norm).map_err(|_| "Invalid VLESS URI.".to_string())?;
        let host = strip_ipv6_brackets(u.host_str().unwrap_or(""));
        let port = u.port().unwrap_or(443);
        let uuid = percent_decode(u.username());
        if host.is_empty() || uuid.is_empty() {
            return Err("VLESS URI is missing host or UUID.".to_string());
        }
        let params: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let net = params.get("type").map(String::as_str).unwrap_or("tcp");
        let security = params.get("security").map(String::as_str).unwrap_or("none");
        let sni = params
            .get("sni")
            .or_else(|| params.get("host"))
            .map(String::as_str)
            .unwrap_or(&host);
        let fp = params.get("fp").map(String::as_str).unwrap_or("");
        let alpn = params.get("alpn").map(String::as_str).unwrap_or("");
        let pbk = params.get("pbk").map(String::as_str).unwrap_or("");
        let sid = params.get("sid").map(String::as_str).unwrap_or("");
        let flow = params.get("flow").map(String::as_str).unwrap_or("");
        let host_hdr = params.get("host").map(String::as_str).unwrap_or("");
        let path = params.get("path").map(String::as_str).unwrap_or("/");
        let service_name = params.get("serviceName").map(String::as_str).unwrap_or("");
        let header_type = params.get("headerType").map(String::as_str).unwrap_or("none");

        let mut ob = json!({
            "type": "vless",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": uuid
        });
        if !flow.is_empty() {
            ob["flow"] = json!(flow);
        }
        if let Some(tls) = build_sb_tls(security, sni, fp, alpn, pbk, sid, param_insecure(&params)) {
            ob["tls"] = tls;
        }
        if let Some(tr) = build_sb_transport(net, host_hdr, path, service_name, header_type) {
            ob["transport"] = tr;
        }
        return Ok((ob, host));
    }

    if low.starts_with("vmess://") {
        let b64 = norm["vmess://".len()..].trim();
        let decoded = decode_base64_flexible(b64)
            .ok_or_else(|| "Invalid base64 in VMess URI.".to_string())?;
        let data: Value = serde_json::from_slice(&decoded)
            .map_err(|_| "Invalid JSON in VMess URI.".to_string())?;
        let host = strip_ipv6_brackets(data["add"].as_str().unwrap_or(""));
        let port = data["port"]
            .as_u64()
            .or_else(|| data["port"].as_str().and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(443) as u16;
        let uuid = data["id"].as_str().unwrap_or("").to_string();
        if host.is_empty() || uuid.is_empty() {
            return Err("VMess URI is missing address or UUID.".to_string());
        }
        let aid = data["aid"]
            .as_u64()
            .or_else(|| data["aid"].as_str().and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(0);
        let scy = data["scy"].as_str().unwrap_or("auto");
        let net = data["net"].as_str().unwrap_or("tcp");
        let tls_flag = data["tls"].as_str().unwrap_or("");
        let security = if tls_flag.eq_ignore_ascii_case("tls") {
            "tls"
        } else {
            "none"
        };
        let host_hdr = data["host"].as_str().unwrap_or("");
        let sni = data["sni"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(if !host_hdr.is_empty() { host_hdr } else { &host });
        let fp = data["fp"].as_str().unwrap_or("");
        let alpn = data["alpn"].as_str().unwrap_or("");
        let path = data["path"].as_str().unwrap_or("/");
        let header_type = data["type"].as_str().unwrap_or("none");
        let insecure = data
            .get("allowInsecure")
            .or_else(|| data.get("insecure"))
            .and_then(|v| {
                v.as_bool()
                    .or_else(|| v.as_u64().map(|n| n != 0))
                    .or_else(|| v.as_str().map(|s| s == "1" || s.eq_ignore_ascii_case("true")))
            })
            .unwrap_or(false);

        let mut ob = json!({
            "type": "vmess",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "alter_id": aid,
            "security": scy
        });
        if let Some(tls) = build_sb_tls(security, sni, fp, alpn, "", "", insecure) {
            ob["tls"] = tls;
        }
        if let Some(tr) = build_sb_transport(net, host_hdr, path, path, header_type) {
            ob["transport"] = tr;
        }
        return Ok((ob, host));
    }

    if low.starts_with("trojan://") {
        let u = Url::parse(&norm).map_err(|_| "Invalid Trojan URI.".to_string())?;
        let host = strip_ipv6_brackets(u.host_str().unwrap_or(""));
        let port = u.port().unwrap_or(443);
        let password = percent_decode(u.username());
        if host.is_empty() || password.is_empty() {
            return Err("Trojan URI is missing host or password.".to_string());
        }
        let params: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let net = params.get("type").map(String::as_str).unwrap_or("tcp");
        let security = params.get("security").map(String::as_str).unwrap_or("tls");
        let sni = params
            .get("sni")
            .or_else(|| params.get("peer"))
            .or_else(|| params.get("host"))
            .map(String::as_str)
            .unwrap_or(&host);
        let fp = params.get("fp").map(String::as_str).unwrap_or("");
        let alpn = params.get("alpn").map(String::as_str).unwrap_or("");
        let pbk = params.get("pbk").map(String::as_str).unwrap_or("");
        let sid = params.get("sid").map(String::as_str).unwrap_or("");
        let host_hdr = params.get("host").map(String::as_str).unwrap_or("");
        let path = params.get("path").map(String::as_str).unwrap_or("/");
        let service_name = params.get("serviceName").map(String::as_str).unwrap_or("");
        let header_type = params.get("headerType").map(String::as_str).unwrap_or("none");

        let mut ob = json!({
            "type": "trojan",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": password
        });
        if let Some(tls) = build_sb_tls(security, sni, fp, alpn, pbk, sid, param_insecure(&params)) {
            ob["tls"] = tls;
        }
        if let Some(tr) = build_sb_transport(net, host_hdr, path, service_name, header_type) {
            ob["transport"] = tr;
        }
        return Ok((ob, host));
    }

    if low.starts_with("ss://") {
        let rest = norm["ss://".len()..].trim();
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let without_query = without_frag.split('?').next().unwrap_or(without_frag);
        let (method, password, host_port) = if let Some((left, right)) = without_query.rsplit_once('@') {
            let decoded_left = if left.contains(':') {
                percent_decode(left)
            } else {
                decode_base64_flexible(left)
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_else(|| percent_decode(left))
            };
            let (m, p) = decoded_left
                .split_once(':')
                .ok_or_else(|| "Invalid Shadowsocks credentials.".to_string())?;
            (m.to_string(), p.to_string(), right.to_string())
        } else {
            let decoded = decode_base64_flexible(without_query)
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| "Invalid Shadowsocks URI.".to_string())?;
            let (left, right) = decoded
                .rsplit_once('@')
                .ok_or_else(|| "Invalid Shadowsocks URI.".to_string())?;
            let (m, p) = left
                .split_once(':')
                .ok_or_else(|| "Invalid Shadowsocks credentials.".to_string())?;
            (m.to_string(), p.to_string(), right.to_string())
        };
        let (host_raw, port_str) = host_port
            .rsplit_once(':')
            .ok_or_else(|| "Shadowsocks URI is missing port.".to_string())?;
        let host = strip_ipv6_brackets(host_raw.trim());
        let port: u16 = port_str
            .trim()
            .trim_end_matches('/')
            .parse()
            .map_err(|_| "Invalid Shadowsocks port.".to_string())?;
        if host.is_empty() || method.is_empty() {
            return Err("Shadowsocks URI is missing host or cipher.".to_string());
        }
        let ob = json!({
            "type": "shadowsocks",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "method": method,
            "password": password
        });
        return Ok((ob, host));
    }

    if low.starts_with("hysteria2://") || low.starts_with("hy2://") {
        let u = Url::parse(&norm).map_err(|_| "Invalid Hysteria2 URI.".to_string())?;
        let host = strip_ipv6_brackets(u.host_str().unwrap_or(""));
        let port = u.port().unwrap_or(443);
        let password = percent_decode(u.username());
        if host.is_empty() || password.is_empty() {
            return Err("Hysteria2 URI is missing host or password.".to_string());
        }
        let params: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let sni = params.get("sni").map(String::as_str).unwrap_or(&host);
        let insecure = param_insecure(&params);
        let mut tls = json!({ "enabled": true, "server_name": sni });
        if insecure {
            tls["insecure"] = json!(true);
        }
        let mut ob = json!({
            "type": "hysteria2",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "password": password,
            "tls": tls
        });
        if let Some(obfs_type) = params.get("obfs").filter(|s| !s.is_empty() && *s != "none") {
            ob["obfs"] = json!({
                "type": obfs_type,
                "password": params.get("obfs-password").map(String::as_str).unwrap_or("")
            });
        }
        return Ok((ob, host));
    }

    if low.starts_with("tuic://") {
        let u = Url::parse(&norm).map_err(|_| "Invalid TUIC URI.".to_string())?;
        let host = strip_ipv6_brackets(u.host_str().unwrap_or(""));
        let port = u.port().unwrap_or(443);
        let uuid = percent_decode(u.username());
        let password = u.password().map(percent_decode).unwrap_or_default();
        if host.is_empty() || uuid.is_empty() {
            return Err("TUIC URI is missing host or UUID.".to_string());
        }
        let params: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let sni = params.get("sni").map(String::as_str).unwrap_or(&host);
        let cc = params
            .get("congestion_control")
            .map(String::as_str)
            .unwrap_or("bbr");
        let udp_relay = params
            .get("udp_relay_mode")
            .map(String::as_str)
            .unwrap_or("native");
        let mut tls = json!({ "enabled": true, "server_name": sni });
        if param_insecure(&params) {
            tls["insecure"] = json!(true);
        }
        if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
            let list: Vec<&str> = alpn.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            if !list.is_empty() {
                tls["alpn"] = json!(list);
            }
        }
        let ob = json!({
            "type": "tuic",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "uuid": uuid,
            "password": password,
            "congestion_control": cc,
            "udp_relay_mode": udp_relay,
            "tls": tls
        });
        return Ok((ob, host));
    }

    if low.starts_with("wireguard://") || low.starts_with("wg://") {
        let u = Url::parse(&norm).map_err(|_| "Invalid WireGuard URI.".to_string())?;
        let host = strip_ipv6_brackets(u.host_str().unwrap_or(""));
        let port = u.port().unwrap_or(51820);
        let private_key = percent_decode(u.username());
        if host.is_empty() || private_key.is_empty() {
            return Err("WireGuard URI is missing host or private key.".to_string());
        }
        let params: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let public_key = params
            .get("publickey")
            .or_else(|| params.get("public_key"))
            .cloned()
            .unwrap_or_default();
        if public_key.is_empty() {
            return Err("WireGuard URI is missing publickey.".to_string());
        }
        let local_addr: Vec<String> = params
            .get("address")
            .map(|a| {
                a.split(',')
                    .map(|s| {
                        let t = s.trim();
                        if t.contains('/') {
                            t.to_string()
                        } else if t.contains(':') {
                            format!("{t}/128")
                        } else {
                            format!("{t}/32")
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["172.16.0.2/32".to_string()]);
        let mtu: u16 = params
            .get("mtu")
            .and_then(|v| v.parse().ok())
            .unwrap_or(1280);
        let mut ob = json!({
            "type": "wireguard",
            "tag": "proxy",
            "server": host,
            "server_port": port,
            "local_address": local_addr,
            "private_key": private_key,
            "peer_public_key": public_key,
            "mtu": mtu
        });
        if let Some(res) = params.get("reserved").filter(|s| !s.is_empty()) {
            let nums: Vec<u8> = res
                .split(',')
                .filter_map(|x| x.trim().parse::<u8>().ok())
                .collect();
            if nums.len() == 3 {
                ob["reserved"] = json!(nums);
            }
        }
        return Ok((ob, host));
    }

    Err("Protocol is not supported by sing-box.".to_string())
}

fn build_sb_remote_dns(remote_dns: &str) -> Value {
    let clean = remote_dns.trim();
    if let Some(rest) = clean.strip_prefix("https://") {
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/dns-query"),
        };
        return json!({
            "tag": "dns-remote",
            "type": "https",
            "server": host_port,
            "path": path,
            "detour": "proxy"
        });
    }
    let ip_str = clean
        .strip_prefix("tcp://")
        .unwrap_or(clean)
        .split(':')
        .next()
        .unwrap_or("1.1.1.1");
    let server = if ip_str.parse::<IpAddr>().is_ok() {
        ip_str
    } else {
        "1.1.1.1"
    };
    json!({
        "tag": "dns-remote",
        "type": "tcp",
        "server": server,
        "detour": "proxy"
    })
}

/// Builds a complete sing-box v1.14+ configuration (TUN + mixed inbound, or mixed-only for proxy mode).
pub fn build_singbox_config(
    uri: &str,
    settings: &AppSettings,
    mixed_port: u16,
    physical_gateway: Option<&str>,
    tun_enabled: bool,
) -> Result<(Value, String), String> {
    let (proxy_outbound, server_host) = parse_singbox_outbound(uri)?;

    let direct_dns_ip =
        if settings.direct_dns != "auto" && settings.direct_dns.parse::<IpAddr>().is_ok() {
            settings.direct_dns.as_str()
        } else {
            physical_gateway
                .filter(|g| g.parse::<IpAddr>().is_ok())
                .unwrap_or("8.8.8.8")
        };

    let iran_suffixes = json!([
        ".ir",
        "digikala.com",
        "aparat.com",
        "divar.ir",
        "snapp.ir",
        "torob.com",
        "rubika.ir",
        "eitaa.com",
        "bale.ai",
        "shaparak.ir"
    ]);

    let mut dns_rules: Vec<Value> = Vec::new();
    if server_host.parse::<IpAddr>().is_err() && !server_host.is_empty() {
        dns_rules.push(json!({
            "domain": [server_host],
            "server": "dns-direct"
        }));
    }
    if !settings.custom_direct_domains.is_empty() {
        dns_rules.push(json!({
            "domain_suffix": settings.custom_direct_domains,
            "server": "dns-direct"
        }));
    }
    if settings.routing_mode == "bypass_iran" {
        dns_rules.push(json!({
            "domain_suffix": iran_suffixes,
            "server": "dns-direct"
        }));
    }

    let listen_addr = if settings.allow_lan {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen_addr,
        "listen_port": mixed_port
    })];
    if tun_enabled {
        let mut tun_addrs = vec!["172.19.0.1/30"];
        if settings.enable_ipv6 {
            tun_addrs.push("fdfe:dcba:9876::1/126");
        }
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": TUN_NAME,
            "address": tun_addrs,
            "mtu": settings.tun_mtu,
            "auto_route": true,
            "strict_route": true,
            "stack": "mixed"
        }));
    }

    let mut route_rules: Vec<Value> = Vec::new();
    if settings.sniffing_enabled {
        route_rules.push(json!({ "action": "sniff" }));
    }
    route_rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    if settings.block_quic {
        route_rules.push(json!({ "protocol": "quic", "action": "reject" }));
    }
    if settings.routing_mode != "global" {
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }

    // Per-App Split Tunneling (native sing-box process_name matching)
    let mut final_outbound = "proxy";
    if tun_enabled && !settings.split_tunnel_apps.is_empty() {
        if settings.split_tunnel_mode == "bypass" {
            route_rules.push(json!({
                "process_name": settings.split_tunnel_apps,
                "outbound": "direct"
            }));
        } else if settings.split_tunnel_mode == "only" {
            route_rules.push(json!({
                "process_name": settings.split_tunnel_apps,
                "outbound": "proxy"
            }));
            final_outbound = "direct";
        }
    }

    if !settings.custom_proxy_domains.is_empty() {
        route_rules.push(json!({
            "domain_suffix": settings.custom_proxy_domains,
            "outbound": "proxy"
        }));
    }
    if !settings.custom_direct_domains.is_empty() {
        route_rules.push(json!({
            "domain_suffix": settings.custom_direct_domains,
            "outbound": "direct"
        }));
    }
    if settings.routing_mode == "bypass_iran" {
        route_rules.push(json!({
            "domain_suffix": iran_suffixes,
            "outbound": "direct"
        }));
    }

    let dns_strategy = if settings.enable_ipv6 {
        "prefer_ipv4"
    } else {
        "ipv4_only"
    };

    let cfg = json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [
                build_sb_remote_dns(&settings.remote_dns),
                {
                    "tag": "dns-direct",
                    "type": "udp",
                    "server": direct_dns_ip
                }
            ],
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": dns_strategy
        },
        "inbounds": inbounds,
        "outbounds": [
            proxy_outbound,
            { "type": "direct", "tag": "direct" }
        ],
        "route": {
            "auto_detect_interface": tun_enabled,
            "default_domain_resolver": "dns-direct",
            "rules": route_rules,
            "final": final_outbound
        }
    });

    Ok((cfg, server_host))
}
