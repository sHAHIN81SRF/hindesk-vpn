use base64::{engine::general_purpose, Engine as _};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use url::Url;

use super::config::{fnv1a_hex, AppData, AppSettings, ServerItem, SubUsage};
// ---------------------------------------------------------------------------
// URI parsing & core config builder
// ---------------------------------------------------------------------------

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub(crate) fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let clean: String = input
        .trim()
        .trim_start_matches('\u{feff}')
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if clean.is_empty() {
        return None;
    }
    let engines = [
        general_purpose::STANDARD,
        general_purpose::STANDARD_NO_PAD,
        general_purpose::URL_SAFE,
        general_purpose::URL_SAFE_NO_PAD,
    ];
    for eng in engines {
        if let Ok(decoded) = eng.decode(&clean) {
            return Some(decoded);
        }
    }
    let mut padded = clean.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    general_purpose::STANDARD.decode(&padded).ok()
}

struct StreamParams<'a> {
    net_raw: &'a str,
    security_raw: &'a str,
    sni: &'a str,
    fp: &'a str,
    path: &'a str,
    host: &'a str,
    service_name: &'a str,
    header_type: &'a str,
    alpn: &'a str,
    pbk: &'a str,
    sid: &'a str,
    spx: &'a str,
    mode: &'a str,
    allow_insecure: bool,
}

fn build_stream_settings(p: &StreamParams<'_>) -> Value {
    let net_lower = p.net_raw.to_ascii_lowercase();
    let net = match net_lower.as_str() {
        "" | "raw" | "tcp" => "tcp",
        "websocket" | "ws" => "ws",
        "grpc" => "grpc",
        "httpupgrade" => "httpupgrade",
        "splithttp" | "xhttp" => "xhttp",
        "mkcp" | "kcp" => "kcp",
        other => other,
    };

    let sec_lower = p.security_raw.to_ascii_lowercase();
    let security = match sec_lower.as_str() {
        "tls" => "tls",
        "reality" => "reality",
        _ => "none",
    };

    let mut stream = json!({
        "network": net,
        "security": security
    });

    let alpn_list: Vec<String> = p
        .alpn
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if security == "tls" {
        let mut tls = json!({ "allowInsecure": p.allow_insecure });
        if !p.sni.is_empty() {
            tls["serverName"] = json!(p.sni);
        }
        if !p.fp.is_empty() {
            tls["fingerprint"] = json!(p.fp);
        }
        if !alpn_list.is_empty() {
            tls["alpn"] = json!(alpn_list);
        }
        stream["tlsSettings"] = tls;
    } else if security == "reality" {
        let mut reality = json!({
            "serverName": p.sni,
            "fingerprint": if p.fp.is_empty() { "chrome" } else { p.fp },
            "publicKey": p.pbk,
            "shortId": p.sid
        });
        if !p.spx.is_empty() {
            reality["spiderX"] = json!(p.spx);
        }
        stream["realitySettings"] = reality;
    }

    match net {
        "ws" => {
            let mut ws = json!({ "path": if p.path.is_empty() { "/" } else { p.path } });
            if !p.host.is_empty() {
                ws["host"] = json!(p.host);
                ws["headers"] = json!({ "Host": p.host });
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({ "serviceName": p.service_name });
            if p.mode.eq_ignore_ascii_case("multi") {
                grpc["multiMode"] = json!(true);
            }
            stream["grpcSettings"] = grpc;
        }
        "httpupgrade" => {
            let mut hu = json!({ "path": if p.path.is_empty() { "/" } else { p.path } });
            if !p.host.is_empty() {
                hu["host"] = json!(p.host);
            }
            stream["httpupgradeSettings"] = hu;
        }
        "xhttp" => {
            let mut xh = json!({
                "path": if p.path.is_empty() { "/" } else { p.path },
                "mode": if p.mode.is_empty() { "auto" } else { p.mode }
            });
            if !p.host.is_empty() {
                xh["host"] = json!(p.host);
            }
            stream["xhttpSettings"] = xh;
        }
        "tcp" if p.header_type.eq_ignore_ascii_case("http") => {
            let mut req_headers = json!({});
            if !p.host.is_empty() {
                let hosts: Vec<&str> = p.host.split(',').map(|h| h.trim()).collect();
                req_headers["Host"] = json!(hosts);
            }
            stream["tcpSettings"] = json!({
                "header": {
                    "type": "http",
                    "request": {
                        "path": [if p.path.is_empty() { "/" } else { p.path }],
                        "headers": req_headers
                    }
                }
            });
        }
        _ => {}
    }

    stream
}

fn param_allow_insecure(params: &HashMap<String, String>) -> bool {
    params
        .get("allowInsecure")
        .or_else(|| params.get("insecure"))
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn json_allow_insecure(data: &Value) -> bool {
    for key in ["allowInsecure", "insecure", "skip-cert-verify"] {
        if let Some(v) = data.get(key) {
            if v.as_bool() == Some(true) || v.as_u64() == Some(1) {
                return true;
            }
            if let Some(s) = v.as_str() {
                if s == "1" || s.eq_ignore_ascii_case("true") {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn strip_ipv6_brackets(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

fn parse_vless(uri: &str) -> Option<(String, Value)> {
    let parsed = Url::parse(uri).ok()?;
    let uuid = percent_decode(parsed.username());
    if uuid.is_empty() {
        return None;
    }
    let address = strip_ipv6_brackets(parsed.host_str()?);
    if address.is_empty() {
        return None;
    }
    let port = parsed.port().unwrap_or(443);
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();

    let remark = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));

    let net = params.get("type").map(String::as_str).unwrap_or("tcp");
    let security = params.get("security").map(String::as_str).unwrap_or("none");
    let host = params.get("host").map(String::as_str).unwrap_or("");
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(host);
    let fp = params.get("fp").map(String::as_str).unwrap_or("chrome");
    let path = params.get("path").map(String::as_str).unwrap_or("/");
    let service_name = params
        .get("serviceName")
        .or_else(|| params.get("path"))
        .map(String::as_str)
        .unwrap_or("");
    let header_type = params.get("headerType").map(String::as_str).unwrap_or("");
    let alpn = params.get("alpn").map(String::as_str).unwrap_or("");
    let pbk = params.get("pbk").map(String::as_str).unwrap_or("");
    let sid = params.get("sid").map(String::as_str).unwrap_or("");
    let spx = params.get("spx").map(String::as_str).unwrap_or("");
    let mode = params.get("mode").map(String::as_str).unwrap_or("");
    let flow = params.get("flow").map(String::as_str).unwrap_or("");
    let encryption = params
        .get("encryption")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");

    let stream = build_stream_settings(&StreamParams {
        net_raw: net,
        security_raw: security,
        sni,
        fp,
        path,
        host,
        service_name,
        header_type,
        alpn,
        pbk,
        sid,
        spx,
        mode,
        allow_insecure: param_allow_insecure(&params),
    });

    let mut settings = json!({
        "address": address,
        "port": port,
        "id": uuid,
        "encryption": encryption
    });
    if !flow.is_empty() {
        settings["flow"] = json!(flow);
    }

    let outbound = json!({
        "protocol": "vless",
        "settings": settings,
        "streamSettings": stream
    });

    Some((remark, outbound))
}

fn parse_vmess(uri: &str) -> Option<(String, Value)> {
    let raw = uri.strip_prefix("vmess://")?;
    let decoded = decode_base64_flexible(raw)?;
    let data: Value = serde_json::from_slice(&decoded).ok()?;

    let address = strip_ipv6_brackets(data.get("add")?.as_str()?.trim());
    let port_raw = data
        .get("port")?
        .as_u64()
        .or_else(|| data.get("port")?.as_str()?.trim().parse().ok())?;
    let port = u16::try_from(port_raw).ok()?;
    let uuid = data.get("id")?.as_str()?.trim().to_string();
    if address.is_empty() || uuid.is_empty() || port == 0 {
        return None;
    }

    let remark = data
        .get("ps")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));

    let aid = data
        .get("aid")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()))
        .unwrap_or(0);
    let scy = data
        .get("scy")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let net = data.get("net").and_then(|v| v.as_str()).unwrap_or("tcp");
    let tls = data.get("tls").and_then(|v| v.as_str()).unwrap_or("");
    let host = data.get("host").and_then(|v| v.as_str()).unwrap_or("");
    let fallback_host = if !host.is_empty() { Some(host) } else { None };
    let sni = data
        .get("sni")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or(fallback_host)
        .unwrap_or(&address);
    let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let fp = data.get("fp").and_then(|v| v.as_str()).unwrap_or("");
    let alpn = data.get("alpn").and_then(|v| v.as_str()).unwrap_or("");
    let header_type = data.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let mode = if net.eq_ignore_ascii_case("grpc") && header_type.eq_ignore_ascii_case("multi") {
        "multi"
    } else {
        ""
    };

    let security = if tls.eq_ignore_ascii_case("tls") {
        "tls"
    } else {
        "none"
    };

    let stream = build_stream_settings(&StreamParams {
        net_raw: net,
        security_raw: security,
        sni,
        fp,
        path,
        host,
        service_name: path,
        header_type,
        alpn,
        pbk: "",
        sid: "",
        spx: "",
        mode,
        allow_insecure: json_allow_insecure(&data),
    });

    let outbound = json!({
        "protocol": "vmess",
        "settings": {
            "address": address,
            "port": port,
            "id": uuid,
            "alterId": aid,
            "security": scy
        },
        "streamSettings": stream
    });

    Some((remark, outbound))
}

fn parse_trojan(uri: &str) -> Option<(String, Value)> {
    let parsed = Url::parse(uri).ok()?;
    let password = percent_decode(parsed.username());
    if password.is_empty() {
        return None;
    }
    let address = strip_ipv6_brackets(parsed.host_str()?);
    if address.is_empty() {
        return None;
    }
    let port = parsed.port().unwrap_or(443);
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();

    let remark = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{address}:{port}"));

    let net = params.get("type").map(String::as_str).unwrap_or("tcp");
    let security = params.get("security").map(String::as_str).unwrap_or("tls");
    let host = params.get("host").map(String::as_str).unwrap_or("");
    let sni = params
        .get("sni")
        .or_else(|| params.get("peer"))
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&address);
    let fp = params.get("fp").map(String::as_str).unwrap_or("chrome");
    let path = params.get("path").map(String::as_str).unwrap_or("/");
    let service_name = params
        .get("serviceName")
        .or_else(|| params.get("path"))
        .map(String::as_str)
        .unwrap_or("");
    let header_type = params.get("headerType").map(String::as_str).unwrap_or("");
    let alpn = params.get("alpn").map(String::as_str).unwrap_or("");
    let pbk = params.get("pbk").map(String::as_str).unwrap_or("");
    let sid = params.get("sid").map(String::as_str).unwrap_or("");
    let spx = params.get("spx").map(String::as_str).unwrap_or("");
    let mode = params.get("mode").map(String::as_str).unwrap_or("");

    let stream = build_stream_settings(&StreamParams {
        net_raw: net,
        security_raw: security,
        sni,
        fp,
        path,
        host,
        service_name,
        header_type,
        alpn,
        pbk,
        sid,
        spx,
        mode,
        allow_insecure: param_allow_insecure(&params),
    });

    let outbound = json!({
        "protocol": "trojan",
        "settings": {
            "address": address,
            "port": port,
            "password": password
        },
        "streamSettings": stream
    });

    Some((remark, outbound))
}

fn parse_shadowsocks(uri: &str) -> Option<(String, Value)> {
    let rest = uri.strip_prefix("ss://")?;
    let (body, remark) = match rest.split_once('#') {
        Some((b, f)) => {
            let dec = percent_decode(f);
            let name = if dec.trim().is_empty() {
                String::new()
            } else {
                dec.trim().to_string()
            };
            (b, name)
        }
        None => (rest, String::new()),
    };

    let (main_part, query_part) = body.split_once('?').unwrap_or((body, ""));
    // Xray shadowsocks outbound does not execute external SIP003 plugins.
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("plugin") && !v.trim().is_empty() {
                return None;
            }
        }
    }

    let main_part = main_part.trim_end_matches('/');

    let (userinfo_raw, hostport_raw) = if let Some((u, hp)) = main_part.rsplit_once('@') {
        (u.to_string(), hp.to_string())
    } else {
        let decoded = decode_base64_flexible(main_part)?;
        let decoded_str = String::from_utf8(decoded).ok()?;
        let (u, hp) = decoded_str.rsplit_once('@')?;
        (u.to_string(), hp.to_string())
    };

    let (host_raw, port_str) = hostport_raw.rsplit_once(':')?;
    let address = strip_ipv6_brackets(host_raw);
    let port: u16 = port_str.trim().parse().ok()?;
    if address.is_empty() || port == 0 {
        return None;
    }

    let userinfo_decoded = if userinfo_raw.contains(':') {
        percent_decode(&userinfo_raw)
    } else {
        let b = decode_base64_flexible(&userinfo_raw)?;
        String::from_utf8(b).ok()?
    };

    let (method, password) = userinfo_decoded.split_once(':')?;
    let method = method.trim().to_string();
    let password = password.to_string();
    if method.is_empty() || password.is_empty() {
        return None;
    }

    let final_remark = if remark.is_empty() {
        format!("{address}:{port}")
    } else {
        remark
    };

    let outbound = json!({
        "protocol": "shadowsocks",
        "settings": {
            "address": address,
            "port": port,
            "method": method,
            "password": password
        }
    });

    Some((final_remark, outbound))
}

pub(crate) fn normalize_scheme(uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let lower = scheme.to_ascii_lowercase();
    match lower.as_str() {
        "vless" | "vmess" | "trojan" | "ss" | "hysteria2" | "hy2" | "tuic" | "wireguard" | "wg" => {
            Some(format!("{lower}://{rest}"))
        }
        _ => None,
    }
}

pub(crate) fn is_singbox_only_protocol(proto: &str) -> bool {
    matches!(proto, "HY2" | "TUIC" | "WG")
}

fn parse_url_stub(uri: &str, proto_name: &str, default_port: u16) -> Option<(String, Value)> {
    let u = Url::parse(uri).ok()?;
    let host = strip_ipv6_brackets(u.host_str()?);
    if host.is_empty() {
        return None;
    }
    let port = u.port().unwrap_or(default_port);
    let remark = u
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let outbound = json!({
        "protocol": proto_name,
        "settings": { "address": host, "port": port }
    });
    Some((remark, outbound))
}

pub fn parse_uri(uri: &str) -> Option<(&'static str, String, Value)> {
    let u = normalize_scheme(uri)?;
    if u.starts_with("vless://") {
        let (r, o) = parse_vless(&u)?;
        Some(("VLESS", r, o))
    } else if u.starts_with("vmess://") {
        let (r, o) = parse_vmess(&u)?;
        Some(("VMESS", r, o))
    } else if u.starts_with("trojan://") {
        let (r, o) = parse_trojan(&u)?;
        Some(("TROJAN", r, o))
    } else if u.starts_with("ss://") {
        let (r, o) = parse_shadowsocks(&u)?;
        Some(("SS", r, o))
    } else if u.starts_with("hysteria2://") || u.starts_with("hy2://") {
        let (r, o) = parse_url_stub(&u, "hysteria2", 443)?;
        Some(("HY2", r, o))
    } else if u.starts_with("tuic://") {
        let (r, o) = parse_url_stub(&u, "tuic", 443)?;
        Some(("TUIC", r, o))
    } else if u.starts_with("wireguard://") || u.starts_with("wg://") {
        let (r, o) = parse_url_stub(&u, "wireguard", 51820)?;
        Some(("WG", r, o))
    } else {
        None
    }
}

pub(crate) fn extract_host_port(outbound: &Value) -> Option<(String, u16)> {
    let settings = outbound.get("settings")?;
    if let (Some(host), Some(port)) = (
        settings.get("address").and_then(|v| v.as_str()),
        settings.get("port").and_then(|v| v.as_u64()),
    ) {
        return Some((host.to_string(), port as u16));
    }
    if let Some(vnext) = settings
        .get("vnext")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        let host = vnext.get("address")?.as_str()?.to_string();
        let port = vnext.get("port")?.as_u64()? as u16;
        return Some((host, port));
    }
    if let Some(srv) = settings
        .get("servers")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    {
        let host = srv.get("address")?.as_str()?.to_string();
        let port = srv.get("port")?.as_u64()? as u16;
        return Some((host, port));
    }
    None
}

pub(crate) async fn resolve_server_ipv4s(outbound: &Value) -> Vec<String> {
    let Some((host, port)) = extract_host_port(outbound) else {
        return Vec::new();
    };
    if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
        return vec![v4.to_string()];
    }
    let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host(format!("{host}:{port}")),
    )
    .await
    else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut ips = Vec::new();
    for a in addrs {
        if let SocketAddr::V4(v4) = a {
            let s = v4.ip().to_string();
            if seen.insert(s.clone()) {
                ips.push(s);
            }
        }
    }
    ips
}

fn ensure_sockopt(outbound: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    if !outbound
        .get("streamSettings")
        .map(|v| v.is_object())
        .unwrap_or(false)
    {
        outbound["streamSettings"] = json!({});
    }
    let stream = outbound
        .get_mut("streamSettings")
        .and_then(|v| v.as_object_mut())?;
    let sockopt = stream.entry("sockopt").or_insert_with(|| json!({}));
    sockopt.as_object_mut()
}

pub(crate) fn apply_fragment_if_enabled(outbound: &mut Value, enabled: bool) -> bool {
    if !enabled {
        return false;
    }
    if let Some(obj) = ensure_sockopt(outbound) {
        obj.insert("dialerProxy".to_string(), json!("fragment"));
        obj.insert("tcpNoDelay".to_string(), json!(true));
    }
    true
}

pub(crate) fn apply_outbound_interface(outbound: &mut Value, iface_name: Option<&str>) {
    if let Some(iface) = iface_name {
        if let Some(obj) = ensure_sockopt(outbound) {
            obj.insert("interface".to_string(), json!(iface));
        }
    }
}

fn outbound_uses_xtls_vision(outbound: &Value) -> bool {
    let settings = outbound.get("settings");
    let flat_flow = settings
        .and_then(|s| s.get("flow"))
        .and_then(|f| f.as_str());
    let legacy_flow = settings
        .and_then(|s| s.get("vnext"))
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|n| n.get("users"))
        .and_then(|u| u.as_array())
        .and_then(|a| a.first())
        .and_then(|u| u.get("flow"))
        .and_then(|f| f.as_str());
    flat_flow
        .or(legacy_flow)
        .map(|f| f.to_ascii_lowercase().contains("vision"))
        .unwrap_or(false)
}

pub(crate) fn apply_mux_if_enabled(outbound: &mut Value, enabled: bool, concurrency: u16) {
    if !enabled || outbound_uses_xtls_vision(outbound) {
        return;
    }
    outbound["mux"] = json!({
        "enabled": true,
        "concurrency": concurrency.clamp(1, 64),
        "xudpConcurrency": 16,
        "xudpProxyUDP443": "reject"
    });
}

pub(crate) fn build_fragment_outbound(iface_name: Option<&str>, length: &str, interval: &str) -> Value {
    let mut sockopt = json!({ "tcpNoDelay": true });
    if let Some(iface) = iface_name {
        sockopt["interface"] = json!(iface);
    }
    json!({
        "tag": "fragment",
        "protocol": "freedom",
        "settings": {
            "fragment": {
                "packets": "tlshello",
                "length": length,
                "interval": interval
            }
        },
        "streamSettings": {
            "sockopt": sockopt
        }
    })
}

fn read_proto_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn skip_proto_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_proto_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= buf.len()).then_some(())
        }
        2 => {
            let len = read_proto_varint(buf, pos)? as usize;
            *pos = pos.checked_add(len)?;
            (*pos <= buf.len()).then_some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= buf.len()).then_some(())
        }
        _ => None,
    }
}

pub(crate) fn parse_geo_dat_tags_from_bytes(buf: &[u8]) -> HashSet<String> {
    let mut tags = HashSet::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_proto_varint(buf, &mut pos) else {
            break;
        };
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let Some(len) = read_proto_varint(buf, &mut pos) else {
                break;
            };
            let end = match pos.checked_add(len as usize) {
                Some(e) if e <= buf.len() => e,
                _ => break,
            };
            let entry = &buf[pos..end];
            pos = end;

            let mut epos = 0usize;
            while epos < entry.len() {
                let Some(etag) = read_proto_varint(entry, &mut epos) else {
                    break;
                };
                let efield = etag >> 3;
                let ewire = etag & 0x07;
                if efield == 1 && ewire == 2 {
                    let Some(slen) = read_proto_varint(entry, &mut epos) else {
                        break;
                    };
                    let send = match epos.checked_add(slen as usize) {
                        Some(e) if e <= entry.len() => e,
                        _ => break,
                    };
                    if let Ok(code) = std::str::from_utf8(&entry[epos..send]) {
                        let clean = code.trim();
                        if !clean.is_empty() {
                            tags.insert(clean.to_ascii_uppercase());
                        }
                    }
                    break;
                } else if skip_proto_field(entry, &mut epos, ewire).is_none() {
                    break;
                }
            }
        } else if skip_proto_field(buf, &mut pos, wire_type).is_none() {
            break;
        }
    }
    tags
}

pub(crate) fn read_geo_dat_tags(path: &Path) -> HashSet<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return HashSet::new();
    };
    parse_geo_dat_tags_from_bytes(&bytes)
}

pub(crate) fn build_routing_rules(
    settings: &AppSettings,
    geoip_tags: &HashSet<String>,
    geosite_tags: &HashSet<String>,
    direct_dns_ip: Option<&str>,
    is_tun: bool,
) -> Vec<Value> {
    let mut rules: Vec<Value> = Vec::new();

    // Hijack DNS queries (port 53) from TUN / local SOCKS into Xray's built-in DNS outbound
    // so UDP-hostile proxies never stall Windows DNS lookups.
    let dns_inbounds = if is_tun {
        json!(["socks-in", "tun-in"])
    } else {
        json!(["socks-in"])
    };
    rules.push(json!({
        "type": "field",
        "inboundTag": dns_inbounds,
        "port": 53,
        "outboundTag": "dns-out"
    }));

    // Route internal Xray DNS queries targeting the direct/local DNS server directly
    // (only used for Iranian domains and the VPN server's own hostname).
    if let Some(ddns) = direct_dns_ip.filter(|ip| ip.parse::<IpAddr>().is_ok()) {
        rules.push(json!({
            "type": "field",
            "inboundTag": ["dns-internal"],
            "ip": [ddns],
            "outboundTag": "direct"
        }));
    }
    // All other internal Xray DNS queries (1.1.1.1 / 8.8.8.8 / remote_dns) MUST go via proxy
    // so ISP DNS poisoning can never hijack foreign domains like YouTube or Gemini.
    rules.push(json!({
        "type": "field",
        "inboundTag": ["dns-internal"],
        "outboundTag": "proxy"
    }));

    // Block QUIC (UDP 443) so browsers immediately use fast TCP HTTP/2 instead of stalling
    // for 5-10 seconds on UDP-throttled proxies (dramatically accelerates YouTube).
    if settings.block_quic {
        rules.push(json!({
            "type": "field",
            "network": "udp",
            "port": 443,
            "outboundTag": "block"
        }));
    }

    if settings.block_ads && geosite_tags.contains("CATEGORY-ADS-ALL") {
        rules.push(json!({
            "type": "field",
            "domain": ["geosite:category-ads-all"],
            "outboundTag": "block"
        }));
    }

    if settings.routing_mode != "global" {
        let mut private_ips = vec![
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ];
        if settings.enable_ipv6 {
            private_ips.extend(["::1/128", "fc00::/7", "fe80::/10"]);
        }
        if geoip_tags.contains("PRIVATE") {
            private_ips.push("geoip:private");
        }
        rules.push(json!({
            "type": "field",
            "ip": private_ips,
            "outboundTag": "direct"
        }));
    } else {
        rules.push(json!({
            "type": "field",
            "ip": ["127.0.0.0/8"],
            "outboundTag": "direct"
        }));
    }

    // Custom user-defined proxy/direct domain rules take precedence over default routing.
    if !settings.custom_proxy_domains.is_empty() {
        let doms: Vec<String> = settings
            .custom_proxy_domains
            .iter()
            .map(|d| format!("domain:{d}"))
            .collect();
        rules.push(json!({
            "type": "field",
            "domain": doms,
            "outboundTag": "proxy"
        }));
    }
    if !settings.custom_direct_domains.is_empty() {
        let doms: Vec<String> = settings
            .custom_direct_domains
            .iter()
            .map(|d| format!("domain:{d}"))
            .collect();
        rules.push(json!({
            "type": "field",
            "domain": doms,
            "outboundTag": "direct"
        }));
    }

    if settings.routing_mode == "bypass_iran" {
        let mut iran_domains: Vec<&str> = vec![
            "regexp:.*\\.ir$",
            "domain:digikala.com",
            "domain:aparat.com",
            "domain:divar.ir",
            "domain:snapp.ir",
            "domain:torob.com",
            "domain:rubika.ir",
            "domain:eitaa.com",
            "domain:bale.ai",
            "domain:shaparak.ir",
        ];
        if geosite_tags.contains("IR") {
            iran_domains.push("geosite:ir");
        } else if geosite_tags.contains("CATEGORY-IR") {
            iran_domains.push("geosite:category-ir");
        }
        rules.push(json!({
            "type": "field",
            "domain": iran_domains,
            "outboundTag": "direct"
        }));

        if geoip_tags.contains("IR") {
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:ir"],
                "outboundTag": "direct"
            }));
        }
    }

    rules.push(json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": "proxy"
    }));
    rules
}

pub fn extract_uris_from_payload(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut non_uri_lines = Vec::new();

    for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(norm) = normalize_scheme(line) {
            out.push(norm);
        } else {
            non_uri_lines.push(line);
        }
    }

    if !non_uri_lines.is_empty() {
        let joined = non_uri_lines.join("");
        if let Some(decoded) = decode_base64_flexible(&joined) {
            let text = String::from_utf8_lossy(&decoded);
            for line in text.lines().map(str::trim) {
                if let Some(norm) = normalize_scheme(line) {
                    out.push(norm);
                }
            }
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Subscription fetcher & headers
// ---------------------------------------------------------------------------

pub(crate) fn parse_userinfo(header_val: &str) -> Option<SubUsage> {
    let mut upload = 0u64;
    let mut download = 0u64;
    let mut total = 0u64;
    let mut expire = 0u64;
    let mut found_any = false;

    for part in header_val.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if let Ok(num) = v.trim().parse::<u64>() {
                match key.as_str() {
                    "upload" => {
                        upload = num;
                        found_any = true;
                    }
                    "download" => {
                        download = num;
                        found_any = true;
                    }
                    "total" => {
                        total = num;
                        found_any = true;
                    }
                    "expire" => {
                        expire = num;
                        found_any = true;
                    }
                    _ => {}
                }
            }
        }
    }

    if found_any {
        Some(SubUsage {
            upload,
            download,
            total,
            expire,
        })
    } else {
        None
    }
}

pub(crate) fn parse_profile_title(header_val: &str) -> Option<String> {
    let v = header_val.trim();
    if v.is_empty() {
        return None;
    }
    if let Some(b64) = v.strip_prefix("base64:") {
        let bytes = decode_base64_flexible(b64)?;
        let s = String::from_utf8_lossy(&bytes).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    } else {
        Some(percent_decode(v))
    }
}

pub struct FetchedSub {
    pub uris: Vec<String>,
    pub usage: Option<SubUsage>,
    pub title: Option<String>,
}

pub async fn fetch_subscription(
    url: &str,
    use_proxy: bool,
    allow_insecure: bool,
    vpn_connected: bool,
    socks_port: u16,
) -> Result<FetchedSub, String> {
    if use_proxy && !vpn_connected {
        return Err("Proxy fetch is enabled, but you are not connected.".to_string());
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("v2rayN/7.0");

    if allow_insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }

    if use_proxy {
        let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
            .map_err(|e| format!("Proxy configuration failed: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        // Explicitly bypass Windows system proxy when user wants direct subscription fetch.
        builder = builder.no_proxy();
    }

    let client = builder
        .build()
        .map_err(|e| format!("Failed to create HTTP client: {e}"))?;

    let resp = client
        .get(url.trim())
        .send()
        .await
        .map_err(|e| format!("Subscription fetch failed: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Subscription server returned HTTP {status}."));
    }

    let usage = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|h| h.to_str().ok())
        .and_then(parse_userinfo);

    let title = resp
        .headers()
        .get("profile-title")
        .and_then(|h| h.to_str().ok())
        .and_then(parse_profile_title);

    let body = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read subscription body: {e}"))?;

    let uris = extract_uris_from_payload(&body);
    if uris.is_empty() {
        return Err("No valid servers (VLESS / VMess / Trojan / SS) found.".to_string());
    }

    Ok(FetchedSub { uris, usage, title })
}

fn server_match_key(uri: &str) -> Option<String> {
    let (_, _, outbound) = parse_uri(uri)?;
    let (host, port) = extract_host_port(&outbound)?;
    let proto = outbound
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    Some(format!("{proto}|{host}:{port}"))
}

pub fn merge_sub_servers(
    data: &mut AppData,
    sub_id: &str,
    uris: &[String],
) -> (usize, usize, HashMap<String, String>) {
    let mut prev_by_uri: HashMap<String, ServerItem> = HashMap::new();
    let mut prev_by_key: HashMap<String, ServerItem> = HashMap::new();

    data.servers.retain(|s| {
        if s.source_id.as_deref() == Some(sub_id) {
            prev_by_uri.insert(s.uri.clone(), s.clone());
            if let Some(k) = server_match_key(&s.uri) {
                prev_by_key.entry(k).or_insert_with(|| s.clone());
            }
            false
        } else {
            true
        }
    });

    let mut added = 0usize;
    let mut skipped = 0usize;
    let mut id_remaps: HashMap<String, String> = HashMap::new();
    let mut seen_in_sub: HashSet<String> = HashSet::new();

    for uri in uris {
        let u = uri.trim();
        if !seen_in_sub.insert(u.to_string()) {
            continue;
        }

        if let Some((proto, remark, _)) = parse_uri(u) {
            let id = fnv1a_hex(&format!("{sub_id}|{u}"));
            let matched_prev = prev_by_uri
                .remove(u)
                .or_else(|| server_match_key(u).and_then(|k| prev_by_key.remove(&k)));

            if let Some(mut existing) = matched_prev {
                if existing.id != id {
                    id_remaps.insert(existing.id.clone(), id.clone());
                }
                existing.id = id;
                existing.uri = u.to_string();
                existing.name = remark;
                existing.protocol = proto.to_string();
                // Always reset all test/ping metrics when a subscription is updated.
                existing.ping_ms = None;
                existing.country = None;
                existing.gemini.clear();
                existing.tested_at = None;
                data.servers.push(existing);
            } else {
                data.servers.push(ServerItem {
                    id,
                    uri: u.to_string(),
                    name: remark,
                    protocol: proto.to_string(),
                    source_id: Some(sub_id.to_string()),
                    ping_ms: None,
                    country: None,
                    gemini: String::new(),
                    favorite: false,
                    tested_at: None,
                    note: String::new(),
                });
            }
            added += 1;
        } else {
            skipped += 1;
        }
    }

    (added, skipped, id_remaps)
}

