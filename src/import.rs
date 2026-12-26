use crate::{MAX_IMPORT, Result};
use base64::{Engine, engine::general_purpose as b64};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub uri: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    SingBox,
    Xray,
}

pub struct Parsed {
    pub name: String,
    pub host: String,
    pub protocol: String,
    pub outbound: Value,
    pub engine: EngineKind,
    /// An older profile requested Mux on a protocol that no longer implements it.
    pub separate_connections: bool,
}

fn decode(s: &str) -> Result<String> {
    percent_decode_str(s)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| "Некорректная кодировка ссылки.".into())
}

fn from_base64(s: &str) -> Result<String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    [
        b64::STANDARD,
        b64::STANDARD_NO_PAD,
        b64::URL_SAFE,
        b64::URL_SAFE_NO_PAD,
    ]
    .iter()
    .find_map(|engine| engine.decode(&s).ok())
    .and_then(|v| String::from_utf8(v).ok())
    .ok_or_else(|| "Некорректный Base64.".into())
}

fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

pub(crate) fn validate_uuid(s: &str) -> Result<()> {
    if s.len() != 36
        || !s.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        return Err("Неверный UUID сервера.".into());
    }
    Ok(())
}

// The WebSocket dialers in both bundled cores send HTTP/1.1 Upgrade.
// Advertising h2/h3 can negotiate a protocol that cannot carry that request.
// Only change the runtime TLS settings. Preserve the subscription and all other transports.
pub(crate) fn normalize_alpn(transport: &str, security: &str, settings: &mut Value) {
    if transport == "ws" && security == "tls" {
        settings["alpn"] = json!(["http/1.1"]);
    }
}

pub(crate) fn tls(q: &BTreeMap<String, String>, host: &str, security: &str) -> Result<Value> {
    if security != "tls" && security != "reality" {
        return Err("Для VLESS/Trojan требуется TLS или Reality.".into());
    }
    if q.get("sni").zip(q.get("peer")).is_some_and(|(a, b)| a != b) {
        return Err("Параметры sni и peer противоречат друг другу.".into());
    }
    if security != "reality"
        && ["pbk", "sid", "spx", "pqv"]
            .iter()
            .any(|key| q.contains_key(*key))
    {
        return Err("Параметры Reality требуют security=reality.".into());
    }
    if let Some(path) = q.get("spx")
        && !path.is_empty()
        && (!path.starts_with('/')
            || path.starts_with("//")
            || path.len() > 2048
            || path
                .chars()
                .any(|c| c.is_control() || matches!(c, '?' | '#' | '%' | '\\')))
    {
        return Err("Reality: для spiderX укажите простой путь без параметров.".into());
    }
    if let Some(key) = q.get("pqv")
        && !key.is_empty()
        && b64::URL_SAFE_NO_PAD
            .decode(key)
            .map_or(true, |bytes| bytes.len() != 1952)
    {
        return Err("Неверный ключ проверки Reality.".into());
    }
    let name = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .filter(|value| !value.is_empty())
        .map_or(host, String::as_str);
    let mut result = json!({"enabled":true, "server_name":name, "insecure":false});
    if let Some(alpn) = q.get("alpn") {
        result["alpn"] = json!(
            alpn.split(',')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        );
    }
    if let Some(transport) = q.get("type") {
        normalize_alpn(transport, security, &mut result);
    }
    if let Some(fp) = q.get("fp") {
        if ![
            "chrome",
            "firefox",
            "edge",
            "safari",
            "360",
            "qq",
            "ios",
            "android",
            "random",
            "randomized",
        ]
        .contains(&fp.as_str())
        {
            return Err("Неподдерживаемый TLS fingerprint.".into());
        }
        result["utls"] = json!({"enabled":true,"fingerprint":fp});
    }
    if security == "reality" {
        let key = q
            .get("pbk")
            .ok_or("В Reality отсутствует публичный ключ.")?;
        if b64::URL_SAFE_NO_PAD
            .decode(key)
            .map_or(true, |v| v.len() != 32)
        {
            return Err("Неверный публичный ключ Reality.".into());
        }
        let sid = q.get("sid").map_or("", String::as_str);
        if sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err("Неверный short ID Reality.".into());
        }
        result["reality"] = json!({"enabled":true,"public_key":key,"short_id":sid});
        if result.get("utls").is_none() {
            result["utls"] = json!({"enabled":true,"fingerprint":"chrome"});
        }
    }
    Ok(result)
}

pub(crate) fn ss_method(name: &str) -> Result<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => Ok("aes-128-gcm"),
        "aes-256-gcm" | "aead_aes_256_gcm" => Ok("aes-256-gcm"),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
            Ok("chacha20-ietf-poly1305")
        }
        "xchacha20-ietf-poly1305" | "xchacha20-poly1305" | "aead_xchacha20_poly1305" => {
            Ok("xchacha20-ietf-poly1305")
        }
        "2022-blake3-aes-128-gcm" => Ok("2022-blake3-aes-128-gcm"),
        "2022-blake3-aes-256-gcm" => Ok("2022-blake3-aes-256-gcm"),
        "2022-blake3-chacha20-poly1305" => Ok("2022-blake3-chacha20-poly1305"),
        _ => Err("Нужен поддерживаемый AEAD-метод Shadowsocks.".into()),
    }
}

fn network_name(name: &str) -> &str {
    match name {
        "raw" => "tcp",
        "websocket" => "ws",
        "splithttp" => "xhttp",
        _ => name,
    }
}

// Use Xray only when the link needs options that sing-box cannot preserve.
fn transport(q: &BTreeMap<String, String>, out: &mut Value) -> Result<bool> {
    let kind = q.get("type").map_or("tcp", String::as_str);
    let set = |key: &str| q.get(key).is_some_and(|s| !s.is_empty());
    if q.get("headerType")
        .is_some_and(|v| !v.is_empty() && v != "none")
    {
        return Err("Неподдерживаемый headerType транспорта.".into());
    }
    if (kind != "xhttp" && (q.contains_key("extra") || q.contains_key("xPaddingBytes")))
        || (!matches!(kind, "ws" | "xhttp" | "httpupgrade") && (set("host") || set("path")))
        || (kind != "grpc" && (set("serviceName") || set("authority")))
        || (!matches!(kind, "grpc" | "xhttp") && set("mode"))
    {
        return Err("Параметры не соответствуют выбранному транспорту.".into());
    }
    match kind {
        "tcp" => {}
        "ws" => {
            out["transport"] =
                json!({"type":"ws", "path":q.get("path").map_or("/", String::as_str)});
            if let Some(host) = q.get("host") {
                out["transport"]["headers"] = json!({"Host":host});
            }
            // Some VLESS exporters combine a browser fingerprint with h2/h3 only.
            // Even after fixing ALPN, the sing-box handshake can fail on these
            // endpoints. Use the existing Xray bridge once, without trying two
            // handshakes or changing the path, certificate name or credentials.
            if out["type"] == "vless"
                && set("fp")
                && q.get("security").is_some_and(|s| s == "tls")
                && let Some(alpn) = q.get("alpn")
            {
                let mut protocols = alpn.split(',').map(str::trim).filter(|s| !s.is_empty());
                return Ok(protocols.clone().any(|s| matches!(s, "h2" | "h3"))
                    && !protocols.any(|s| s == "http/1.1"));
            }
        }
        "grpc" => {
            let mode = q.get("mode").map_or("gun", String::as_str);
            if !matches!(mode, "gun" | "multi") {
                return Err("gRPC: нужен режим gun или multi.".into());
            }
            out["transport"] = json!({"type":"grpc", "service_name":q.get("serviceName").map_or("", String::as_str)});
            return Ok(mode == "multi" || set("authority"));
        }
        "httpupgrade" | "xhttp" => return Ok(true),
        _ => return Err("Этот транспорт не поддерживается для данного протокола.".into()),
    }
    Ok(false)
}

fn xray_mux(q: &BTreeMap<String, String>) -> Result<Option<u8>> {
    let enabled = match q.get("mux").map(String::as_str) {
        None | Some("0" | "false") => false,
        Some("1" | "true") => true,
        _ => return Err("Параметр mux должен быть true/false или 1/0.".into()),
    };
    let number = |key: &str| {
        q.get(key)
            .map(|v| v.parse::<i32>())
            .transpose()
            .map_err(|_| "Параметр параллелизма Mux должен быть целым числом.".to_string())
    };
    let standard = number("concurrency")?;
    let alias = number("muxConcurrency")?;
    if standard.zip(alias).is_some_and(|(a, b)| a != b) {
        return Err("Параметры параллелизма Mux противоречат друг другу.".into());
    }
    if !enabled {
        return Ok(None);
    }
    match alias.or(standard).unwrap_or(0) {
        0 => Ok(Some(8)),
        n @ 1..=128 => Ok(Some(n as u8)),
        _ => Err("Для включённого TCP Mux допустим параллелизм от 1 до 128.".into()),
    }
}

fn canonical_parameter(key: &str) -> &str {
    match key {
        "serverName" | "servername" | "server_name" => "sni",
        "fingerprint" => "fp",
        "x_padding_bytes" => "xPaddingBytes",
        "publicKey" | "public-key" => "pbk",
        "shortId" | "short-id" => "sid",
        "spiderX" => "spx",
        "mldsa65Verify" => "pqv",
        "hop-interval" | "hop_interval" => "hopInterval",
        "service_name" | "service-name" => "serviceName",
        "allow_insecure" | "allow-insecure" | "skip-cert-verify" => "allowInsecure",
        _ => key,
    }
}

#[path = "import_proxy.rs"]
pub(crate) mod proxy;
pub use proxy::plain_proxy;

pub fn parse_uri(uri: &str) -> Result<Parsed> {
    if uri.len() > 65536 {
        return Err("Ссылка слишком длинная.".into());
    }
    if uri.chars().any(char::is_control) {
        return Err("В ссылке присутствуют управляющие символы.".into());
    }
    let normalized;
    let uri = if let Some((scheme, rest)) = uri.split_once("://")
        && scheme.bytes().any(|b| b.is_ascii_uppercase())
    {
        normalized = format!("{}://{rest}", scheme.to_ascii_lowercase());
        normalized.as_str()
    } else {
        uri
    };
    if plain_proxy(uri) {
        return proxy::parse(uri);
    }
    if uri.starts_with(crate::xray::PREFIX) {
        return crate::xray::parse_uri(uri);
    }
    if uri.starts_with("vmess://") && !uri.split('#').next().unwrap_or("").contains('@') {
        return parse_vmess(uri);
    }
    // Parse the Base64 authority before URL parsing: standard Base64 can
    // contain '/', and legacy passwords can contain literal '#', '@' or ':'.
    let expanded;
    let uri = if let Some(rest) = uri.strip_prefix("ss://") {
        let (body, label) = rest.split_once('#').unwrap_or((rest, ""));
        let normalized = match body.rsplit_once('@') {
            None => {
                let decoded = from_base64(&decode(body)?)?;
                let (auth, server) = decoded
                    .rsplit_once('@')
                    .ok_or("В Shadowsocks нет адреса.")?;
                if server.contains(['?', '#', '/']) || server.chars().any(char::is_control) {
                    return Err("Неверный адрес Shadowsocks.".into());
                }
                Some(format!("{}@{server}", b64::URL_SAFE_NO_PAD.encode(auth)))
            }
            Some((auth, server)) if !auth.contains(':') && auth.contains('/') => Some(format!(
                "{}@{server}",
                b64::URL_SAFE_NO_PAD.encode(from_base64(&decode(auth)?)?)
            )),
            _ => None,
        };
        if let Some(authority) = normalized {
            expanded = format!("ss://{authority}#{label}");
            expanded.as_str()
        } else {
            uri
        }
    } else {
        uri
    };
    let (uri, port_list) = hy2_uri(uri);
    let u = Url::parse(&uri).map_err(|_| "Некорректная ссылка сервера.")?;
    let raw_host = u.host_str().ok_or("В ссылке нет адреса сервера.")?;
    let host = match url::Host::parse(raw_host).map_err(|_| "Неверное имя VPN-сервера.")?
    {
        url::Host::Ipv6(v) => v.to_string(),
        value => value.to_string(),
    };
    if host.is_empty() || host.len() > 253 {
        return Err("Неверный адрес сервера.".into());
    }
    let port = u.port().unwrap_or(443);
    if port == 0 {
        return Err("Порт должен быть от 1 до 65535.".into());
    }
    let mut q = BTreeMap::new();
    // URL form decoding is lossy for invalid UTF-8. Reject that case before
    // interpreting parameters, especially SNI and passwords.
    if let Some(query) = u.query()
        && query.contains('%')
        && percent_decode_str(query).decode_utf8().is_err()
    {
        return Err("Некорректная кодировка параметров.".into());
    }
    for (key, value) in u.query_pairs() {
        let key = canonical_parameter(&key);
        let mut value = value.into_owned();
        if matches!(
            key,
            "security" | "type" | "allowInsecure" | "insecure" | "mux" | "fp"
        ) {
            value.make_ascii_lowercase();
        }
        if q.insert(key.to_owned(), value).is_some() {
            return Err("В ссылке повторяются параметры.".into());
        }
    }
    if let Some(kind) = q.get_mut("type") {
        let canonical = network_name(kind);
        if canonical != kind.as_str() {
            *kind = canonical.to_owned();
        }
    }
    if u.scheme() == "vless" {
        // Durev catalog labels are separate from transport, TLS and routing.
        for key in [
            "x-durev-block",
            "x-durev-prio",
            "x-durev-type",
            "x-durev-fixed",
        ] {
            q.remove(key);
        }
        if let Some(flag) = q.remove("x-durev-sni-change") {
            let enabled = match flag.as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(
                        "Неверное значение x-durev-sni-change: нужен true/false или 1/0.".into(),
                    );
                }
            };
            // This undocumented provider hint is not a core setting. Use only
            // the explicit SNI in the link; never invent a replacement name.
            if enabled
                && !["sni", "peer"]
                    .iter()
                    .any(|k| q.get(*k).is_some_and(|v| !v.is_empty()))
            {
                return Err("Для x-durev-sni-change нужен явно указанный sni или peer.".into());
            }
        }
    }
    if ["allowInsecure", "insecure"]
        .iter()
        .any(|k| q.get(*k).is_some_and(|v| v != "0" && v != "false"))
    {
        return Err("Ссылки с отключённой проверкой TLS не принимаются.".into());
    }
    let protocol = match u.scheme() {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "ss" => "shadowsocks",
        "hy2" | "hysteria2" => "hysteria2",
        _ => return Err(
            "Нужна ссылка VLESS, VMess, Trojan, Shadowsocks, Hysteria2, SOCKS5 или HTTP-прокси."
                .into(),
        ),
    };
    for key in q.keys() {
        let supported = match key.as_str() {
            "security" | "sni" | "peer" | "alpn" | "allowInsecure" | "insecure" => {
                protocol != "shadowsocks"
            }
            "fp" | "type" | "path" | "host" | "serviceName" | "authority" | "headerType"
            | "mode" | "extra" | "xPaddingBytes" => {
                matches!(protocol, "vless" | "trojan" | "vmess")
            }
            "mux" | "concurrency" | "muxConcurrency" => matches!(protocol, "vless" | "trojan"),
            "pbk" | "sid" | "spx" | "pqv" | "flow" => protocol == "vless",
            "encryption" => matches!(protocol, "vless" | "vmess"),
            "obfs" | "obfs-password" | "mport" | "hopInterval" => protocol == "hysteria2",
            _ => false,
        };
        if !supported {
            // Never echo arbitrary parameter names: even a key may be a token.
            return Err(
                "Ссылка содержит неподдерживаемый параметр. Проверьте формат или обновите Eivro."
                    .into(),
            );
        }
    }
    let mux = xray_mux(&q)?;
    if !u.path().is_empty() && u.path() != "/" {
        return Err(
            "Путь транспорта передаётся параметром path, а не после адреса сервера.".into(),
        );
    }
    let user = decode(u.username())?;
    if user.is_empty() {
        return Err("В ссылке нет ключа доступа.".into());
    }
    let mut out = json!({"type":protocol,"tag":"proxy","server":host,"server_port":port});
    let mut engine = EngineKind::SingBox;
    match protocol {
        "vmess" => {
            validate_uuid(&user)?;
            if u.password().is_some() || q.get("security").is_none_or(|s| s != "tls") {
                return Err("Для VMess нужны UUID и TLS.".into());
            }
            out["uuid"] = json!(user);
            engine = vmess_transport(
                &q,
                &mut out,
                &host,
                q.get("encryption").map_or("auto", String::as_str),
            )?;
        }
        "vless" => {
            validate_uuid(&user)?;
            if u.password().is_some() {
                return Err("Некорректные данные VLESS.".into());
            }
            let encrypted = q.get("encryption").is_some_and(|v| v != "none");
            out["uuid"] = json!(user);
            let security = q.get("security").map_or("none", String::as_str);
            out["tls"] = tls(&q, &host, security)?;
            if let Some(flow) = q.get("flow") {
                if !flow.is_empty() && flow != "xtls-rprx-vision" {
                    return Err("Неподдерживаемый VLESS flow.".into());
                }
                if !flow.is_empty() && q.get("type").is_some_and(|s| s != "tcp") {
                    return Err("XTLS Vision требует TCP.".into());
                }
                out["flow"] = json!(flow);
            }
            let needs_xray = transport(&q, &mut out)?;
            if needs_xray
                || encrypted
                || mux.is_some()
                || (security == "reality"
                    && (q.get("type").is_none_or(|v| v == "tcp")
                        || q.contains_key("pqv")
                        || q.get("spx").is_some_and(|v| v != "/")))
            {
                out = crate::xray::from_share(&out, &q, mux)?;
                engine = EngineKind::Xray;
            }
        }
        "trojan" => {
            if u.password().is_some() {
                return Err("Двоеточие в пароле нужно кодировать как %3A.".into());
            }
            out["password"] = json!(user);
            out["tls"] = tls(&q, &host, q.get("security").map_or("tls", String::as_str))?;
            if transport(&q, &mut out)? || mux.is_some() {
                out = crate::xray::from_share(&out, &q, mux)?;
                engine = EngineKind::Xray;
            }
        }
        "shadowsocks" => {
            let auth = if let Some(p) = u.password() {
                format!("{}:{}", user, decode(p)?)
            } else {
                from_base64(&user)?
            };
            let (method, password) = auth
                .split_once(':')
                .ok_or("В Shadowsocks нет метода шифрования или пароля.")?;
            let method = ss_method(method)?;
            if password.is_empty() {
                return Err("Нужен непустой пароль Shadowsocks.".into());
            }
            out["method"] = json!(method);
            out["password"] = json!(password);
        }
        "hysteria2" => {
            let password = if let Some(p) = u.password() {
                format!("{}:{}", user, decode(p)?)
            } else {
                user
            };
            out["password"] = json!(password);
            if q.get("security").is_some_and(|s| s != "tls") {
                return Err("Hysteria2 требует TLS.".into());
            }
            if port_list.is_some() && q.contains_key("mport") {
                return Err("Список портов Hysteria2 указан дважды.".into());
            }
            if let Some(ports) = port_list.or_else(|| q.get("mport").map(String::as_str)) {
                out["server_ports"] = json!(hy2_ranges(ports)?);
                if let Some(interval) = q.get("hopInterval") {
                    let seconds = interval
                        .strip_suffix('s')
                        .unwrap_or(interval)
                        .parse::<u16>()
                        .ok()
                        .filter(|n| *n >= 5)
                        .ok_or("Hysteria2: интервал в секундах должен быть не меньше пяти.")?;
                    out["hop_interval"] = json!(format!("{seconds}s"));
                }
            } else if q.contains_key("hopInterval") {
                return Err("Hysteria2: интервал требует несколько портов.".into());
            }
            out["tls"] = tls(&q, &host, "tls")?;
            if q.contains_key("obfs-password") && !q.contains_key("obfs") {
                return Err("Пароль obfs требует выбора obfs=salamander.".into());
            }
            if let Some(obfs) = q.get("obfs") {
                if obfs != "salamander" {
                    return Err("Поддерживается obfs=salamander.".into());
                }
                let password = q
                    .get("obfs-password")
                    .filter(|p| !p.is_empty())
                    .ok_or("Нет пароля obfs.")?;
                out["obfs"] = json!({"type":obfs,"password":password});
            }
        }
        _ => unreachable!(),
    }
    let name = clean_name(&decode(u.fragment().unwrap_or(&host))?);
    Ok(Parsed {
        name: if name.is_empty() { host.clone() } else { name },
        host,
        protocol: protocol.into(),
        separate_connections: protocol == "trojan" && mux.is_some(),
        outbound: out,
        engine,
    })
}

// Hysteria permits a comma-separated range list where URL parsers only
// accept one port. Normalize that component without touching passwords or IPv6.
fn hy2_uri(uri: &str) -> (std::borrow::Cow<'_, str>, Option<&str>) {
    let Some(rest) = uri
        .strip_prefix("hy2://")
        .or_else(|| uri.strip_prefix("hysteria2://"))
    else {
        return (uri.into(), None);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if let Some((_, endpoint)) = authority.rsplit_once('@')
        && let Some((_, ports)) = endpoint.rsplit_once(':')
        && ports.contains([',', '-'])
    {
        let end = uri.len() - rest.len() + authority.len();
        let first = ports.split([',', '-']).next().unwrap_or_default();
        let mut normalized = uri.to_owned();
        normalized.replace_range(end - ports.len()..end, first);
        return (normalized.into(), Some(ports));
    }
    (uri.into(), None)
}

fn hy2_ranges(ports: &str) -> Result<Vec<String>> {
    let invalid = "Некорректный диапазон портов Hysteria2.";
    let port = |s: &str| s.parse::<u16>().ok().filter(|n| *n != 0).ok_or(invalid);
    let mut list = Vec::new();
    let mut total = 0usize;
    for range in ports.split(',') {
        let (a, b) = range.split_once('-').unwrap_or((range, range));
        let (a, b) = (port(a)?, port(b)?);
        if a > b {
            return Err(invalid.into());
        }
        // Both cores expand ranges internally. Bound their total work.
        total += usize::from(b - a) + 1;
        if total > 65535 || list.len() >= 64 {
            return Err("Слишком много портов Hysteria2.".into());
        }
        list.push(format!("{a}:{b}"));
    }
    Ok(list)
}

fn vmess_transport(
    q: &BTreeMap<String, String>,
    out: &mut Value,
    host: &str,
    cipher: &str,
) -> Result<EngineKind> {
    if !["auto", "aes-128-gcm", "chacha20-poly1305"].contains(&cipher) {
        return Err("Неподдерживаемое шифрование VMess.".into());
    }
    out["security"] = json!(cipher);
    out["alter_id"] = json!(0);
    out["tls"] = tls(q, host, "tls")?;
    if transport(q, out)? {
        *out = crate::xray::from_share(out, q, None)?;
        return Ok(EngineKind::Xray);
    }
    Ok(EngineKind::SingBox)
}

fn parse_vmess(uri: &str) -> Result<Parsed> {
    let data = from_base64(&uri[8..])?;
    let v: Value = serde_json::from_str(&data).map_err(|_| "Некорректный VMess JSON.")?;
    let fields = v.as_object().ok_or("VMess должен быть JSON-объектом.")?;
    if fields.keys().any(|k| {
        ![
            "v",
            "ps",
            "add",
            "port",
            "id",
            "aid",
            "scy",
            "net",
            "type",
            "host",
            "path",
            "tls",
            "sni",
            "alpn",
            "fp",
            "allowInsecure",
            "authority",
            "mode",
            "extra",
            "serviceName",
        ]
        .contains(&k.as_str())
    }) {
        return Err("В VMess есть неподдерживаемые параметры.".into());
    }
    let s = |key: &str| v.get(key).and_then(Value::as_str).unwrap_or("");
    let host = s("add");
    if host.is_empty() || host.len() > 253 {
        return Err("Нет адреса VMess.".into());
    }
    let uuid = s("id");
    validate_uuid(uuid)?;
    let port = v
        .get("port")
        .and_then(Value::as_u64)
        .or_else(|| s("port").parse().ok())
        .filter(|p| *p > 0 && *p <= 65535)
        .ok_or("Неверный порт VMess.")?;
    if s("tls") != "tls" {
        return Err("В этой версии VMess требует TLS.".into());
    }
    if v.get("allowInsecure")
        .is_some_and(|v| v != false && v != "false" && v != "0" && v != 0)
    {
        return Err("Проверка TLS обязательна.".into());
    }
    let aid = v
        .get("aid")
        .and_then(Value::as_u64)
        .or_else(|| s("aid").parse().ok())
        .unwrap_or(0);
    if aid != 0 {
        return Err("Поддерживается только VMess AEAD (alterId=0).".into());
    }
    if !s("type").is_empty() && s("type") != "none" {
        return Err("VMess headerType не поддерживается.".into());
    }
    let mut q = BTreeMap::new();
    q.insert(
        "type".into(),
        if s("net").is_empty() {
            "tcp"
        } else {
            network_name(s("net"))
        }
        .into(),
    );
    for (src, dst) in [
        ("sni", "sni"),
        ("host", "host"),
        ("path", "path"),
        ("alpn", "alpn"),
        ("fp", "fp"),
        ("authority", "authority"),
        ("mode", "mode"),
        ("serviceName", "serviceName"),
    ] {
        if !s(src).is_empty() {
            q.insert(dst.into(), s(src).into());
        }
    }
    if let Some(extra) = v.get("extra") {
        q.insert(
            "extra".into(),
            if extra.is_object() {
                extra.to_string()
            } else {
                extra.as_str().ok_or("VMess: неверный extra.")?.into()
            },
        );
    }
    if s("net") == "grpc" {
        for (src, dst) in [("path", "serviceName"), ("host", "authority")] {
            if let Some(value) = q.remove(src)
                && q.insert(dst.into(), value.clone())
                    .is_some_and(|old| old != value)
            {
                return Err("VMess: противоречивые параметры gRPC.".into());
            }
        }
    }
    let cipher = if s("scy").is_empty() {
        "auto"
    } else {
        s("scy")
    };
    let mut out =
        json!({"type":"vmess","tag":"proxy","server":host,"server_port":port,"uuid":uuid});
    let engine = vmess_transport(&q, &mut out, host, cipher)?;
    Ok(Parsed {
        name: clean_name(if s("ps").is_empty() { host } else { s("ps") }),
        host: host.into(),
        protocol: "vmess".into(),
        separate_connections: false,
        outbound: out,
        engine,
    })
}

pub fn import_text(text: &str) -> Result<Vec<Profile>> {
    if text.len() > MAX_IMPORT {
        return Err("Максимальный размер подписки — 2 МиБ.".into());
    }
    let text = text.trim();
    let decoded;
    let text = if !text.contains("://") {
        decoded = from_base64(text)?;
        decoded.as_str()
    } else {
        text
    };
    crate::subscription::strict_links(text)
}

#[cfg(not(target_os = "android"))]
#[path = "import_http.rs"]
mod http;
#[cfg(not(target_os = "android"))]
pub use http::{
    Download, download_document, download_document_with_ca, download_subscription,
    fetch_subscription,
};
