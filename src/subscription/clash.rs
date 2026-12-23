//! Read only endpoint data. Never load a provider URL, ruleset, script, DNS or proxy group.
use super::{Budget, Profile, Result, add, allowed, clean, flag, make_uri, number, string};
use saphyr_parser::{Event, Parser};
use serde_json::{Map, Value, json};

const INVALID: &str = "Некорректная YAML-подписка. Проверьте раздел proxies.";
const LIMIT: &str = "Слишком сложная YAML-подписка.";
const MAX_EVENTS: usize = 65_536;

pub(super) fn looks_like(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_start();
        ["proxies:", "'proxies':", "\"proxies\":"]
            .iter()
            .any(|prefix| line.starts_with(prefix))
    })
}

// Use the event parser so aliases cannot expand and scalar strings (including
// leading zeroes in passwords and short IDs) never undergo YAML type coercion.
fn value<'a>(
    event: Event<'a>,
    events: &mut impl Iterator<Item = Event<'a>>,
    depth: usize,
) -> Result<Value> {
    if depth > 16 {
        return Err(LIMIT.into());
    }
    match event {
        Event::Scalar(text, _, 0, None) => Ok(Value::String(text.into_owned())),
        Event::SequenceStart(0, None) => {
            let mut list = Vec::new();
            loop {
                let next = events.next().ok_or(INVALID)?;
                if next == Event::SequenceEnd {
                    return Ok(Value::Array(list));
                }
                list.push(value(next, events, depth + 1)?);
            }
        }
        Event::MappingStart(0, None) => {
            let mut object = Map::new();
            loop {
                match events.next().ok_or(INVALID)? {
                    Event::MappingEnd => return Ok(Value::Object(object)),
                    Event::Scalar(key, _, 0, None) if key != "<<" => {
                        let item = value(events.next().ok_or(INVALID)?, events, depth + 1)?;
                        if object.insert(key.into_owned(), item).is_some() {
                            return Err("Повторяющийся параметр YAML.".into());
                        }
                    }
                    _ => return Err(INVALID.into()),
                }
            }
        }
        _ => Err("Ссылки, теги и якоря YAML не поддерживаются.".into()),
    }
}

// Skip unrelated policy trees as a token stream. Templates with anchors,
// or provider-only aliases in groups, never become executable data.
fn skip_policy<'a>(events: &mut impl Iterator<Item = Event<'a>>) -> Result<()> {
    let mut depth = 0;
    for event in events {
        match event {
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                if depth >= 16 {
                    return Err(LIMIT.into());
                }
                depth += 1;
            }
            Event::SequenceEnd | Event::MappingEnd if depth > 0 => depth -= 1,
            Event::Scalar(..) | Event::Alias(..) => {}
            _ => return Err(INVALID.into()),
        }
        if depth == 0 {
            return Ok(());
        }
    }
    Err(INVALID.into())
}

pub(super) fn parse(text: &str, budget: &mut Budget) -> Result<Vec<Profile>> {
    // A parse error or the event cap truncates the stream. Both are rejected
    // because a complete, single document must end with StreamEnd.
    let mut events = Parser::new_from_str(text)
        .take(MAX_EVENTS)
        .map_while(|event| event.ok().map(|(value, _)| value));
    if events.next() != Some(Event::StreamStart)
        || !matches!(events.next(), Some(Event::DocumentStart(_)))
        || events.next() != Some(Event::MappingStart(0, None))
    {
        return Err(INVALID.into());
    }
    let mut entries = None;
    let mut keys = std::collections::HashSet::new();
    loop {
        match events.next().ok_or(INVALID)? {
            Event::MappingEnd => break,
            Event::Scalar(key, _, 0, None) if key != "<<" => {
                let proxies = key == "proxies";
                if !keys.insert(key) {
                    return Err("Повторяющийся параметр YAML.".into());
                }
                if proxies {
                    entries = Some(value(events.next().ok_or(INVALID)?, &mut events, 1)?);
                } else {
                    skip_policy(&mut events)?;
                }
            }
            _ => return Err(INVALID.into()),
        }
    }
    if events.next() != Some(Event::DocumentEnd) || events.next() != Some(Event::StreamEnd) {
        return Err(INVALID.into());
    }
    let nodes = entries.ok_or(INVALID)?;
    profiles(
        nodes.as_array().ok_or(INVALID)?,
        (keys.len() == 1).then_some(text),
        budget,
    )
}

pub(super) fn profiles(
    entries: &[Value],
    original: Option<&str>,
    budget: &mut Budget,
) -> Result<Vec<Profile>> {
    let mut result = Vec::new();
    for entry in entries {
        budget.entry()?;
        budget.recognized |= entry.get("type").is_some() && entry.get("server").is_some();
        match endpoint(entry) {
            Ok(profile) => result.push(profile),
            Err(error) => {
                let input = match original {
                    Some(text) if entries.len() == 1 => text.to_owned(),
                    _ => json!({"proxies":[entry]}).to_string(),
                };
                budget.preserve(input, string(entry, "name"), error)?;
            }
        }
    }
    Ok(result)
}

// Mihomo uses kebab-case and calls Xray's xmux "reuse-settings".
// Only convert fields for which we can retain the original behavior.
fn xhttp_options(options: &Value, query: &mut Vec<(String, String)>) -> Result<()> {
    let mut extra = json!({});
    for (key, value) in options.as_object().ok_or(INVALID)? {
        let field = match key.as_str() {
            "host" | "path" | "mode" => {
                add(query, key, value.as_str().ok_or(INVALID)?);
                continue;
            }
            "no-grpc-header" | "x-padding-obfs-mode" => {
                let name = if key == "no-grpc-header" {
                    "noGRPCHeader"
                } else {
                    "xPaddingObfsMode"
                };
                extra[name] = json!(flag(options, key, false)?);
                continue;
            }
            "reuse-settings" => {
                let mut mux = json!({});
                for (k, v) in value.as_object().ok_or(INVALID)? {
                    let mapped = match k.as_str() {
                        "max-concurrency" => "maxConcurrency",
                        "max-connections" => "maxConnections",
                        "c-max-reuse-times" => "cMaxReuseTimes",
                        "h-max-request-times" => "hMaxRequestTimes",
                        "h-max-reusable-secs" => "hMaxReusableSecs",
                        "h-keep-alive-period" => {
                            mux["hKeepAlivePeriod"] = json!(number(value, k).ok_or(INVALID)?);
                            continue;
                        }
                        _ => return Err("Неподдерживаемый параметр XHTTP xmux.".into()),
                    };
                    mux[mapped] = v.clone();
                }
                extra["xmux"] = mux;
                continue;
            }
            "headers" => "headers",
            "x-padding-bytes" => "xPaddingBytes",
            "x-padding-key" => "xPaddingKey",
            "x-padding-header" => "xPaddingHeader",
            "x-padding-placement" => "xPaddingPlacement",
            "x-padding-method" => "xPaddingMethod",
            "uplink-http-method" => "uplinkHTTPMethod",
            "session-placement" => "sessionIDPlacement",
            "session-key" => "sessionIDKey",
            "seq-key" => "seqKey",
            "seq-placement" => "seqPlacement",
            "uplink-data-placement" => "uplinkDataPlacement",
            "uplink-data-key" => "uplinkDataKey",
            "uplink-chunk-size" => "uplinkChunkSize",
            "sc-max-each-post-bytes" => "scMaxEachPostBytes",
            "sc-min-posts-interval-ms" => "scMinPostsIntervalMs",
            _ => return Err("Неподдерживаемый параметр XHTTP.".into()),
        };
        extra[field] = value.clone();
    }
    if extra != json!({}) {
        add(query, "extra", &extra.to_string());
    }
    Ok(())
}

fn endpoint(entry: &Value) -> Result<Profile> {
    let kind = string(entry, "type");
    let mut fields = vec!["name", "type", "server", "port", "udp"];
    match kind {
        "socks5" | "http" => {
            fields.extend(["username", "password", "tls"]);
            allowed(entry, &fields)?;
            if flag(entry, "tls", false)? {
                return Err("Прокси с TLS нельзя преобразовать в открытый прокси.".into());
            }
            if kind == "socks5" && !flag(entry, "udp", true)? {
                return Err("Сервер SOCKS5 запрещает UDP.".into());
            }
            let (user, pass) = super::credentials(entry, "username", "password")?;
            return crate::import::proxy::profile(
                kind == "socks5",
                string(entry, "server"),
                number(entry, "port").unwrap_or(0),
                user,
                pass,
                string(entry, "name"),
            );
        }
        "ss" => fields.extend(["cipher", "password"]),
        "vless" => fields.extend([
            "uuid",
            "flow",
            "encryption",
            "reality-opts",
            "packet-encoding",
        ]),
        "trojan" => fields.push("password"),
        "vmess" => fields.extend(["uuid", "alterId", "cipher"]),
        "hy2" | "hysteria2" => {
            fields.extend(["password", "obfs", "obfs-password", "ports", "hop-interval"])
        }
        _ => return Err("Неизвестный протокол Clash.".into()),
    }
    let hy2 = matches!(kind, "hy2" | "hysteria2");
    if kind != "ss" {
        fields.extend(["sni", "servername", "alpn", "skip-cert-verify", "tls"]);
        if !hy2 {
            fields.extend([
                "network",
                "ws-opts",
                "grpc-opts",
                "xhttp-opts",
                "client-fingerprint",
            ]);
        }
    }
    allowed(entry, &fields)?;
    if !flag(entry, "udp", true)? {
        return Err("Сервер запрещает UDP, нужен профиль с поддержкой UDP.".into());
    }
    let server = string(entry, "server");
    let name = clean(string(entry, "name"));
    let port = number(entry, "port").ok_or("В профиле нет порта.")?;
    if kind == "ss" {
        let method = string(entry, "cipher");
        let password = string(entry, "password");
        let auth = super::STANDARD.encode(format!("{method}:{password}"));
        return make_uri("ss", server, port, &auth, &name, &[]);
    }
    if flag(entry, "skip-cert-verify", false)? || !flag(entry, "tls", kind == "trojan" || hy2)? {
        return Err("Для подключения требуется TLS с проверкой сертификата.".into());
    }
    let sni = match (string(entry, "sni"), string(entry, "servername")) {
        ("", name) | (name, "") => name,
        (a, b) if a == b => a,
        _ => return Err("Разные значения SNI.".into()),
    };
    let mut query = Vec::new();
    add(&mut query, "sni", sni);
    add(&mut query, "fp", string(entry, "client-fingerprint"));
    if let Some(alpn) = entry.get("alpn") {
        if let Some(alpn) = alpn.as_str() {
            add(&mut query, "alpn", alpn);
        } else if alpn
            .as_array()
            .is_some_and(|a| a.iter().all(Value::is_string))
        {
            super::add_alpn(&mut query, entry)?;
        } else {
            return Err("Некорректный ALPN.".into());
        }
    }
    if hy2 {
        if let Some(ports) = entry.get("ports") {
            let list = ports.as_str().filter(|s| !s.is_empty()).ok_or(INVALID)?;
            add(&mut query, "mport", &list.replace('/', ","));
        }
        if entry.get("hop-interval").is_some() {
            add(
                &mut query,
                "hopInterval",
                &number(entry, "hop-interval").ok_or(INVALID)?.to_string(),
            );
        }
        add(&mut query, "obfs", string(entry, "obfs"));
        add(&mut query, "obfs-password", string(entry, "obfs-password"));
        return make_uri(
            "hysteria2",
            server,
            port,
            string(entry, "password"),
            &name,
            &query,
        );
    }
    let network = match string(entry, "network") {
        "" | "tcp" | "raw" => "tcp",
        "ws" if flag(&entry["ws-opts"], "v2ray-http-upgrade", false)? => "httpupgrade",
        "ws" => "ws",
        "xhttp" | "splithttp" => "xhttp",
        "grpc" => "grpc",
        _ => return Err("Неподдерживаемый транспорт Clash.".into()),
    };
    add(&mut query, "type", network);
    if let Some(xhttp) = entry.get("xhttp-opts") {
        if network != "xhttp" {
            return Err(INVALID.into());
        }
        xhttp_options(xhttp, &mut query)?;
    }
    if let Some(ws) = entry.get("ws-opts") {
        if !matches!(network, "ws" | "httpupgrade") {
            return Err(INVALID.into());
        }
        allowed(ws, &["path", "headers", "v2ray-http-upgrade"])?;
        add(&mut query, "path", string(ws, "path"));
        if let Some(headers) = ws.get("headers") {
            allowed(headers, &["Host", "host"])?;
            if headers.as_object().is_none_or(|obj| obj.len() != 1) {
                return Err(INVALID.into());
            }
            add(&mut query, "host", string(headers, "Host"));
            add(&mut query, "host", string(headers, "host"));
        }
    }
    if let Some(grpc) = entry.get("grpc-opts") {
        if network != "grpc" {
            return Err(INVALID.into());
        }
        allowed(grpc, &["grpc-service-name"])?;
        add(&mut query, "serviceName", string(grpc, "grpc-service-name"));
    }
    if let Some(reality) = entry.get("reality-opts") {
        allowed(reality, &["public-key", "short-id"])?;
        add(&mut query, "security", "reality");
        add(&mut query, "pbk", string(reality, "public-key"));
        add(&mut query, "sid", string(reality, "short-id"));
    } else {
        add(&mut query, "security", "tls");
    }
    if kind == "vmess" {
        let alter_id = match entry.get("alterId") {
            Some(_) => number(entry, "alterId").ok_or("Некорректный alterId.")?,
            None => 0,
        };
        if alter_id != 0 {
            return Err("Поддерживается только VMess AEAD (alterId=0).".into());
        }
        add(&mut query, "encryption", string(entry, "cipher"));
        return make_uri("vmess", server, port, string(entry, "uuid"), &name, &query);
    }
    if !matches!(string(entry, "packet-encoding"), "" | "xudp") {
        return Err("Неподдерживаемый режим пакетов VLESS.".into());
    }
    add(&mut query, "flow", string(entry, "flow"));
    add(&mut query, "encryption", string(entry, "encryption"));
    let user = if kind == "vless" { "uuid" } else { "password" };
    make_uri(kind, server, port, string(entry, user), &name, &query)
}

use base64::Engine;
