//! A single validated outbound, never an executable provider configuration.
use crate::{
    Result,
    import::{EngineKind, Parsed, Profile},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const VERSION: &str = "26.12.22";
pub const PREFIX: &str = "eivro-xray://";

fn fields(v: &Value, names: &[&str], context: &str) -> Result<()> {
    let object = v
        .as_object()
        .ok_or_else(|| format!("{context}: нужен объект."))?;
    let unknown: Vec<_> = object
        .keys()
        .filter(|k| !names.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        // Field values can contain credentials; errors only identify a schema section.
        return Err(format!("{context}: есть неподдерживаемые поля."));
    }
    Ok(())
}
fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}
fn endpoint(v: &Value) -> Result<String> {
    let host = s(v, "address");
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(char::is_control)
        || v.get("port")
            .and_then(Value::as_u64)
            .is_none_or(|p| p == 0 || p > 65535)
    {
        return Err("Xray: неверный адрес или порт сервера.".into());
    }
    Ok(host.into())
}
fn single<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    v.get(key)
        .and_then(Value::as_array)
        .filter(|v| v.len() == 1)
        .map(|v| &v[0])
        .ok_or_else(|| format!("Xray: в {key} нужна одна запись."))
}
fn disabled(v: &Value, key: &str) -> Result<()> {
    if v.get(key).is_some_and(|v| v != false) {
        return Err("Xray: отключение проверки TLS не допускается.".into());
    }
    Ok(())
}

fn validate_headers(headers: &Value, allow_host: bool) -> Result<()> {
    let valid = headers.as_object().is_some_and(|values| {
        values.iter().all(|(k, v)| {
            !k.is_empty()
                && (allow_host || !k.eq_ignore_ascii_case("host"))
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                && v.as_str()
                    .is_some_and(|value| !value.chars().any(char::is_control))
        })
    });
    if !valid {
        return Err("Некорректные заголовки транспорта.".into());
    }
    Ok(())
}

fn padding_range(value: &Value) -> Result<(u16, u16)> {
    let invalid = "XHTTP: неверный диапазон xPaddingBytes.";
    if let Some(n) = value.as_u64().and_then(|n| u16::try_from(n).ok()) {
        return Ok((n, n));
    }
    let raw = value.as_str().ok_or(invalid)?;
    if raw.is_empty() {
        return Ok((0, 0));
    }
    let (a, b) = raw.split_once('-').unwrap_or((raw, raw));
    let a = a.parse::<u16>().map_err(|_| invalid)?;
    let b = b.parse::<u16>().map_err(|_| invalid)?;
    // Xray treats 0-0 as the default. A single zero bound is invalid.
    if (a == 0) != (b == 0) {
        return Err(invalid.into());
    }
    Ok((a.min(b), a.max(b)))
}

// With extra present, Xray takes path/host/mode only from the outer object
// and every other field only from extra. Merge exporter aliases before that split.
fn validate_xhttp(v: &mut Value) -> Result<()> {
    let outer = v.as_object_mut().ok_or("XHTTP: нужен объект.")?;
    let nested = match outer.remove("extra") {
        Some(Value::Object(o)) => o,
        None => serde_json::Map::new(),
        _ => return Err("XHTTP extra: нужен объект.".into()),
    };
    let mut extra = serde_json::Map::new();
    for (mut key, value) in nested.into_iter().chain(std::mem::take(outer)) {
        if key == "x_padding_bytes" {
            key = "xPaddingBytes".into();
        }
        let target = match key.as_str() {
            "host" | "path" | "mode" => &mut *outer,
            "xPaddingBytes" => {
                let range = padding_range(&value)?;
                if let Some(previous) = extra.get(&key) {
                    if padding_range(previous)? != range {
                        return Err("XHTTP: разные диапазоны xPaddingBytes.".into());
                    }
                    continue;
                }
                &mut extra
            }
            _ => &mut extra,
        };
        if target.get(&key).is_some_and(|previous| *previous != value) {
            return Err("XHTTP: параметры транспорта и extra противоречат друг другу.".into());
        }
        target.insert(key, value);
    }
    if !extra.is_empty() {
        outer.insert("extra".into(), Value::Object(extra));
    }
    for (key, default) in [("path", "/"), ("host", ""), ("mode", "auto")] {
        outer.entry(key).or_insert_with(|| json!(default));
    }
    if !["", "auto", "packet-up", "stream-up", "stream-one"].contains(&s(v, "mode")) {
        return Err("XHTTP: неизвестный mode.".into());
    }
    for key in ["path", "host", "mode"] {
        if v.get(key).is_some_and(|v| !v.is_string()) {
            return Err("XHTTP: неверный тип параметра.".into());
        }
    }
    if let Some(extra) = v.get_mut("extra") {
        fields(
            extra,
            &[
                "xPaddingBytes",
                "headers",
                "noGRPCHeader",
                "noSSEHeader",
                "scMaxEachPostBytes",
                "scMinPostsIntervalMs",
                "scMaxBufferedPosts",
                "scStreamUpServerSecs",
                "xmux",
                "uplinkHTTPMethod",
                "sessionPlacement",
                "sessionKey",
                "sessionIDPlacement",
                "sessionIDKey",
                "seqPlacement",
                "seqKey",
                "uplinkDataPlacement",
                "uplinkDataKey",
                "uplinkChunkSize",
                "xPaddingObfsMode",
                "xPaddingHeader",
                "xPaddingKey",
                "xPaddingPlacement",
                "xPaddingMethod",
            ],
            "XHTTP extra",
        )?;
        if let Some(headers) = extra.get("headers") {
            validate_headers(headers, false)?;
        }
        if let Some(m) = extra.get("xmux") {
            fields(
                m,
                &[
                    "maxConcurrency",
                    "maxConnections",
                    "cMaxReuseTimes",
                    "hMaxRequestTimes",
                    "hMaxReusableSecs",
                    "hKeepAlivePeriod",
                ],
                "XHTTP xmux",
            )?;
        }
        // Xray 26.9.30 renamed these fields and silently ignores the old names.
        // Normalize saved profiles as well as new imports before core validation.
        let extra = extra.as_object_mut().ok_or("XHTTP extra: нужен объект.")?;
        for (old, new) in [
            ("sessionPlacement", "sessionIDPlacement"),
            ("sessionKey", "sessionIDKey"),
        ] {
            if let Some(value) = extra.remove(old) {
                if extra.get(new).is_some_and(|current| *current != value) {
                    return Err(
                        "XHTTP extra: старые и новые параметры сессии противоречат друг другу."
                            .into(),
                    );
                }
                extra.insert(new.into(), value);
            }
        }
    }
    Ok(())
}

/// Validate the wire format before handing it to Xray. In particular, padding
/// cannot stand in for the required authentication key.
fn valid_vless_encryption(value: &str) -> bool {
    if value == "none" {
        return true;
    }
    let mut parts = value.split('.');
    if parts.next() != Some("mlkem768x25519plus")
        || !matches!(parts.next(), Some("native" | "xorpub" | "random"))
        || !matches!(parts.next(), Some("1rtt" | "0rtt"))
    {
        return false;
    }

    let mut keys = 0;
    let mut padding = 0;
    let mut padding_bytes = 0;
    for part in parts {
        if matches!(part.len(), 43 | 1579)
            && URL_SAFE_NO_PAD
                .decode(part)
                .is_ok_and(|key| matches!(key.len(), 32 | 1184))
        {
            keys += 1;
            continue;
        }
        // Xray expects all padding before the keys and treats blocks shorter
        // than twenty bytes as padding, alternating sizes and delays.
        if keys != 0 || part.len() >= 20 {
            return false;
        }
        let mut range = part.split('-').map(str::parse::<u32>);
        let (Some(Ok(probability)), Some(Ok(min)), Some(Ok(max)), None) =
            (range.next(), range.next(), range.next(), range.next())
        else {
            return false;
        };
        if probability > 100 || min > max || (padding == 0 && (probability != 100 || min < 35)) {
            return false;
        }
        if padding % 2 == 0 {
            padding_bytes += u64::from(max);
            if padding_bytes > 65_553 {
                return false;
            }
        }
        padding += 1;
    }
    keys > 0 && (padding == 0 || padding % 2 == 1)
}

// eivro-xray:// is a persisted subscription format. Keep its encoding stable
// for identity matching on refresh. Convert only validated settings to the
// flat format required by Xray 26.12.22, including during batch validation.
pub fn parse_outbound(input: &Value) -> Result<Parsed> {
    let mut parsed = stored_profile(input)?;
    let out = &mut parsed.outbound;
    let legacy_mux = out.as_object_mut().unwrap().remove("mux");
    let settings = &mut out["settings"];
    match parsed.protocol.as_str() {
        "vless" | "vmess" => {
            let server = &mut settings["vnext"][0];
            let mut user = server["users"][0].take();
            user["address"] = server["address"].take();
            user["port"] = server["port"].take();
            let fields = user.as_object_mut().unwrap();
            fields.remove("alterId");
            if parsed.protocol == "vless" {
                fields.remove("security");
            } else {
                fields.remove("flow");
                fields.remove("encryption");
            }
            if parsed.protocol == "vless" && user.get("encryption").is_none() {
                user["encryption"] = json!("none");
            }
            if let Some(mux) = legacy_mux.as_ref().filter(|m| m["enabled"] == true) {
                let tcp = mux["concurrency"].as_i64().unwrap_or(0);
                let udp = mux["xudpConcurrency"].as_i64().unwrap_or(0);
                // Old Mux used 8 for a missing/zero TCP limit. Zero in
                // settings.multiplex turns the TCP pool off instead.
                let mut options = json!({"maxInnerConns":if tcp == 0 { 8 } else { tcp.max(0) }});
                if udp > 0 {
                    options["xudpMaxInnerConns"] = json!(udp);
                }
                if let Some(policy) = mux.get("xudpProxyUDP443").filter(|p| p.is_string()) {
                    options["xudpProxyUDP443"] = policy.clone();
                }
                user["multiplex"] = options;
            }
            *settings = user;
        }
        "trojan" | "shadowsocks" => {
            *settings = settings["servers"][0].take();
            settings.as_object_mut().unwrap().retain(|k, _| {
                matches!(
                    k.as_str(),
                    "address" | "port" | "level" | "email" | "password"
                ) || (k == "method" && parsed.protocol == "shadowsocks")
            });
        }
        _ => {}
    }
    Ok(parsed)
}

fn validate_mux(mux: &Value, legacy: bool) -> Result<()> {
    let names: &[&str] = if legacy {
        &[
            "enabled",
            "concurrency",
            "xudpConcurrency",
            "xudpProxyUDP443",
        ]
    } else {
        &[
            "maxInnerConns",
            "xudpMaxInnerConns",
            "xudpProxyUDP443",
            "maxReuseTimes",
            "xudpMaxReuseTimes",
        ]
    };
    fields(mux, names, "Xray Mux")?;
    for (key, value) in mux.as_object().unwrap() {
        // Old JSON emitters use null for optional numeric and policy
        // fields. Xray decoded those as the legacy zero values.
        if legacy && key != "enabled" && value.is_null() {
            continue;
        }
        let valid = match key.as_str() {
            "enabled" => value.is_boolean(),
            "xudpProxyUDP443" => matches!(value.as_str(), Some("" | "reject" | "allow" | "skip")),
            "concurrency" | "xudpConcurrency" => {
                value.as_i64().is_some_and(|n| i16::try_from(n).is_ok())
            }
            "maxInnerConns" | "xudpMaxInnerConns" => {
                value.as_u64().is_some_and(|n| i16::try_from(n).is_ok())
            }
            _ => value.as_u64().is_some_and(|n| i32::try_from(n).is_ok()),
        };
        if !valid {
            return Err("Xray Mux: неверное значение параметра.".into());
        }
    }
    Ok(())
}

fn stored_profile(input: &Value) -> Result<Parsed> {
    if serde_json::to_vec(input)
        .map_err(|_| "Некорректный Xray JSON.")?
        .len()
        > 48 * 1024
    {
        return Err("Профиль Xray слишком большой.".into());
    }
    fields(
        input,
        &["protocol", "tag", "settings", "streamSettings", "mux"],
        "Xray outbound",
    )?;
    let protocol = s(input, "protocol");
    if !["vless", "vmess", "trojan", "shadowsocks", "hysteria"].contains(&protocol) {
        return Err("Xray: этот протокол подключения пока не поддерживается.".into());
    }
    let settings = input.get("settings").ok_or("Xray: нет settings.")?;
    // Preserve the canonical saved representation used by existing clients.
    if matches!(protocol, "vless" | "vmess") && settings.get("address").is_some() {
        let mut normalized = input.clone();
        let mut user = settings.as_object().unwrap().clone();
        let mut server = serde_json::Map::new();
        for key in ["address", "port"] {
            if let Some(value) = user.remove(key) {
                server.insert(key.into(), value);
            }
        }
        server.insert("users".into(), json!([user]));
        normalized["settings"] = json!({"vnext":[server]});
        return stored_profile(&normalized);
    }
    if matches!(protocol, "trojan" | "shadowsocks") && settings.get("address").is_some() {
        let mut normalized = input.clone();
        normalized["settings"] = json!({"servers":[settings]});
        return stored_profile(&normalized);
    }
    let host;
    if ["vless", "vmess"].contains(&protocol) {
        fields(settings, &["vnext"], "Xray settings")?;
        let server = single(settings, "vnext")?;
        fields(server, &["address", "port", "users"], "Xray server")?;
        host = endpoint(server)?;
        let user = single(server, "users")?;
        fields(
            user,
            &[
                "id",
                "encryption",
                "flow",
                "security",
                "alterId",
                "multiplex",
                "level",
                "email",
            ],
            "Xray user",
        )?;
        crate::import::validate_uuid(s(user, "id"))?;
        if let Some(mux) = user.get("multiplex") {
            if input.get("mux").is_some() {
                return Err("Xray: одновременно указаны mux и multiplex.".into());
            }
            validate_mux(mux, false)?;
            if s(user, "flow") == "xtls-rprx-vision"
                && ["maxInnerConns", "xudpMaxInnerConns"]
                    .iter()
                    .any(|k| mux[*k].as_u64().unwrap_or(0) > 0)
            {
                return Err("XTLS Vision несовместим с включённым Mux.".into());
            }
        }
        if protocol == "vless" {
            if let Some(encryption) = user.get("encryption")
                && !encryption.as_str().is_some_and(valid_vless_encryption)
            {
                return Err("Неподдерживаемые параметры шифрования VLESS.".into());
            }
            if !["", "xtls-rprx-vision"].contains(&s(user, "flow")) {
                return Err("Неподдерживаемый VLESS flow.".into());
            }
        } else if user.get("alterId").is_some_and(|v| v != 0) {
            return Err("Нужен VMess AEAD (alterId=0).".into());
        }
    } else if protocol == "hysteria" {
        fields(settings, &["address", "port", "version"], "Xray Hysteria")?;
        if settings.get("version") != Some(&json!(2)) {
            return Err("Поддерживается Hysteria версии 2.".into());
        }
        host = endpoint(settings)?;
    } else {
        fields(settings, &["servers"], "Xray settings")?;
        let server = single(settings, "servers")?;
        fields(
            server,
            &[
                "address",
                "port",
                "password",
                "method",
                "level",
                "email",
                "ota",
                "uot",
                "UoTVersion",
            ],
            "Xray server",
        )?;
        host = endpoint(server)?;
        if s(server, "password").is_empty() {
            return Err("Xray: нет пароля.".into());
        }
        if server.get("ota").is_some_and(|v| v != false) {
            return Err("Legacy Shadowsocks OTA не поддерживается.".into());
        }
    }
    // Older exports call the same Xray transport SplitHTTP.
    let mut canonical;
    let input = if input["streamSettings"]["network"] == "splithttp"
        || input["streamSettings"].get("splithttpSettings").is_some()
    {
        canonical = input.clone();
        let stream = canonical["streamSettings"]
            .as_object_mut()
            .ok_or("XHTTP: нужен объект.")?;
        if stream.get("network").is_some_and(|v| v == "splithttp") {
            stream.insert("network".into(), json!("xhttp"));
        }
        if let Some(old) = stream.remove("splithttpSettings")
            && stream.insert("xhttpSettings".into(), old).is_some()
        {
            return Err("XHTTP: повторяются настройки транспорта.".into());
        }
        &canonical
    } else {
        input
    };
    let mut out = input.clone();
    if protocol == "shadowsocks" {
        let server = &mut out["settings"]["servers"][0];
        server["method"] = json!(crate::import::ss_method(s(server, "method"))?);
    }
    if let Some(m) = input.get("mux") {
        validate_mux(m, true)?;
        if m["enabled"] == true && settings["vnext"][0]["users"][0]["flow"] == "xtls-rprx-vision" {
            return Err("XTLS Vision несовместим с включённым Mux.".into());
        }
    }
    if let Some(stream) = input.get("streamSettings") {
        fields(
            stream,
            &[
                "network",
                "security",
                "tlsSettings",
                "realitySettings",
                "tcpSettings",
                "rawSettings",
                "wsSettings",
                "httpupgradeSettings",
                "grpcSettings",
                "xhttpSettings",
                "hysteriaSettings",
                "finalmask",
            ],
            "Xray transport",
        )?;
        let network = s(stream, "network");
        match network {
            "" | "tcp" | "raw" => {
                for key in ["tcpSettings", "rawSettings"] {
                    if let Some(t) = stream.get(key) {
                        fields(t, &["header"], "TCP")?;
                        if let Some(h) = t.get("header") {
                            fields(h, &["type"], "TCP header")?;
                            if s(h, "type") != "none" {
                                return Err("TCP header не поддерживается.".into());
                            }
                        }
                    }
                }
            }
            "ws" | "httpupgrade" => {
                let key = if network == "ws" {
                    "wsSettings"
                } else {
                    "httpupgradeSettings"
                };
                if let Some(t) = stream.get(key) {
                    fields(t, &["path", "host", "headers"], "HTTP")?;
                    if let Some(h) = t.get("headers") {
                        validate_headers(h, network == "ws")?;
                    }
                }
            }
            "grpc" => {
                if let Some(t) = stream.get("grpcSettings") {
                    fields(t, &["serviceName", "multiMode", "authority"], "gRPC")?;
                }
            }
            "xhttp" => validate_xhttp(
                out["streamSettings"]
                    .get_mut("xhttpSettings")
                    .ok_or("XHTTP: нет настроек транспорта.")?,
            )?,
            "hysteria" if protocol == "hysteria" => {
                let h = stream
                    .get("hysteriaSettings")
                    .ok_or("Hysteria: нет настроек транспорта.")?;
                fields(h, &["version", "auth"], "Hysteria transport")?;
                if h.get("version") != Some(&json!(2)) || s(h, "auth").is_empty() {
                    return Err("Hysteria: нужны version=2 и auth.".into());
                }
            }
            _ => return Err("Xray: неподдерживаемый транспорт.".into()),
        }
        if protocol == "hysteria" && network != "hysteria" {
            return Err("Hysteria требует транспорт hysteria.".into());
        }
        // Do not accept settings for an inactive transport: that would silently discard behavior.
        for (key, net) in [
            ("xhttpSettings", "xhttp"),
            ("wsSettings", "ws"),
            ("httpupgradeSettings", "httpupgrade"),
            ("grpcSettings", "grpc"),
            ("hysteriaSettings", "hysteria"),
        ] {
            if stream.get(key).is_some() && network != net {
                return Err("Xray: параметры не соответствуют транспорту.".into());
            }
        }
        if !["", "tcp", "raw"].contains(&network)
            && ["tcpSettings", "rawSettings"]
                .iter()
                .any(|k| stream.get(*k).is_some())
        {
            return Err("Xray: TCP settings переданы для другого транспорта.".into());
        }
        if let Some(mask) = stream.get("finalmask") {
            if protocol != "hysteria" {
                return Err("FinalMask поддерживается только для Hysteria2.".into());
            }
            fields(mask, &["quicParams", "udp"], "FinalMask")?;
            if mask.get("udp").is_some() {
                let udp = single(mask, "udp")?;
                fields(udp, &["type", "settings"], "Hysteria UDP")?;
                let options = &udp["settings"];
                fields(options, &["password"], "Salamander")?;
                if s(udp, "type") != "salamander" || s(options, "password").is_empty() {
                    return Err("Для Hysteria2 нужен режим Salamander с паролем.".into());
                }
            }
            if let Some(q) = mask.get("quicParams") {
                fields(q, &["congestion", "debug"], "QUIC")?;
                out["streamSettings"]["finalmask"]["quicParams"]["debug"] = json!(false);
            }
        }
        let security = s(stream, "security");
        if (security != "tls" && stream.get("tlsSettings").is_some())
            || (security != "reality" && stream.get("realitySettings").is_some())
        {
            return Err("Xray: параметры не соответствуют защите транспорта.".into());
        }
        if security == "tls" || security == "reality" {
            let key = if security == "tls" {
                "tlsSettings"
            } else {
                "realitySettings"
            };
            let t = stream.get(key).ok_or("Xray: нет TLS/Reality settings.")?;
            fields(
                t,
                &[
                    "serverName",
                    "allowInsecure",
                    "alpn",
                    "fingerprint",
                    "publicKey",
                    "password",
                    "shortId",
                    "spiderX",
                    "mldsa65Verify",
                    "show",
                ],
                "TLS/Reality",
            )?;
            disabled(t, "allowInsecure")?;
            if s(t, "serverName").is_empty() {
                out["streamSettings"][key]["serverName"] = json!(host);
            }
            let mut query = BTreeMap::new();
            for (src, dst) in [
                ("serverName", "sni"),
                ("fingerprint", "fp"),
                ("publicKey", "pbk"),
                ("shortId", "sid"),
                ("spiderX", "spx"),
                ("mldsa65Verify", "pqv"),
            ] {
                if !s(t, src).is_empty() {
                    query.insert(dst.into(), s(t, src).into());
                }
            }
            if !s(t, "password").is_empty() {
                if query.get("pbk").is_some_and(|k| k != s(t, "password")) {
                    return Err("Reality: ключи противоречат друг другу.".into());
                }
                query.insert("pbk".into(), s(t, "password").into());
            }
            crate::import::tls(&query, &host, security)?;
            if let Some(alpn) = t.get("alpn")
                && alpn
                    .as_array()
                    .is_none_or(|a| a.iter().any(|v| !v.is_string()))
            {
                return Err("TLS: неверный alpn.".into());
            }
            crate::import::normalize_alpn(network, security, &mut out["streamSettings"][key]);
            if security == "reality" {
                out["streamSettings"][key]["show"] = json!(false);
                if s(t, "fingerprint").is_empty() {
                    out["streamSettings"][key]["fingerprint"] = json!("chrome");
                }
            }
        } else if protocol != "shadowsocks" || !["", "none"].contains(&security) {
            return Err("Для этого подключения требуется TLS или Reality.".into());
        }
        if protocol == "hysteria" && security != "tls" {
            return Err("Hysteria2 требует TLS.".into());
        }
    } else if protocol != "shadowsocks" {
        return Err("Xray: нет защищённого транспорта.".into());
    }
    let name = s(input, "tag")
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect::<String>();
    out["tag"] = json!("proxy");
    Ok(Parsed {
        name: if name.is_empty() { host.clone() } else { name },
        host,
        protocol: if protocol == "hysteria" {
            "hysteria2".into()
        } else {
            protocol.into()
        },
        engine: EngineKind::Xray,
        separate_connections: !matches!(protocol, "vless" | "vmess")
            && input["mux"]["enabled"] == true,
        outbound: out,
    })
}

pub fn profile(v: &Value) -> Result<Profile> {
    let parsed = stored_profile(v)?;
    Ok(Profile {
        name: parsed.name,
        uri: format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&parsed.outbound).map_err(|_| "Ошибка Xray JSON.")?)
        ),
    })
}
pub fn parse_uri(uri: &str) -> Result<Parsed> {
    let bytes = URL_SAFE_NO_PAD
        .decode(uri.strip_prefix(PREFIX).ok_or("Неверный Xray профиль.")?)
        .map_err(|_| "Неверная кодировка Xray профиля.")?;
    let v = serde_json::from_slice(&bytes).map_err(|_| "Неверный Xray JSON.")?;
    parse_outbound(&v)
}

pub fn from_share(v: &Value, q: &BTreeMap<String, String>, mux: Option<u8>) -> Result<Value> {
    let security = q.get("security").map(String::as_str).unwrap_or("tls");
    let t = &v["tls"];
    let mut tls = json!({"serverName": t["server_name"]});
    if let Some(fp) = t["utls"]["fingerprint"].as_str() {
        tls["fingerprint"] = json!(fp);
    } else if mux.is_none() {
        // Preserve the default ClientHello of previously imported XHTTP links.
        tls["fingerprint"] = json!("chrome");
    }
    if let Some(alpn) = t.get("alpn") {
        tls["alpn"] = alpn.clone();
    }
    if security == "reality" {
        tls["publicKey"] = t["reality"]["public_key"].clone();
        tls["shortId"] = t["reality"]["short_id"].clone();
        tls["spiderX"] = json!(q.get("spx").map(String::as_str).unwrap_or("/"));
        if let Some(key) = q.get("pqv") {
            tls["mldsa65Verify"] = json!(key);
        }
        tls["show"] = json!(false);
    } else {
        tls["allowInsecure"] = json!(false);
    }
    let network = q.get("type").map(String::as_str).unwrap_or("tcp");
    let mut stream = json!({"network":network,"security":security});
    match network {
        "tcp" => {}
        "ws" => {
            let mut ws = json!({"path": v["transport"]["path"]});
            if let Some(host) = q.get("host") {
                ws["host"] = json!(host);
            }
            stream["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({"serviceName":v["transport"]["service_name"]});
            if let Some(authority) = q.get("authority") {
                grpc["authority"] = json!(authority);
            }
            if q.get("mode").is_some_and(|s| s == "multi") {
                grpc["multiMode"] = json!(true);
            }
            stream["grpcSettings"] = grpc;
        }
        "httpupgrade" => {
            if security != "tls" {
                return Err("HTTPUpgrade требует TLS.".into());
            }
            stream["httpupgradeSettings"] = json!({"host":q.get("host").map_or("",String::as_str),"path":q.get("path").map_or("/",String::as_str)});
        }
        "xhttp" => {
            let mut xhttp = json!({});
            for key in ["path", "host", "mode", "xPaddingBytes"] {
                if let Some(value) = q.get(key) {
                    xhttp[key] = json!(value);
                }
            }
            if let Some(extra) = q.get("extra").filter(|v| !v.is_empty()) {
                xhttp["extra"] =
                    serde_json::from_str(extra).map_err(|_| "XHTTP extra: неверный JSON.")?;
            }
            stream["xhttpSettings"] = xhttp;
        }
        _ => return Err("Xray: неподдерживаемый транспорт VLESS-ссылки.".into()),
    }
    stream[if security == "reality" {
        "realitySettings"
    } else {
        "tlsSettings"
    }] = tls;
    let settings = if v["type"] == "trojan" {
        json!({"servers":[{"address":v["server"],"port":v["server_port"],"password":v["password"]}]})
    } else if v["type"] == "vmess" {
        json!({"vnext":[{"address":v["server"],"port":v["server_port"],"users":[{"id":v["uuid"],"security":v["security"],"alterId":0}]}]})
    } else {
        json!({"vnext":[{"address":v["server"],"port":v["server_port"],"users":[{"id":v["uuid"],"encryption":q.get("encryption").map_or("none", String::as_str),"flow":v["flow"].as_str().unwrap_or("")}]}]})
    };
    let mut out =
        json!({"protocol":v["type"],"tag":"proxy","settings":settings,"streamSettings":stream});
    if let Some(n) = mux {
        out["mux"] = json!({"enabled":true,"concurrency":n});
    }
    Ok(parse_outbound(&out)?.outbound)
}

/// Change only the transport address. TLS SNI, HTTP Host and gRPC authority
/// must continue to refer to the hostname from the profile.
pub(crate) fn pin_endpoint(outbound: &mut Value, ip: std::net::IpAddr) {
    outbound["settings"]["address"] = json!(ip);
}

pub fn config(outbound: Value, port: u16) -> Value {
    json!({"log":{"access":"none","error":"none","loglevel":"none","dnsLog":false},
        "inbounds":[{"tag":"bridge","listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
        "outbounds":[outbound]})
}
