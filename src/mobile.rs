//! The phone owns VpnService and secure storage. Share parsing, safety checks and
//! normalization with desktop, and pass only one validated outbound to Xray.
use crate::{
    Result,
    import::{EngineKind, Parsed, parse_uri},
    routing::{Rule, parse_rules},
    subscription::decode_document,
    xray,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;

fn xray_outbound(parsed: Parsed) -> Result<Value> {
    if parsed.engine == EngineKind::Xray {
        return Ok(parsed.outbound);
    }
    let v = parsed.outbound;
    let host = &v["server"];
    let port = &v["server_port"];
    let protocol = parsed.protocol.as_str();
    if protocol == "shadowsocks" {
        return Ok(json!({
            "protocol":"shadowsocks", "tag":"proxy",
            "settings":{"servers":[{"address":host, "port":port, "method":v["method"], "password":v["password"]}]}
        }));
    }
    let transport = &v["transport"];
    let network = transport["type"].as_str().unwrap_or("tcp");
    let tls = &v["tls"];
    let mut tls_config = json!({"serverName":tls["server_name"],"allowInsecure":false});
    if let Some(alpn) = tls.get("alpn") {
        tls_config["alpn"] = alpn.clone();
    }
    if let Some(fp) = tls["utls"].get("fingerprint") {
        tls_config["fingerprint"] = fp.clone();
    }
    let mut stream = json!({"network":network, "security":"tls", "tlsSettings":tls_config});
    if let Some(reality) = tls.get("reality") {
        let mut settings = stream["tlsSettings"].take();
        settings.as_object_mut().unwrap().remove("allowInsecure");
        stream.as_object_mut().unwrap().remove("tlsSettings");
        settings["publicKey"] = reality["public_key"].clone();
        settings["shortId"] = reality["short_id"].clone();
        stream["security"] = json!("reality");
        stream["realitySettings"] = settings;
    }
    match network {
        "ws" => {
            stream["wsSettings"] = json!({"path":transport["path"]});
            if let Some(host) = transport["headers"].get("Host") {
                stream["wsSettings"]["host"] = host.clone();
            }
        }
        "grpc" => stream["grpcSettings"] = json!({"serviceName":transport["service_name"]}),
        "tcp" => {}
        _ => return Err("Для этого транспорта требуется другое ядро.".into()),
    }
    let settings = match protocol {
        "trojan" => json!({"servers":[{"address":host,"port":port,"password":v["password"]}]}),
        "vmess" => {
            json!({"vnext":[{"address":host,"port":port,"users":[{"id":v["uuid"],"security":v["security"],"alterId":0}]}]})
        }
        "vless" => {
            json!({"vnext":[{"address":host,"port":port,"users":[{"id":v["uuid"],"encryption":"none","flow":v["flow"].as_str().unwrap_or("")}]}]})
        }
        "hysteria2" => {
            if let Some(obfs) = v.get("obfs") {
                stream["finalmask"] = json!({"udp":[{
                    "type":obfs["type"],"settings":{"password":obfs["password"]}
                }]});
            }
            stream["network"] = json!("hysteria");
            stream["hysteriaSettings"] = json!({"version":2,"auth":v["password"]});
            json!({"address":host,"port":port,"version":2})
        }
        _ => return Err("Протокол пока недоступен на Android.".into()),
    };
    let kind = if protocol == "hysteria2" {
        "hysteria"
    } else {
        protocol
    };
    Ok(xray::parse_outbound(&json!({
        "protocol":kind,"tag":"proxy","settings":settings,"streamSettings":stream
    }))?
    .outbound)
}

fn decode(data: &[u8], headers: &[u8]) -> Result<Value> {
    let mut batch = decode_document(data, true)?;
    let raw: std::collections::BTreeMap<String, String> =
        serde_json::from_slice(headers).map_err(|_| "Неверные заголовки подписки.")?;
    for (name, value) in raw {
        batch.metadata.apply(&name, &value);
    }
    let mut unavailable: Vec<_> = batch
        .unavailable
        .iter()
        .map(|u| json!({"name":u.name,"reason":u.reason.description()}))
        .collect();
    let mut servers = Vec::with_capacity(batch.profiles.len());
    for profile in batch.profiles {
        let parsed = parse_uri(&profile.uri)?;
        let host = parsed.host.clone();
        let kind = parsed.protocol.clone();
        if let Err(reason) = xray_outbound(parsed) {
            unavailable.push(json!({"name":profile.name,"reason":reason}));
            continue;
        }
        servers.push(json!({"name":profile.name,"uri":profile.uri,"host":host,"kind":kind}));
    }
    let m = &batch.metadata;
    let remaining = m.total.filter(|&n| n > 0).and_then(|total| {
        let used = m
            .upload
            .unwrap_or(0)
            .saturating_add(m.download.unwrap_or(0));
        i64::try_from(total.saturating_sub(used)).ok()
    });
    let expires = m.expires.filter(|&t| t <= 253_402_300_799);
    Ok(
        json!({"servers":servers,"unavailable":unavailable,"title":batch.metadata.title,
              "hours":m.interval_hours,"expires":expires,"remaining":remaining}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    uri: String,
    endpoint: IpAddr,
    bypass: Vec<String>,
}

fn tunnel(request: &[u8]) -> Result<Value> {
    let request: Start =
        serde_json::from_slice(request).map_err(|_| "Проверьте параметры подключения.")?;
    let ip = request.endpoint;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err("Недопустимый IP сервера.".into());
    }
    let parsed = parse_uri(&request.uri)?;
    let mut proxy = xray_outbound(parsed)?;
    crate::xray::pin_endpoint(&mut proxy, ip);
    let mut domains = Vec::new();
    let mut addresses = Vec::new();
    for rule in parse_rules(&request.bypass)? {
        match rule {
            Rule::Exact(name) => domains.push(format!("full:{name}")),
            Rule::Subdomains(name) => {
                domains.push(format!(r"regexp:^.+\.{}$", name.replace('.', r"\.")))
            }
            Rule::Network(cidr) => addresses.push(cidr),
        }
    }
    // Even when an address exception covers the configured DNS server, DNS
    // stays in the tunnel. Sniffing affects selection, never the destination.
    let mut rules =
        vec![json!({"type":"field","port":"53","network":"tcp,udp","outboundTag":"proxy"})];
    if !domains.is_empty() {
        rules.push(json!({"type":"field","domain":domains,"outboundTag":"direct"}));
    }
    if !addresses.is_empty() {
        rules.push(json!({"type":"field","ip":addresses,"outboundTag":"direct"}));
    }
    let mut inbound = json!({"protocol":"tun","tag":"vpn","settings":{"name":"eivro","MTU":1400}});
    if !domains.is_empty() {
        inbound["sniffing"] =
            json!({"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true});
    }
    Ok(json!({
        "log":{"access":"none","error":"none","loglevel":"none","dnsLog":false},
        "inbounds":[inbound],
        "outbounds":[proxy,{"protocol":"freedom","tag":"direct"}],
        "routing":{"domainStrategy":"AsIs","rules":rules}
    }))
}

#[cfg(target_os = "android")]
mod bridge {
    use super::*;
    use jni::{
        JNIEnv,
        objects::{JByteArray, JObject},
        sys::jbyteArray,
    };

    fn reply(
        env: JNIEnv<'_>,
        input: JByteArray<'_>,
        action: impl FnOnce(&[u8]) -> Result<Value>,
    ) -> jbyteArray {
        let value = match env.convert_byte_array(input) {
            Ok(bytes) if bytes.len() <= crate::MAX_IMPORT => action(&bytes),
            _ => Err("Слишком большой запрос.".into()),
        }
        .unwrap_or_else(|e| json!({"error":e}));
        let body = value.to_string();
        env.byte_array_from_slice(body.as_bytes())
            .map(|r| r.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_io_eivro_client_Profiles_normalize(
        env: JNIEnv,
        _class: JObject,
        input: JByteArray,
    ) -> jbyteArray {
        reply(env, input, |bytes| {
            let rules: Vec<String> =
                serde_json::from_slice(bytes).map_err(|_| "Проверьте список правил.")?;
            let parsed = parse_rules(&rules)?;
            Ok(json!({"rules": parsed.iter().map(Rule::canonical).collect::<Vec<_>>()}))
        })
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_io_eivro_client_Profiles_decode(
        env: JNIEnv,
        _class: JObject,
        input: JByteArray,
        headers: JByteArray,
    ) -> jbyteArray {
        let headers = env.convert_byte_array(headers).unwrap_or_default();
        reply(env, input, |data| decode(data, &headers))
    }
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_io_eivro_client_Profiles_config(
        env: JNIEnv,
        _class: JObject,
        input: JByteArray,
    ) -> jbyteArray {
        reply(env, input, tunnel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mobile_quic_only_accepts_the_explicit_salamander_password() {
        let parsed = parse_uri(
            "hy2://synthetic@edge.example:443?obfs=salamander&obfs-password=test%2Fvalue",
        )
        .unwrap();
        let mut outbound = xray_outbound(parsed).unwrap();
        let udp = &outbound["streamSettings"]["finalmask"]["udp"][0];
        assert_eq!(udp["type"], "salamander");
        assert_eq!(udp["settings"]["password"], "test/value");
        outbound["streamSettings"]["finalmask"]["udp"][0]["settings"]["path"] = json!("/untrusted");
        assert!(xray::parse_outbound(&outbound).is_err());
    }

    #[test]
    fn mobile_import_preserves_transport_and_routes_dns_inside() {
        let source = include_bytes!("../tests/fixtures/subscriptions/mixed-mihomo.yaml");
        let doc = decode(source, br#"{"profile-update-interval":"12","subscription-userinfo":"total=200; upload=30; download=70; expire=3000"}"#).unwrap();
        assert_eq!(doc["hours"], 12);
        assert_eq!(doc["remaining"], 100);
        assert_eq!(doc["expires"], 3000);
        assert_eq!(doc["unavailable"].as_array().unwrap().len(), 2);
        for server in doc["servers"].as_array().unwrap() {
            let config = tunnel(
                json!({"uri":server["uri"],"endpoint":"192.0.2.9",
                "bypass":["*.example.com","203.0.113.0/24"]})
                .to_string()
                .as_bytes(),
            )
            .unwrap();
            assert_eq!(config["inbounds"][0]["protocol"], "tun");
            assert_eq!(config["routing"]["rules"][0]["outboundTag"], "proxy");
            assert_eq!(
                config["routing"]["rules"][1]["domain"][0],
                r"regexp:^.+\.example\.com$"
            );
            assert!(!config.to_string().contains("192.0.2.1\""));
        }
    }
}
