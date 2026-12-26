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
    if matches!(protocol, "socks5" | "http") {
        let mut endpoint = json!({"address":host, "port":port});
        if let Some(user) = v.get("username") {
            endpoint["user"] = user.clone();
            endpoint["pass"] = v["password"].clone();
        }
        return Ok(json!({"protocol":v["type"], "tag":"proxy", "settings":endpoint}));
    }
    if protocol == "shadowsocks" {
        return Ok(json!({
            "protocol":"shadowsocks", "tag":"proxy",
            "settings":{"address":host, "port":port, "method":v["method"], "password":v["password"]}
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
    let mut outbound = xray::parse_outbound(&json!({
        "protocol":kind,"tag":"proxy","settings":settings,"streamSettings":stream
    }))?
    .outbound;
    // The address is always pinned by tunnel(). Generate a port-only mask from
    // validated numeric ranges. Never accept remote IPs or custom dialers.
    if protocol == "hysteria2"
        && let Some(ranges) = v["server_ports"].as_array()
    {
        let ports = ranges
            .iter()
            .map(|range| {
                range
                    .as_str()
                    .ok_or("Hysteria2: неверный диапазон портов.")
                    .map(|s| s.replace(':', "-"))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join(",");
        let interval = v["hop_interval"]
            .as_str()
            .unwrap_or("30s")
            .trim_end_matches('s');
        let hop = json!({"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":ports,"interval":interval}});
        let udp = &mut outbound["streamSettings"]["finalmask"]["udp"];
        if let Some(masks) = udp.as_array_mut() {
            // Xray executes UDP masks in reverse order. The dialer goes last.
            masks.push(hop);
        } else {
            *udp = json!([hop]);
        }
    }
    Ok(outbound)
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
        .map(|u| json!({"name":u.name,"reason":u.detail()}))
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
    let tcp_dns = matches!(proxy["protocol"].as_str(), Some("socks" | "http"));
    let mut outbounds = vec![proxy, json!({"protocol":"freedom","tag":"direct"})];
    if tcp_dns {
        // HTTP CONNECT has no UDP. Send length-prefixed DNS through the same
        // proxy, never the default system dialer, even for excluded addresses.
        outbounds.push(json!({"protocol":"dns","tag":"proxy-dns",
            "settings":{"rewriteNetwork":"tcp","rules":[{"action":"direct"}]},
            "streamSettings":{"sockopt":{"dialerProxy":"proxy"}}}));
    }
    let mut rules = vec![
        json!({"type":"field","port":"53","network":"tcp,udp","outboundTag":if tcp_dns {"proxy-dns"} else {"proxy"}}),
    ];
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
        "outbounds":outbounds,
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

    // Derive the notice from the original profile, including encrypted
    // records saved by earlier versions. Never change the stored URI.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_io_eivro_client_Profiles_separateConnections(
        env: JNIEnv,
        _class: JObject,
        input: JByteArray,
    ) -> jni::sys::jboolean {
        env.convert_byte_array(input)
            .ok()
            .and_then(|bytes| parse_uri(std::str::from_utf8(&bytes).ok()?).ok())
            .is_some_and(|p| p.separate_connections)
            .into()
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
    fn mobile_proxy_dns_uses_tcp_through_selected_proxy_before_any_exclusion() {
        for uri in [
            "http://lab:pass@edge.example:8080",
            "socks://lab:pass@edge.example:1080",
        ] {
            let config = tunnel(
                json!({"uri":uri,"endpoint":"192.0.2.9","bypass":["0.0.0.0/0"]})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
            let remote = &config["outbounds"][0]["settings"];
            assert_eq!(remote["address"], "192.0.2.9");
            assert_eq!(remote["user"], "lab");
            assert_eq!(remote["pass"], "pass");
            assert!(remote.get("servers").is_none());
            assert_eq!(config["routing"]["rules"][0]["outboundTag"], "proxy-dns");
            let dns = &config["outbounds"][2];
            assert_eq!(dns["streamSettings"]["sockopt"]["dialerProxy"], "proxy");
            assert_eq!(dns["settings"]["rewriteNetwork"], "tcp");
        }
    }

    #[test]
    fn mobile_hysteria_hops_only_over_validated_ports() {
        for obfs in ["", "&obfs=salamander&obfs-password=lab"] {
            let uri = format!("hy2://test@edge.example:8443,10000-11000?hopInterval=15s{obfs}");
            let config = tunnel(
                json!({"uri":uri,"endpoint":"192.0.2.9","bypass":[]})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
            let remote = &config["outbounds"][0];
            assert_eq!(remote["settings"]["address"], "192.0.2.9");
            let masks = remote["streamSettings"]["finalmask"]["udp"]
                .as_array()
                .unwrap();
            assert_eq!(
                masks.last().unwrap()["settings"],
                json!({"mode":"intervalRemote","interval":"15","remotePorts":"8443-8443,10000-11000"})
            );
            if !obfs.is_empty() {
                assert_eq!(masks[0]["type"], "salamander");
            }
        }
    }

    #[test]
    fn mobile_replays_legacy_profiles_and_never_emits_nested_endpoints() {
        let doc = decode(include_bytes!("../tests/fixtures/mixed-xray.json"), b"{}").unwrap();
        let mut links: Vec<_> = doc["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["uri"].as_str().unwrap())
            .collect();
        assert_eq!(links.len(), 5);
        links.extend([
            "vless://a3ba7b44-3275-42e7-9a54-30aa2bde0437@edge.example:443?security=tls",
            "vmess://a3ba7b44-3275-42e7-9a54-30aa2bde0437@edge.example:443?security=tls&type=ws",
            "ss://chacha20-ietf-poly1305:synthetic@edge.example:8388",
            "trojan://synthetic@edge.example:443?security=tls&mux=true",
            "trojan://synthetic@edge.example:443?security=tls",
        ]);
        for uri in links {
            let config = tunnel(
                json!({"uri":uri,"endpoint":"2001:db8::7","bypass":[]})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
            let out = &config["outbounds"][0];
            assert_eq!(out["settings"]["address"], "2001:db8::7");
            assert!(out["settings"]["port"].is_u64());
            for key in ["vnext", "servers", "users"] {
                assert!(out["settings"].get(key).is_none());
            }
            assert!(out.get("mux").is_none());
            if out["protocol"] == "trojan" {
                assert_eq!(out["settings"]["password"], "synthetic");
                assert!(out["settings"].get("multiplex").is_none());
                assert_eq!(
                    out["streamSettings"]["tlsSettings"]["serverName"],
                    "edge.example"
                );
                assert_eq!(
                    parse_uri(uri).unwrap().separate_connections,
                    uri.ends_with("&mux=true")
                );
            }
        }
    }

    #[test]
    fn mobile_websocket_keeps_http11_after_pinning_and_xray_conversion() {
        let uri = "vless://a3ba7b44-3275-42e7-9a54-30aa2bde0437@edge.example:443?type=ws&security=tls&fp=firefox&alpn=h2%2Ch3&host=front.example&path=%2Fedge";
        let cfg = tunnel(
            json!({"uri":uri,"endpoint":"192.0.2.9","bypass":[]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let out = &cfg["outbounds"][0];
        let tls = &out["streamSettings"]["tlsSettings"];
        assert_eq!(out["settings"]["address"], "192.0.2.9");
        assert_eq!(tls["alpn"], json!(["http/1.1"]));
        assert_eq!(tls["serverName"], "edge.example");
        assert_eq!(tls["allowInsecure"], false);
        assert_eq!(
            out["streamSettings"]["wsSettings"],
            json!({"path":"/edge","host":"front.example"})
        );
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
