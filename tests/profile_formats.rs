use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use eivro::{
    catalog,
    import::{EngineKind, parse_uri},
    process,
    subscription::import_bytes,
};
use serde_json::{Value, json};
use url::Url;

const ID: &str = "a3ba7b44-3275-42e7-9a54-30aa2bde0437";

fn packet_up(extra: &Value) -> String {
    let mut link = Url::parse(&format!("vless://{ID}@edge.example:443?alpn=h2%2Chttp%2F1.1&encryption=none&fp=firefox&host=front.example&mode=packet-up&path=%2Fedge&security=tls&type=xhttp&x_padding_bytes=100-1000")).unwrap();
    link.query_pairs_mut()
        .append_pair("extra", &extra.to_string());
    link.into()
}

#[test]
fn three_panel_profiles_survive_import_and_core_validation() {
    let small = json!({"mode":"packet-up", "xPaddingBytes":"100-1000"});
    let rich = json!({"mode":"packet-up","xPaddingBytes":"100-1000",
        "uplinkHTTPMethod":"GET","xPaddingHeader":"X-Padding","xPaddingKey":"padding",
        "xPaddingMethod":"tokenish","xPaddingObfsMode":true,"xPaddingPlacement":"queryInHeader",
        "xmux":{"maxConcurrency":0,"maxConnections":3,"cMaxReuseTimes":0,
        "hKeepAlivePeriod":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000"}});
    let body = format!(
        "vless://{ID}@edge.example:443?fp=firefox&security=tls&encryption=none&type=ws&path=%2Fws&host=front.example&alpn=h2%2Chttp%2F1.1#ws\n{}#xhttp\n{}#xhttp-tcp",
        packet_up(&small),
        packet_up(&rich)
    );
    for data in [
        body.as_bytes().to_vec(),
        STANDARD.encode(&body).into_bytes(),
    ] {
        let doc = catalog::read_bytes(&data).unwrap();
        assert_eq!(doc.profiles.len(), 3);
        assert!(doc.unavailable.is_empty());
        for (profile, mut expected) in doc.profiles[1..].iter().zip([small.clone(), rich.clone()]) {
            let parsed = parse_uri(&profile.uri).unwrap();
            assert!(parsed.engine == EngineKind::Xray);
            expected.as_object_mut().unwrap().remove("mode");
            let stream = &parsed.outbound["streamSettings"];
            assert_eq!(
                stream["xhttpSettings"],
                json!({"host":"front.example","path":"/edge","mode":"packet-up","extra":expected})
            );
            assert_eq!(stream["tlsSettings"]["fingerprint"], "firefox");
            assert_eq!(stream["tlsSettings"]["allowInsecure"], false);
        }
    }
}

#[test]
fn xhttp_preserves_legacy_fields_without_accepting_conflicts() {
    let alias = packet_up(&json!({"mode":"packet-up"})).replace("type=xhttp", "type=splithttp");
    let parsed = parse_uri(&alias).unwrap();
    assert_eq!(
        parsed.outbound["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"],
        "100-1000"
    );
    for extra in [
        json!({"mode":"stream-one"}),
        json!({"xPaddingBytes":"1-2"}),
        json!({"downloadSettings":{"address":"other.example"}}),
        json!({"headers":{"Host":"other.example"}}),
        json!({"mode":null}),
        json!([]),
    ] {
        assert!(parse_uri(&packet_up(&extra)).is_err());
    }
    for bad in ["-3", "100-999999999", "not-a-number", "1-2-3"] {
        assert!(parse_uri(&alias.replace("100-1000", bad)).is_err());
    }
    assert!(
        parse_uri(&format!(
            "vless://{ID}@edge.example?type=ws&security=tls&x_padding_bytes=10"
        ))
        .is_err()
    );
}

#[test]
fn proxies_require_explicit_formats_and_preserve_credentials() {
    let encoded = URL_SAFE_NO_PAD.encode("alice:p@ss:x");
    let keys = format!(
        "socks5://edge.example:1080#Public\nsocks://{encoded}@[2001:db8::1]:1100#Private\nhttp://alice:p%40ss%3Ax@host.example:80#HTTP\nhttp-proxy://host.example:3128#Anonymous"
    );
    let profiles = import_bytes(keys.as_bytes()).unwrap();
    assert_eq!(profiles.len(), 4);
    process::validate_profiles(&profiles).unwrap();
    for p in &profiles {
        assert!(eivro::import::plain_proxy(&p.uri));
    }
    for p in &profiles[1..3] {
        let v = parse_uri(&p.uri).unwrap().outbound;
        assert_eq!(v["username"], "alice");
        assert_eq!(v["password"], "p@ss:x");
    }
    assert_eq!(
        parse_uri(&profiles[2].uri).unwrap().outbound["server_port"],
        80
    );
    for bad in [
        "http://token.example:8080/secret",
        "http://host.example:1080",
        "http://u:p@host.example:80/?a=1",
        "socks5://x:1?tls=true",
        "socks5://u:p@host:0",
        "socks4://host:44",
        "socks://user@example.com:80",
        "socks5://user:%0A@host:88",
    ] {
        assert!(parse_uri(bad).is_err());
    }
    assert!(catalog::read_input("http://server.invalid/my-subscription").is_err());
    assert!(!eivro::import::plain_proxy("https://sub.example/"));
}

#[test]
fn structured_proxies_never_accept_unhandled_security_options() {
    let cases = [
        json!({"type":"socks","tag":"Test","server":"node.example","server_port":1080,"version":"5","username":"u@","password":"p#:?"}),
        json!({"protocol":"http","tag":"Test","settings":{"servers":[{"address":"node.example","port":8888,"users":[{"user":"u@","pass":"p#:?"}]}]}}),
        json!({"proxies":[{"type":"socks5","name":"Test","server":"node.example","port":1080,"username":"u@","password":"p#:?"}]}),
    ];
    for case in cases {
        let profiles = import_bytes(case.to_string().as_bytes()).unwrap();
        process::validate_profiles(&profiles).unwrap();
        let parsed = parse_uri(&profiles[0].uri).unwrap();
        assert_eq!(parsed.outbound["username"], "u@");
        assert_eq!(parsed.outbound["password"], "p#:?");
        assert!(eivro::import::plain_proxy(&profiles[0].uri));
    }
    for bad in [
        json!({"type":"socks","server":"node.example","server_port":1080,"version":"4"}),
        json!({"type":"http","server":"node.example","server_port":1080,"tls":{"enabled":true}}),
        json!({"protocol":"http","settings":{"address":"node.example","port":8000},"streamSettings":{"security":"tls"}}),
        json!({"proxies":[{"type":"socks5","server":"node.example","port":1080,"tls":true}]}),
    ] {
        assert!(import_bytes(bad.to_string().as_bytes()).is_err());
    }
}

#[test]
fn modern_links_keep_transport_and_auth_on_the_target_core() {
    let extra = json!({"mode":"stream-up","noGRPCHeader":true});
    let vm = STANDARD.encode(
        json!({"id":ID,"net":"xhttp","tls":"tls","port":"443","add":"edge.example","extra":extra})
            .to_string(),
    );
    let grpc = format!(
        "vless://{ID}@edge.example:443?security=tls&type=grpc&mode=multi&authority=front.example&serviceName=chat"
    );
    let trojan = "trojan://test@example.org:443?type=httpupgrade&host=front.example&path=%2Fedge";
    let vm_link = format!(
        "vmess://{ID}@example.org:443?type=grpc&security=tls&mode=multi&encryption=auto&serviceName=title"
    );
    let reality = format!(
        "vless://{ID}@edge.example:443?type=tcp&security=reality&pbk={}&pqv={}&spx=%2Findex.html",
        URL_SAFE_NO_PAD.encode([1; 32]),
        URL_SAFE_NO_PAD.encode([2; 1952])
    );
    let list = format!(
        "{grpc}\n{trojan}\nvmess://{vm}\n{vm_link}\n{reality}\ntrojan://test@edge.example:443?type=xhttp&mode=packet-up\ntrojan://test@edge.example:443?mux=true"
    );
    let entries = import_bytes(list.as_bytes()).unwrap();
    assert_eq!(entries.len(), 7);
    process::validate_profiles(&entries).unwrap();
    let v = |index: usize| parse_uri(&entries[index].uri).unwrap().outbound;
    assert_eq!(
        v(0)["streamSettings"]["grpcSettings"],
        json!({"serviceName":"chat","authority":"front.example","multiMode":true})
    );
    assert_eq!(
        v(1)["streamSettings"]["httpupgradeSettings"]["path"],
        "/edge"
    );
    assert_eq!(v(2)["streamSettings"]["xhttpSettings"]["mode"], "stream-up");
    assert_eq!(v(3)["protocol"], "vmess");
    assert_eq!(
        v(4)["streamSettings"]["realitySettings"]["spiderX"],
        "/index.html"
    );
    assert_eq!(
        v(4)["streamSettings"]["realitySettings"]["mldsa65Verify"],
        URL_SAFE_NO_PAD.encode([2; 1952])
    );
    for bad in [
        grpc.replace("multi", "random"),
        grpc.replace("type=grpc", "type=tcp"),
        reality.replace("%2Findex.html", "%2F%2Fother.example"),
        reality.replace("pqv=", "pqv=invalid"),
        reality.replace("reality", "tls"),
        trojan.replace("type=httpupgrade", "security=none&type=httpupgrade"),
    ] {
        assert!(parse_uri(&bad).is_err());
    }
}

#[test]
fn shadowsocks_sip002_legacy_and_compact_json() {
    let password = "p@ss#:a/b+%?";
    let encoded = STANDARD.encode(format!("chacha20-poly1305:{password}@edge.example:8443"));
    let auth = STANDARD.encode("aes-256-gcm:a???");
    let doc = json!({"outbounds":[
        format!("ss://{encoded}#lab"),
        format!("ss://{auth}@edge.example:9898"),
        {"protocol":"shadowsocks","settings":{"address":"edge.example","port":8888,"method":"aead_xchacha20_poly1305","password":"lab"}},
        {"protocol":"trojan","settings":{"address":"edge.example","port":8443,"password":"lab"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"front.example"}}}
    ]});
    let entries = import_bytes(doc.to_string().as_bytes()).unwrap();
    assert_eq!(entries.len(), 4);
    process::validate_profiles(&entries).unwrap();
    let v = parse_uri(&entries[0].uri).unwrap().outbound;
    assert_eq!(v["password"], password);
    assert_eq!(v["method"], "chacha20-ietf-poly1305");
}

#[test]
fn hysteria_multiple_ports_validate_boundaries_and_network() {
    let uri = "hysteria2://pass@[2001:db8::1]:443,20000-20500?hopInterval=20s&obfs=salamander&obfs-password=pass";
    let entries = import_bytes(uri.as_bytes()).unwrap();
    process::validate_profiles(&entries).unwrap();
    let p = parse_uri(uri).unwrap();
    assert_eq!(p.host, "2001:db8::1");
    assert_eq!(
        p.outbound["server_ports"],
        json!(["443:443", "20000:20500"])
    );
    assert_eq!(p.outbound["hop_interval"], "20s");
    for invalid in ["4-1", "1-65536", "1-65535,1-65535", "0-10", "1,,2"] {
        assert!(parse_uri(&uri.replace("20000-20500", invalid)).is_err());
    }
    assert!(parse_uri(&uri.replace("20s", "1s")).is_err());
    assert!(parse_uri(&format!("{uri}&mport=443")).is_err());
}

#[test]
fn mihomo_xhttp_and_hopping_map_to_checked_transports() {
    let doc = r#"proxies:
  - name: XHTTP
    type: vless
    server: edge.example
    port: 443
    uuid: a3ba7b44-3275-42e7-9a54-30aa2bde0437
    tls: true
    network: xhttp
    xhttp-opts:
      path: /edge
      mode: packet-up
      uplink-http-method: GET
      x-padding-bytes: "100-1000"
      x-padding-obfs-mode: true
      reuse-settings:
        max-concurrency: 0
        max-connections: 3
        h-keep-alive-period: 0
  - {name: Test, type: hysteria2, server: edge.example, port: 443, ports: 12000-12400, hop-interval: 45, password: lab}
  - {name: Upgrade, type: trojan, server: edge.example, port: 443, network: ws, password: lab, ws-opts: {v2ray-http-upgrade: true, path: /tls}}
"#;
    let entries = import_bytes(doc.as_bytes()).unwrap();
    assert_eq!(entries.len(), 3);
    process::validate_profiles(&entries).unwrap();
    let extra =
        &parse_uri(&entries[0].uri).unwrap().outbound["streamSettings"]["xhttpSettings"]["extra"];
    assert_eq!(extra["xPaddingObfsMode"], true);
    assert_eq!(extra["uplinkHTTPMethod"], "GET");
    assert_eq!(extra["xmux"]["hKeepAlivePeriod"], 0);
    assert_eq!(
        parse_uri(&entries[1].uri).unwrap().outbound["hop_interval"],
        "45s"
    );
    assert_eq!(
        parse_uri(&entries[2].uri).unwrap().outbound["streamSettings"]["network"],
        "httpupgrade"
    );
    let bad = doc.replace("x-padding-bytes:", "download-settings:");
    assert!(import_bytes(bad.as_bytes()).is_err());
    let json = json!({"type":"hysteria2","server":"edge.example","server_ports":["443:443","20000:20500"],"password":"lab","tls":{"enabled":true}});
    let profiles = import_bytes(json.to_string().as_bytes()).unwrap();
    process::validate_profiles(&profiles).unwrap();
    assert_eq!(
        parse_uri(&profiles[0].uri).unwrap().outbound["server_ports"],
        json["server_ports"]
    );
}

#[test]
fn safe_details_and_default_selection_do_not_expose_credentials_or_downgrade() {
    let keys = format!(
        "socks5://u:synthetic@proxy.example:1080#first\nvless://{ID}@edge.example:443?security=tls#second\nvless://{ID}@secret.example:443?security=tls&secret_key=secret#bad"
    );
    let doc = catalog::read_bytes(keys.as_bytes()).unwrap();
    assert_eq!(doc.unavailable.len(), 1);
    let explanation = doc.unavailable[0].detail();
    for x in ["synthetic", "secret", ID] {
        assert!(!explanation.contains(x));
    }
    let sub = doc.into_subscription(1);
    assert_eq!(sub.selected_profile().unwrap().name, "second");
}

#[test]
fn websocket_tls_uses_http11_without_changing_other_transports() {
    let vless = format!(
        "vless://{ID}@edge.example:443?security=tls&fp=firefox&host=front.example&path=%2Fedge&type=ws"
    );
    for incompatible in ["h2%2Ch3", "h3", "h2", "h3,h2"] {
        let uri = format!("{vless}&alpn={incompatible}");
        let p = parse_uri(&uri).unwrap();
        assert!(p.engine == EngineKind::Xray);
        let stream = &p.outbound["streamSettings"];
        assert_eq!(
            stream["tlsSettings"],
            json!({"alpn":["http/1.1"],"serverName":"edge.example",
            "fingerprint":"firefox","allowInsecure":false})
        );
        assert_eq!(
            stream["wsSettings"],
            json!({"path":"/edge","host":"front.example"})
        );
        assert_eq!(p.outbound["settings"]["id"], ID);
        assert!(p.outbound.get("mux").is_none());
        let ordinary = parse_uri(&uri.replace("&fp=firefox", "")).unwrap();
        assert!(ordinary.engine == EngineKind::SingBox);
        assert_eq!(ordinary.outbound["tls"]["alpn"], json!(["http/1.1"]));
    }
    for suffix in ["&alpn=h2%2Chttp%2F1.1", "&alpn=http%2F1.1", ""] {
        let uri = format!("{vless}{suffix}");
        let p = parse_uri(&uri).unwrap();
        assert!(p.engine == EngineKind::SingBox);
        assert_eq!(p.outbound["tls"]["alpn"], json!(["http/1.1"]));
        assert_eq!(p.outbound["tls"]["server_name"], "edge.example");
        assert_eq!(p.outbound["tls"]["insecure"], false);
        assert_eq!(p.outbound["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(p.outbound["transport"]["headers"]["Host"], "front.example");
        assert_eq!(p.outbound["transport"]["path"], "/edge");
        let p = parse_uri(&format!("{uri}&mux=true")).unwrap();
        assert!(p.engine == EngineKind::Xray);
        assert_eq!(
            p.outbound["streamSettings"]["tlsSettings"]["alpn"],
            json!(["http/1.1"])
        );
    }
    for net in ["xhttp", "grpc", "tcp", "httpupgrade"] {
        let uri = format!("vless://{ID}@edge.example?type={net}&alpn=h2%2Ch3&security=tls");
        let p = parse_uri(&uri).unwrap();
        let tls = if p.engine == EngineKind::Xray {
            &p.outbound["streamSettings"]["tlsSettings"]
        } else {
            &p.outbound["tls"]
        };
        assert_eq!(tls["alpn"], json!(["h2", "h3"]), "{net}");
    }
    assert!(parse_uri(&format!("{vless}&alpn=h2&insecure=true")).is_err());
    assert!(parse_uri(&format!("{vless}&alpn=h2&alpn=h3")).is_err());
}

#[test]
fn websocket_compatibility_covers_saved_xray_and_mixed_subscriptions() {
    let vm = STANDARD.encode(
        json!({"id":ID,"net":"ws","tls":"tls","port":"443","add":"edge.example","alpn":"h2,h3"})
            .to_string(),
    );
    let xray = json!({"protocol":"vless","settings":{"address":"edge.example","port":443,"id":ID,"encryption":"none"},
        "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"alpn":["h2","h3"],"allowInsecure":false},"wsSettings":{"path":"/ws"}}});
    let old = format!("eivro-xray://{}", URL_SAFE_NO_PAD.encode(xray.to_string()));
    let mut invalid = xray.clone();
    invalid["streamSettings"]["tlsSettings"]["alpn"] = json!(["h2", 42]);
    assert!(eivro::xray::parse_outbound(&invalid).is_err());
    invalid["streamSettings"]["tlsSettings"]["allowInsecure"] = json!(true);
    invalid["streamSettings"]["tlsSettings"]["alpn"] = json!(["h2"]);
    assert!(eivro::xray::parse_outbound(&invalid).is_err());
    let data = json!([format!("vmess://{vm}"),old,
        "trojan://synthetic@edge.example:443?security=tls&type=websocket&alpn=h2",
        {"type":"vless","server":"edge.example","server_port":444,"uuid":ID,"tls":{"enabled":true,"alpn":["h2","h3"]},"transport":{"type":"ws"}},
        {"proxies":[{"type":"vless","tls":true,"uuid":ID,"name":"WS","network":"ws","server":"edge.example","port":8443,"alpn":["h2","h3"]}]}]);
    let profiles = import_bytes(data.to_string().as_bytes()).unwrap();
    assert_eq!(profiles.len(), 5);
    assert_eq!(profiles[1].uri, old);
    for p in &profiles {
        let parsed = parse_uri(&p.uri).unwrap();
        let out = parsed.outbound;
        let tls = if parsed.engine == EngineKind::Xray {
            &out["streamSettings"]["tlsSettings"]
        } else {
            &out["tls"]
        };
        assert_eq!(tls["alpn"], json!(["http/1.1"]));
    }
    process::validate_profiles(&profiles).unwrap();
}

#[test]
fn old_xray_json_and_current_settings_resolve_to_the_same_server_on_refresh() {
    let legacy = json!({
        "protocol":"vless", "tag":"proxy",
        "settings":{"vnext":[{"address":"edge.example","port":443,
            "users":[{"id":ID,"encryption":"none","level":0}]}]},
        "mux":{"enabled":true, "concurrency":0, "xudpConcurrency":3, "xudpProxyUDP443":"allow"},
        "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"front.example"}}
    });
    let old_uri = format!(
        "eivro-xray://{}",
        URL_SAFE_NO_PAD.encode(legacy.to_string())
    );
    let mut modern = legacy.clone();
    modern.as_object_mut().unwrap().remove("mux");
    modern["settings"] = json!({"address":"edge.example", "port":443, "id":ID, "level":0, "encryption":"none",
        "multiplex":{"maxInnerConns":8,"xudpMaxInnerConns":3,"xudpProxyUDP443":"allow"}});
    let parsed = parse_uri(&old_uri).unwrap();
    assert_eq!(parsed.outbound, modern);
    assert!(!parsed.separate_connections);
    assert_eq!(eivro::xray::profile(&legacy).unwrap().uri, old_uri);
    let mut old = catalog::read_input(&old_uri).unwrap().into_subscription(1);
    let mut another = modern.clone();
    another["settings"]["port"] = json!(8443);
    let mut malformed = modern.clone();
    malformed["settings"]["multiplex"]["maxInnerConns"] = json!(-1);
    let mut insecure = modern.clone();
    insecure["streamSettings"]["tlsSettings"]["allowInsecure"] = json!(true);
    let next =
        catalog::read_input(&json!([another, malformed, insecure, modern]).to_string()).unwrap();
    assert_eq!((next.profiles.len(), next.unavailable.len()), (2, 2));
    old.replace(next, 42);
    assert_eq!(old.selected, 1);
    assert_eq!(
        parse_uri(&old.selected_profile().unwrap().uri)
            .unwrap()
            .outbound,
        parsed.outbound
    );
    process::validate_profiles(&old.profiles).unwrap();
}

#[test]
fn vmess_multiplex_preserves_native_limits_and_rejects_conflicting_options() {
    let settings = json!({"address":"vm.example", "port":443,"security":"auto","id":ID,
        "multiplex":{"maxInnerConns":3, "xudpMaxInnerConns":2, "maxReuseTimes":128,
        "xudpMaxReuseTimes":256, "xudpProxyUDP443":"skip"}});
    let mut v = json!({"protocol":"vmess","settings":settings, "streamSettings":{
        "network":"ws","security":"tls","tlsSettings":{"serverName":"vm.example"},
        "wsSettings":{"path":"/ws"}}});
    let p = eivro::xray::profile(&v).unwrap();
    let parsed = parse_uri(&p.uri).unwrap();
    assert_eq!(parsed.outbound["settings"], settings);
    assert!(parsed.outbound.get("mux").is_none());
    process::validate_profiles(&[p]).unwrap();
    for invalid in [
        json!({"maxInnerConns":32768}),
        json!({"xudpProxyUDP443":"unexpected"}),
        json!({"maxReuseTimes":-1}),
        json!({"dialerProxy":"external"}),
    ] {
        let mut bad = v.clone();
        bad["settings"]["multiplex"] = invalid;
        assert!(eivro::xray::profile(&bad).is_err());
    }
    v["mux"] = json!({"enabled":true,"concurrency":4});
    assert!(eivro::xray::profile(&v).is_err());
    v["settings"].as_object_mut().unwrap().remove("multiplex");
    let converted = eivro::xray::parse_outbound(&v).unwrap();
    assert_eq!(
        converted.outbound["settings"]["multiplex"]["maxInnerConns"],
        4
    );
    v["mux"]["enabled"] = json!(false);
    assert!(
        eivro::xray::parse_outbound(&v).unwrap().outbound["settings"]
            .get("multiplex")
            .is_none()
    );
}

#[test]
fn removed_trojan_mux_preserves_tls_credentials_and_only_notifies_affected_users() {
    let link = "trojan://synthetic@edge.example:443?security=tls&type=ws&path=%2Fold&host=front.example&sni=front.example&mux=true";
    let p = parse_uri(link).unwrap();
    assert!(p.engine == EngineKind::Xray);
    assert!(p.separate_connections);
    assert_eq!(
        p.outbound["settings"],
        json!({"address":"edge.example","port":443,"password":"synthetic"})
    );
    assert!(p.outbound.get("mux").is_none());
    assert_eq!(
        p.outbound["streamSettings"]["tlsSettings"]["serverName"],
        "front.example"
    );
    assert_eq!(
        p.outbound["streamSettings"]["tlsSettings"]["allowInsecure"],
        false
    );
    assert_eq!(p.outbound["streamSettings"]["wsSettings"]["path"], "/old");
    let mut saved = p.outbound.clone();
    saved["mux"] = json!({"enabled":true,"concurrency":8});
    saved["settings"] = json!({"servers":[p.outbound["settings"]]});
    let stored = format!("eivro-xray://{}", URL_SAFE_NO_PAD.encode(saved.to_string()));
    let reloaded = parse_uri(&stored).unwrap();
    assert!(reloaded.separate_connections);
    assert_eq!(reloaded.outbound, p.outbound);
    for suffix in ["", "&mux=false"] {
        let uri = format!("{}{suffix}", link.trim_end_matches("&mux=true"));
        assert!(!parse_uri(&uri).unwrap().separate_connections);
    }
    assert!(parse_uri(&format!("{link}&allowInsecure=true")).is_err());
    let profiles = import_bytes(format!("{link}\n{stored}").as_bytes()).unwrap();
    assert_eq!(profiles.len(), 2);
    process::validate_profiles(&profiles).unwrap();
}
