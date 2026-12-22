use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use eivro::{catalog, import::parse_uri, subscription};
const MIXED: &str = include_str!("fixtures/subscriptions/mixed-mihomo.yaml");

#[test]
fn yaml_endpoints_are_verified_and_provider_policy_stays_inert() {
    for data in [MIXED.to_owned(), URL_SAFE_NO_PAD.encode(MIXED)] {
        let doc = catalog::read_bytes(data.as_bytes()).unwrap();
        assert_eq!(doc.metadata.title, "Сеть и тесты");
        assert_eq!(doc.profiles.len(), 5);
        assert_eq!(doc.unavailable.len(), 2);
        let parsed: Vec<_> = doc
            .profiles
            .iter()
            .map(|p| parse_uri(&p.uri).unwrap())
            .collect();
        assert_eq!(
            parsed[0].outbound["transport"]["headers"]["Host"],
            "cdn.example"
        );
        assert_eq!(parsed[1].host, "2001:db8::1");
        assert_eq!(parsed[1].outbound["password"], "p@ss:word");
        assert_eq!(parsed[2].outbound["password"], "0000123");
        assert!(
            doc.profiles
                .iter()
                .all(|p| !p.uri.contains("never-request"))
        );
        assert!(
            doc.unavailable
                .iter()
                .all(|u| !u.input.contains("never-request"))
        );
    }
}

#[test]
fn yaml_expansion_directives_duplicate_keys_and_invalid_documents_are_rejected() {
    for data in [
        "proxies: &nodes [*nodes]",
        "proxies: !!str []",
        "proxies: []\nproxies: []",
        "proxies: [{type: ss, type: vmess}]",
        "proxies: []\n---\nproxies: []",
        "proxies: [<html>]",
        "proxies: [a, b, c]",
    ] {
        assert!(catalog::read_bytes(data.as_bytes()).is_err());
    }
    let deep = format!("proxies: {}1{}", "[".repeat(32), "]".repeat(32));
    assert!(subscription::import_bytes(deep.as_bytes()).is_err());
}

#[test]
fn utf16_and_legacy_line_endings_preserve_unicode_and_record_boundaries() {
    let source = "trojan://synthetic@first.example#Сеть\rtrojan://synthetic@second.example#東京";
    for little in [true, false] {
        let bytes = format!("\u{feff}{source}")
            .encode_utf16()
            .flat_map(|x| {
                if little {
                    x.to_le_bytes()
                } else {
                    x.to_be_bytes()
                }
            })
            .collect::<Vec<_>>();
        let profiles = subscription::import_bytes(&bytes).unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "Сеть");
        assert_eq!(profiles[1].name, "東京");
        assert!(subscription::import_bytes(&bytes[..bytes.len() - 1]).is_err());
    }
}

#[test]
fn unused_yaml_templates_never_expand_or_leak_into_local_profiles() {
    let input = r#"
rule-providers: &remote {url: https://never-request.example/secret}
proxy-groups: [{name: GROUP, use: *remote}]
proxies:
  - {name: Imported, type: trojan, server: edge.example, port: 443, password: synthetic}
"#;
    let batch = catalog::read_bytes(input.as_bytes()).unwrap();
    assert_eq!(batch.profiles.len(), 1);
    assert!(!batch.profiles[0].uri.contains("never-request"));
    let disabled = input.replace("type: trojan", "type: unknown");
    let archive = catalog::read_bytes(disabled.as_bytes()).unwrap();
    assert_eq!(archive.unavailable.len(), 1);
    assert!(!archive.unavailable[0].input.contains("never-request"));
    assert!(subscription::import_bytes(b"defaults: &x [1,2]\nproxies: *x").is_err());
    let oversized = format!("proxies: []\nrules: [{}]", "1,".repeat(66_000));
    assert!(catalog::read_bytes(oversized.as_bytes()).is_err());
}
