#![cfg(unix)]
use eivro::{import::download_document_with_ca, trust::SourceCa};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

struct Fixture {
    server: Child,
    dir: PathBuf,
    url: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn server() -> Fixture {
    let dir = std::env::temp_dir().join(format!(
        "eivro-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let mut server = Command::new("python3")
        .current_dir(&dir)
        .args(["-c", include_str!("fixtures/subscription_https.py")])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port: u16 = port.trim().parse().unwrap();
    Fixture {
        server,
        dir,
        url: format!("https://127.0.0.1:{port}"),
    }
}

#[test]
fn additional_ca_is_exact_and_never_used_for_the_redirect() {
    let site = server();
    let endpoint = format!("{}/subscription", site.url);
    let anchor = site.dir.join("ca.crt");
    let ca = SourceCa::from_file(&endpoint, &anchor).unwrap();
    let info = ca.info().unwrap();
    assert!(info.subject.contains("Eivro Test CA"));
    assert_eq!(info.fingerprint.len(), 64);
    let denied = download_document_with_ca(&endpoint, None).err().unwrap();
    assert!(
        denied.contains("Неизвестный удостоверяющий центр"),
        "{denied}"
    );
    let result = download_document_with_ca(&endpoint, Some(&ca)).unwrap();
    assert_eq!(result.body, b"trojan://synthetic@edge.example:443");
    assert_eq!(result.headers[0].1, "Example");
    let deflated = format!("{}/deflate", site.url);
    let deflated_ca = SourceCa::from_file(&deflated, &anchor).unwrap();
    assert_eq!(
        download_document_with_ca(&deflated, Some(&deflated_ca))
            .unwrap()
            .body,
        result.body
    );
    for path in ["html", "downgrade", "userinfo", "truncated"] {
        let url = format!("{}/{path}", site.url);
        let scoped = SourceCa::from_file(&url, &anchor).unwrap();
        let failure = download_document_with_ca(&url, Some(&scoped))
            .err()
            .unwrap();
        assert!(!failure.contains("private-token") && !failure.contains("synthetic"));
        if matches!(path, "downgrade" | "userinfo") {
            assert!(failure.contains("перенаправление"));
        }
    }
    let redirect = format!("{}/redirect", site.url);
    assert!(!ca.matches(&redirect));
    assert!(download_document_with_ca(&redirect, Some(&ca)).is_err());
    let redirect_ca = SourceCa::from_file(&redirect, &anchor).unwrap();
    let failure = download_document_with_ca(&redirect, Some(&redirect_ca))
        .err()
        .unwrap();
    assert!(
        failure.contains("Неизвестный удостоверяющий центр"),
        "{failure}"
    );
    let bad_name = endpoint.replace("127.0.0.1", "localhost");
    let wrong = SourceCa::from_file(&bad_name, &anchor).unwrap();
    let failure = download_document_with_ca(&bad_name, Some(&wrong))
        .err()
        .unwrap();
    assert!(failure.contains("Имя сервера"), "{failure}");
    for file in ["leaf.crt", "leaf.key", "ca.key"] {
        assert!(SourceCa::from_file(&endpoint, &site.dir.join(file)).is_err());
    }
    let pem = std::fs::read(&anchor).unwrap();
    assert!(SourceCa::from_bytes(&endpoint, &pem.repeat(2)).is_err());
    let over = format!("{}/oversize", site.url);
    let over_ca = SourceCa::from_file(&over, &anchor).unwrap();
    assert!(
        download_document_with_ca(&over, Some(&over_ca))
            .err()
            .unwrap()
            .contains("2 МиБ")
    );
}
