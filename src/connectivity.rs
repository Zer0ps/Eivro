//! A user-triggered connection check, never a timer or background ping.
use crate::Result;
use std::{error::Error, io, time::Duration};

// Only exit codes cross the worker boundary. TLS, proxy and HTTP errors can
// contain private URLs, headers and server-supplied text. Never forward them.
const ADDRESS_ONLY: i32 = 3;
const TIMEOUT: i32 = 10;
const CLOSED: i32 = 11;
const REFUSED: i32 = 12;
const CERTIFICATE: i32 = 13;
const TLS: i32 = 14;
const PROXY: i32 = 15;
const HTTP: i32 = 16;
const NO_REPLY: i32 = 17;

fn classify(error: ureq::Error) -> i32 {
    if let Some(io) = error.source().and_then(|e| e.downcast_ref::<io::Error>()) {
        if let Some(tls) = io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
            return match tls {
                rustls::Error::InvalidCertificate(_) => CERTIFICATE,
                _ => TLS,
            };
        }
        match io.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => return TIMEOUT,
            io::ErrorKind::ConnectionRefused => return REFUSED,
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => return CLOSED,
            _ => {}
        }
    }
    match error.kind() {
        ureq::ErrorKind::ProxyConnect
        | ureq::ErrorKind::ProxyUnauthorized
        | ureq::ErrorKind::InvalidProxyUrl => PROXY,
        ureq::ErrorKind::HTTP | ureq::ErrorKind::BadStatus | ureq::ErrorKind::BadHeader => HTTP,
        _ => NO_REPLY,
    }
}

fn describe(code: i32) -> &'static str {
    match code {
        TIMEOUT => "истекло время ожидания",
        CLOSED => "соединение закрылось до получения ответа",
        REFUSED => "соединение отклонено",
        CERTIFICATE => "сертификат проверочного сайта не прошёл проверку",
        TLS => "не удалось согласовать TLS с проверочным сайтом",
        PROXY => "локальный прокси не открыл соединение",
        HTTP => "неожиданный ответ HTTP",
        _ => "нет ответа",
    }
}

fn request(port: u16, url: &str) -> std::result::Result<(), i32> {
    let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}")).map_err(|_| PROXY)?;
    let response = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .redirects(0)
        .build()
        .get(url)
        .set("User-Agent", "Eivro connectivity check")
        .call()
        .map_err(classify)?;
    if ![200, 204].contains(&response.status()) {
        return Err(HTTP);
    }
    Ok(())
}

pub fn check_url(port: u16, url: &str) -> Result<()> {
    request(port, url).map_err(|code| format!("Проверка соединения: {}.", describe(code)))
}

/// A numeric HTTPS probe still uses the dedicated proxy inbound. It never
/// permits plaintext or bypasses the selected server, even with DIRECT rules.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reachability {
    Verified,
    AddressOnly,
}

pub fn worker_status(port: u16) -> i32 {
    if port < 1024 {
        return 1;
    }
    probe_with(|url| request(port, url))
}

pub(crate) fn from_exit(status: std::process::ExitStatus) -> Result<Reachability> {
    from_code(status.code().unwrap_or(1))
}

fn from_code(code: i32) -> Result<Reachability> {
    match code {
        0 => Ok(Reachability::Verified),
        ADDRESS_ONLY => Ok(Reachability::AddressOnly),
        TIMEOUT..=NO_REPLY => Err(format!(
            "Нет HTTPS-соединения. Последняя проверка по IP: {}.",
            describe(code)
        )),
        _ => Err("Не удалось завершить проверку соединения.".into()),
    }
}

fn probe_with(mut probe: impl FnMut(&str) -> std::result::Result<(), i32>) -> i32 {
    if probe("https://example.com/").is_ok()
        || probe("https://www.gstatic.com/generate_204").is_ok()
    {
        return 0;
    }
    // Report only the final observation; it cannot tell us why the remote
    // VPN endpoint failed or whether the earlier DNS lookups succeeded.
    match probe("https://1.1.1.1/cdn-cgi/trace") {
        Ok(()) => ADDRESS_ONLY,
        Err(code) => code,
    }
}

pub fn check(port: u16) -> Result<()> {
    from_code(worker_status(port)).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_requires_verified_https_and_stops_after_first_success() {
        let mut calls = Vec::new();
        let success = probe_with(|url| {
            calls.push(url.to_owned());
            Ok(())
        });
        assert_eq!(from_code(success), Ok(Reachability::Verified));
        assert_eq!(calls.len(), 1);
        let numeric = probe_with(|url| {
            if url.starts_with("https://1.1.1.1/") {
                Ok(())
            } else {
                Err(CLOSED)
            }
        });
        assert_eq!(from_code(numeric), Ok(Reachability::AddressOnly));
        let mut failures = [HTTP, NO_REPLY, TIMEOUT].into_iter();
        let status = probe_with(|_| Err(failures.next().unwrap()));
        assert_eq!(status, TIMEOUT);
        assert!(from_code(status).unwrap_err().contains("истекло время"));
        for code in 0..=255 {
            assert_eq!(from_code(code).is_ok(), matches!(code, 0 | ADDRESS_ONLY));
        }
    }

    #[test]
    fn diagnostics_only_export_known_failure_classes() {
        for (kind, code) in [
            (io::ErrorKind::TimedOut, TIMEOUT),
            (io::ErrorKind::ConnectionReset, CLOSED),
            (io::ErrorKind::ConnectionRefused, REFUSED),
            (io::ErrorKind::UnexpectedEof, CLOSED),
        ] {
            let error = io::Error::new(kind, "private.example/secret");
            let actual = classify(error.into());
            assert_eq!(actual, code);
            let detail = from_code(actual).unwrap_err();
            assert!(!detail.contains("secret") && !detail.contains("private"));
        }
        let cert = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let error = io::Error::new(io::ErrorKind::InvalidData, cert);
        assert_eq!(classify(error.into()), CERTIFICATE);
    }
}
