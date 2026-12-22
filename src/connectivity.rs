//! A user-triggered connection check, never a timer or background ping.
use crate::Result;
use std::time::Duration;

pub fn check_url(port: u16, url: &str) -> Result<()> {
    let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))
        .map_err(|_| "Неверный порт проверки.")?;
    let response = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(Duration::from_secs(5))
        .redirects(0)
        .build()
        .get(url)
        .set("User-Agent", "Eivro connectivity check")
        .call()
        .map_err(|_| "Нет ответа через выбранный сервер.")?;
    if ![200, 204].contains(&response.status()) {
        return Err("Неожиданный ответ проверки соединения.".into());
    }
    Ok(())
}

/// A numeric HTTPS probe still uses the dedicated proxy inbound. It never
/// permits plaintext or bypasses the selected server, even with DIRECT rules.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reachability {
    Verified,
    AddressOnly,
}

const ADDRESS_ONLY: i32 = 3;

pub fn worker_status(port: u16) -> i32 {
    if port < 1024 {
        return 1;
    }
    match probe_with(|url| check_url(port, url).is_ok()) {
        Some(Reachability::Verified) => 0,
        Some(Reachability::AddressOnly) => ADDRESS_ONLY,
        None => 1,
    }
}

pub(crate) fn from_exit(status: std::process::ExitStatus) -> Result<Reachability> {
    match status.code() {
        Some(0) => Ok(Reachability::Verified),
        Some(ADDRESS_ONLY) => Ok(Reachability::AddressOnly),
        _ => Err("Нет HTTPS-соединения через выбранный сервер. Проверьте сеть или выберите другой сервер.".into()),
    }
}

fn probe_with(mut available: impl FnMut(&str) -> bool) -> Option<Reachability> {
    if available("https://example.com/") || available("https://www.gstatic.com/generate_204") {
        Some(Reachability::Verified)
    } else if available("https://1.1.1.1/cdn-cgi/trace") {
        Some(Reachability::AddressOnly)
    } else {
        None
    }
}

pub fn check(port: u16) -> Result<()> {
    (worker_status(port) != 1)
        .then_some(())
        .ok_or_else(|| "Сервер не прошёл проверку HTTPS.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_requires_verified_https_and_stops_after_first_success() {
        let mut calls = Vec::new();
        let success = probe_with(|url| {
            calls.push(url.to_owned());
            true
        });
        assert_eq!(success, Some(Reachability::Verified));
        assert_eq!(calls.len(), 1);
        assert_eq!(
            probe_with(|url| url.starts_with("https://1.1.1.1/")),
            Some(Reachability::AddressOnly)
        );
        assert_eq!(probe_with(|_| false), None);
    }
}
