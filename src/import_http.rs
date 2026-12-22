use super::{MAX_IMPORT, Profile, Result, Url};
use crate::trust::SourceCa;
use std::{io::Read, time::Duration};

pub fn fetch_subscription(input: &str) -> Result<Vec<Profile>> {
    crate::subscription::import_bytes(&download_subscription(input)?)
}

/// Download without applying provider configuration. Callers keep the body in memory.
pub fn download_subscription(input: &str) -> Result<Vec<u8>> {
    Ok(download_document(input)?.body)
}
pub struct Download {
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

fn download_error(error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(status, _) => match status {
            401 | 403 => format!(
                "HTTP {status}: доступ к подписке запрещён. Проверьте ссылку и срок действия."
            ),
            404 | 410 => format!(
                "HTTP {status}: подписка не найдена или отозвана. Проверьте ссылку у провайдера."
            ),
            429 => "HTTP 429: провайдер ограничил частоту обновлений. Повторите позже.".into(),
            500..=599 => {
                format!("HTTP {status}: сервис подписок временно недоступен. Повторите позже.")
            }
            _ => format!("Сервис подписок вернул HTTP {status}. Обновление не применено."),
        },
        ureq::Error::Transport(transport) => {
            let mut cause = std::error::Error::source(&transport);
            while let Some(error) = cause {
                if error.downcast_ref::<std::io::Error>().is_some_and(|io| {
                    matches!(
                        io.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    )
                }) {
                    return "Время загрузки подписки истекло. Проверьте сеть и повторите позже."
                        .into();
                }
                if let Some(message) = error
                    .downcast_ref::<std::io::Error>()
                    .and_then(crate::trust::certificate_error)
                {
                    return message.into();
                }
                cause = error.source();
            }
            match transport.kind() {
                ureq::ErrorKind::Dns => "Не удалось разрешить DNS-имя сервиса подписок. Проверьте сеть и DNS.".into(),
                // ureq also uses ConnectionFailed for TLS handshake/certificate errors.
                ureq::ErrorKind::ConnectionFailed => "Не удалось установить HTTPS-соединение с сервисом подписок. Проверьте сеть и TLS-сертификат провайдера.".into(),
                ureq::ErrorKind::BadStatus | ureq::ErrorKind::BadHeader => "Сервис подписок вернул некорректный HTTP-ответ.".into(),
                _ => "Не удалось загрузить подписку. Проверьте адрес, TLS и сеть.".into(),
            }
        }
    }
}

pub fn download_document(input: &str) -> Result<Download> {
    download_document_with_ca(input, None)
}

pub fn download_document_with_ca(input: &str, ca: Option<&SourceCa>) -> Result<Download> {
    let mut url = Url::parse(input.trim()).map_err(|_| "Некорректный URL подписки.")?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return Err("Подписка должна быть HTTPS-ссылкой без HTTP Basic Auth.".into());
    }
    // Only HTTPS redirects, no cookies, Referer or URL in errors.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let mut redirects = 0;
    let response = loop {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or("Время загрузки подписки истекло.")?;
        // ureq's default connect timeout is independent of the request deadline.
        // Each redirect must share the remaining budget, including TCP connect.
        let mut builder = ureq::AgentBuilder::new()
            .resolver(move |netloc: &str| crate::resolver::resolve(netloc, deadline, None))
            .timeout_connect(remaining)
            .timeout(remaining)
            .redirects(0);
        if let Some(ca) = ca
            && let Some(config) = ca.for_request(&url, redirects)?
        {
            builder = builder.tls_config(config);
        }
        let response = builder
            .build()
            .get(url.as_str())
            .timeout(remaining)
            .set("User-Agent", concat!("Eivro/", env!("CARGO_PKG_VERSION")))
            .set("Accept-Encoding", "gzip, identity")
            .call()
            .map_err(download_error)?;
        if [301, 302, 303, 307, 308].contains(&response.status()) {
            if redirects >= 3 {
                return Err("Слишком много перенаправлений подписки.".into());
            }
            url = url
                .join(
                    response
                        .header("Location")
                        .ok_or("В перенаправлении нет адреса.")?,
                )
                .map_err(|_| "Неверный адрес перенаправления.")?;
            if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
                return Err("Небезопасное перенаправление подписки.".into());
            }
            redirects += 1;
            continue;
        }
        if response.status() != 200 {
            return Err("Сервер подписки вернул неожиданный HTTP-статус.".into());
        }
        break response;
    };
    if response.header("Content-Type").is_some_and(|value| {
        let kind = value.split(';').next().unwrap_or("").trim();
        kind.eq_ignore_ascii_case("text/html") || kind.eq_ignore_ascii_case("application/xhtml+xml")
    }) {
        return Err("Сервис вернул страницу сайта. Проверьте ссылку и доступ к подписке.".into());
    }
    let encoding = response
        .header("Content-Encoding")
        .unwrap_or("identity")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        encoding.as_str(),
        "identity" | "gzip" | "x-gzip" | "deflate"
    ) {
        return Err("Неизвестный формат сжатия ответа подписки.".into());
    }
    let headers = [
        "profile-title",
        "profile-update-interval",
        "announce",
        "support-url",
        "profile-web-page-url",
        "subscription-userinfo",
    ]
    .iter()
    .filter_map(|key| {
        response
            .header(key)
            .map(|v| (key.to_string(), v.to_owned()))
    })
    .collect();
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take((MAX_IMPORT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "Ошибка чтения подписки.")?;
    if bytes.len() > MAX_IMPORT {
        return Err("Подписка больше 2 МиБ.".into());
    }
    let decoded = match encoding.as_str() {
        "gzip" | "x-gzip" => unpack(flate2::read::MultiGzDecoder::new(bytes.as_slice()))?,
        "deflate" => unpack(flate2::read::ZlibDecoder::new(bytes.as_slice()))?,
        _ => bytes,
    };
    Ok(Download {
        body: decoded,
        headers,
    })
}

fn unpack(reader: impl Read) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take(MAX_IMPORT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "Повреждён сжатый ответ сервиса подписок.")?;
    if data.len() > MAX_IMPORT {
        return Err("Распакованная подписка больше 2 МиБ.".into());
    }
    Ok(data)
}

#[cfg(test)]
mod subscription_download_tests {
    use super::download_error;

    #[test]
    fn http_errors_report_status_and_never_echo_response_text() {
        for status in [400, 401, 403, 404, 410, 429, 500, 502, 503] {
            let response = ureq::Response::new(
                status,
                "private-reason",
                "https://provider.example/sub/private-token secret-response-body",
            )
            .unwrap();
            let error = download_error(ureq::Error::Status(status, response));
            assert!(error.contains(&status.to_string()));
            for secret in [
                "private-reason",
                "private-token",
                "secret-response-body",
                "provider.example",
            ] {
                assert!(!error.contains(secret));
            }
        }
    }

    #[test]
    fn transport_timeouts_are_distinct_and_do_not_echo_error_details() {
        let error: ureq::Error = std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "https://provider.example/sub/private-token",
        )
        .into();
        let message = download_error(error);
        assert!(message.contains("Время загрузки"));
        assert!(!message.contains("private-token"));
        let error: ureq::Error = std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "private-connection-error",
        )
        .into();
        let message = download_error(error);
        assert!(!message.contains("private-connection-error"));
        assert!(message.contains("TLS"));
    }
}
