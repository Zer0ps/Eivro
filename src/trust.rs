//! Optional, user-approved trust for one exact subscription URL.
//! The provider never supplies these bytes or controls the set of trust anchors.
use crate::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest::{SHA256, digest};
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::Arc;
use url::Url;
use x509_parser::prelude::*;

pub const MAX_CERTIFICATE: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceCa {
    source_hash: String,
    certificate: String,
}

pub struct CertificateInfo {
    pub subject: String,
    pub expires: String,
    pub fingerprint: String,
}

fn sha256(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

fn parse_der(bytes: &[u8]) -> Result<X509Certificate<'_>> {
    let (tail, cert) =
        parse_x509_certificate(bytes).map_err(|_| "Нужен сертификат X.509 в PEM или DER.")?;
    if !tail.is_empty()
        || !cert
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|c| c.value.ca)
        || cert
            .key_usage()
            .map_err(|_| "Неверные назначения ключа.")?
            .is_some_and(|usage| !usage.value.key_cert_sign())
    {
        return Err("Нужен один сертификат удостоверяющего центра с правом подписи.".into());
    }
    Ok(cert)
}

impl SourceCa {
    pub fn from_file(source: &str, path: &std::path::Path) -> Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options
            .open(path)
            .map_err(|_| "Не удалось открыть сертификат.")?;
        let info = file
            .metadata()
            .map_err(|_| "Не удалось проверить файл сертификата.")?;
        if !info.is_file() || info.len() > MAX_CERTIFICATE as u64 {
            return Err("Нужен обычный файл сертификата до 64 КиБ.".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_CERTIFICATE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "Не удалось прочитать сертификат.")?;
        Self::from_bytes(source, &bytes)
    }

    pub fn from_bytes(source: &str, bytes: &[u8]) -> Result<Self> {
        let url = crate::catalog::source_url(source)?;
        if bytes.is_empty() || bytes.len() > MAX_CERTIFICATE {
            return Err("Нужен один сертификат до 64 КиБ.".into());
        }
        let der = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
            let text = std::str::from_utf8(bytes).map_err(|_| "Некорректный PEM.")?;
            let body = text
                .trim()
                .strip_prefix("-----BEGIN CERTIFICATE-----")
                .and_then(|v| v.strip_suffix("-----END CERTIFICATE-----"))
                .ok_or("Выберите один публичный сертификат CA без приватного ключа.")?;
            STANDARD
                .decode(body.split_ascii_whitespace().collect::<String>())
                .map_err(|_| "Нужен один PEM-сертификат без дополнительных данных.")?
        } else {
            bytes.to_vec()
        };
        let ca = Self {
            source_hash: sha256(url.as_bytes()),
            certificate: STANDARD.encode(der),
        };
        ca.client_config()?;
        Ok(ca)
    }

    pub fn matches(&self, source: &str) -> bool {
        crate::catalog::source_url(source)
            .is_ok_and(|url| self.source_hash == sha256(url.as_bytes()))
    }

    fn der(&self) -> Result<Vec<u8>> {
        if self.certificate.len() > MAX_CERTIFICATE * 2 {
            return Err("Слишком большой сертификат.".into());
        }
        STANDARD
            .decode(&self.certificate)
            .map_err(|_| "Повреждён сертификат CA.".into())
    }

    pub fn info(&self) -> Result<CertificateInfo> {
        let der = self.der()?;
        let cert = parse_der(&der)?;
        Ok(CertificateInfo {
            subject: cert
                .subject()
                .to_string()
                .chars()
                .filter(|c| !c.is_control())
                .take(180)
                .collect(),
            expires: u64::try_from(cert.validity().not_after.timestamp())
                .map(crate::catalog::date)
                .unwrap_or_else(|_| "—".into()),
            fingerprint: sha256(&der),
        })
    }

    fn client_config(&self) -> Result<Arc<ClientConfig>> {
        let der = self.der()?;
        let cert = parse_der(&der)?;
        if !cert.validity().is_valid() {
            return Err("Срок действия дополнительного CA истёк или ещё не начался.".into());
        }
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| "Сертификат CA не поддерживается.")?;
        let config =
            ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
                .with_safe_default_protocol_versions()
                .map_err(|_| "Не удалось настроить TLS.")?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Arc::new(config))
    }

    pub(crate) fn for_request(
        &self,
        url: &Url,
        redirects: u8,
    ) -> Result<Option<Arc<ClientConfig>>> {
        if redirects > 0 {
            return Ok(None);
        }
        if !self.matches(url.as_str()) {
            return Err("Дополнительный CA привязан к другой подписке.".into());
        }
        self.client_config().map(Some)
    }
}

pub(crate) fn certificate_error(error: &std::io::Error) -> Option<&'static str> {
    use rustls::CertificateError::*;
    let rustls::Error::InvalidCertificate(reason) =
        error.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    Some(match reason {
        UnknownIssuer => {
            "Неизвестный удостоверяющий центр. В корпоративной сети проверьте CA у администратора."
        }
        NotValidForName | NotValidForNameContext { .. } => {
            "Имя сервера не совпадает с сертификатом. Проверьте адрес подписки."
        }
        Expired | ExpiredContext { .. } => {
            "Срок сертификата истёк. Проверьте время на устройстве и сообщите провайдеру."
        }
        NotValidYet | NotValidYetContext { .. } => {
            "Сертификат ещё не действует. Проверьте дату и время."
        }
        Revoked => "Сертификат отозван. Обратитесь к провайдеру.",
        _ => "Сертификат подписки не прошёл проверку TLS.",
    })
}
