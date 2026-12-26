//! Data-only SOCKS5 / HTTP CONNECT endpoints. HTTP subscription downloads
//! remain forbidden. Both formats need a separate user decision before dialing.
use super::{EngineKind, Parsed, Profile, Result, Url, clean_name, decode, from_base64, json};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

pub fn plain_proxy(uri: &str) -> bool {
    uri.split_once("://").is_some_and(|(scheme, _)| {
        ["socks", "socks5", "http", "http-proxy"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
    })
}

pub(super) fn parse(uri: &str) -> Result<Parsed> {
    let (scheme, tail) = uri.split_once("://").ok_or("Неверная ссылка прокси.")?;
    let socks = scheme.starts_with("socks");
    // Parse HTTP as a non-special URL so explicit :80 survives normalization.
    let scheme_name = if socks { "socks5" } else { "http-proxy" };
    let url =
        Url::parse(&format!("{scheme_name}://{tail}")).map_err(|_| "Проверьте ссылку прокси.")?;
    if !matches!(url.path(), "" | "/") || url.query().is_some() {
        return Err("Прокси не поддерживает путь или параметры ссылки.".into());
    }
    let raw = url.host_str().ok_or("Нет адреса прокси.")?;
    let host = match url::Host::parse(raw).map_err(|_| "Неверный адрес прокси.")?
    {
        url::Host::Ipv6(ip) => ip.to_string(),
        h => h.to_string(),
    };
    let port = url
        .port()
        .filter(|p| *p > 0)
        .ok_or("Укажите порт прокси от 1 до 65535.")?;
    if host.is_empty() || host.len() > 253 {
        return Err("Проверьте адрес прокси.".into());
    }
    let mut out = json!({"type":if socks {"socks"}else{"http"},"tag":"proxy","server":host,"server_port":port});
    if socks {
        out["version"] = json!("5");
    }
    if tail
        .split(['/', '?', '#'])
        .next()
        .is_some_and(|a| a.contains('@'))
    {
        let user = decode(url.username())?;
        let (user, pass) = if let Some(password) = url.password() {
            (user, decode(password)?)
        } else if socks {
            let pair = from_base64(&user)?;
            let (user, pass) = pair
                .split_once(':')
                .ok_or("Проверьте логин и пароль SOCKS5.")?;
            (user.to_owned(), pass.to_owned())
        } else {
            return Err("Нужны логин и пароль HTTP-прокси.".into());
        };
        if (!socks && user.contains(':'))
            || [&user, &pass]
                .iter()
                .any(|s| s.is_empty() || s.len() > 255 || s.chars().any(char::is_control))
        {
            return Err("Проверьте логин и пароль прокси.".into());
        }
        out["username"] = json!(user);
        out["password"] = json!(pass);
    } else if scheme == "http" {
        return Err("Для загрузки подписки требуется HTTPS. Для прокси без пароля используйте http-proxy://адрес:порт.".into());
    }
    let name = clean_name(&decode(url.fragment().unwrap_or(""))?);
    Ok(Parsed {
        name: if name.trim().is_empty() {
            host.clone()
        } else {
            name
        },
        host,
        protocol: if socks { "socks5" } else { "http" }.into(),
        outbound: out,
        engine: EngineKind::SingBox,
        separate_connections: false,
    })
}

// Convert structured imports into one unambiguous representation. Credentials
// must never be embedded as raw authority delimiters.
pub(crate) fn profile(
    socks: bool,
    host: &str,
    port: u64,
    user: &str,
    pass: &str,
    name: &str,
) -> Result<Profile> {
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "/?#@%\\".contains(c))
        || !(1..=65535).contains(&port)
    {
        return Err("Неверный адрес или порт прокси.".into());
    }
    let mut url = Url::parse(if socks {
        "socks5://example.invalid"
    } else {
        "http-proxy://example.invalid"
    })
    .unwrap();
    let bracketed;
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        bracketed = format!("[{host}]");
        &bracketed
    } else {
        host
    };
    url.set_host(Some(host))
        .map_err(|_| "Неверный адрес прокси.")?;
    url.set_port(Some(port as u16))
        .map_err(|_| "Неверный порт прокси.")?;
    if !user.is_empty() || !pass.is_empty() {
        if user.is_empty() || pass.is_empty() {
            return Err("Нужны и логин, и пароль прокси.".into());
        }
        url.set_username(&utf8_percent_encode(user, NON_ALPHANUMERIC).to_string())
            .map_err(|_| "Проверьте логин.")?;
        url.set_password(Some(
            &utf8_percent_encode(pass, NON_ALPHANUMERIC).to_string(),
        ))
        .map_err(|_| "Проверьте пароль.")?;
    }
    url.set_fragment(Some(&clean_name(name)));
    let uri = url.to_string();
    Ok(Profile {
        name: parse(&uri)?.name,
        uri,
    })
}
