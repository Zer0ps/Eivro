//! Data-only subscription import. Provider DNS, routing, logging, paths and commands
//! are never passed to the core; supported endpoints are normalized to share links.
mod clash;

use crate::{
    MAX_IMPORT, Result,
    import::{Profile, parse_uri},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    io::{Cursor, Read},
    path::Path,
};
use url::Url;

const MAX_FILES: usize = 32;
const MAX_DEPTH: usize = 3;
const MAX_BASE64_LAYERS: usize = 2;

/// Opaque endpoint data is never passed to either core, including on settings load.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unavailable {
    pub name: String,
    pub input: String,
    pub reason: UnavailableReason,
}
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    MissingCore,
    Format,
    Core,
    UnsafeTls,
    UnsupportedProtocol,
    UnsupportedParameter,
    Credentials,
}
impl UnavailableReason {
    pub fn description(self) -> &'static str {
        match self {
            Self::Format => "Формат или параметры пока не поддерживаются",
            Self::Core => "Конфигурация не прошла проверку ядром",
            Self::MissingCore => "Для профиля требуется доступное ядро из пакета Eivro",
            Self::UnsafeTls => "Нужен профиль с проверкой TLS. Запросите его у провайдера",
            Self::UnsupportedProtocol => "Протокол пока не поддерживается. Выберите другой профиль",
            Self::UnsupportedParameter => {
                "Неизвестный параметр подключения. Проверьте формат у провайдера"
            }
            Self::Credentials => "Проверьте ключ, UUID и параметры доступа",
        }
    }
}
impl Unavailable {
    /// Recreate the local validator's explanation only on demand. Never show
    /// the original entry, arbitrary parameter names or stderr from a core.
    pub fn detail(&self) -> String {
        if matches!(
            self.reason,
            UnavailableReason::Core | UnavailableReason::MissingCore
        ) {
            return self.reason.description().into();
        }
        if profile_link(&self.input) {
            if let Err(message) = parse_uri(&self.input) {
                return message;
            }
        } else if self.input.starts_with('{')
            && let Ok(v) = serde_json::from_str::<Value>(&self.input)
            && v.get("protocol").is_some()
            && let Err(message) = xray(&v)
        {
            return message;
        }
        self.reason.description().into()
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    pub profiles: Vec<Profile>,
    pub unavailable: Vec<Unavailable>,
    pub metadata: crate::catalog::Metadata,
}
#[derive(Default)]
struct Budget {
    files: usize,
    entries: usize,
    tolerant: bool,
    recognized: bool,
    unavailable: Vec<Unavailable>,
    expanded: usize,
    metadata: crate::catalog::Metadata,
}

pub fn import_bytes(data: &[u8]) -> Result<Vec<Profile>> {
    Ok(import_document(data)?.0)
}
pub fn import_document(data: &[u8]) -> Result<(Vec<Profile>, crate::catalog::Metadata)> {
    let batch = decode_document(data, false)?;
    Ok((batch.profiles, batch.metadata))
}

pub(crate) fn decode_document(data: &[u8], tolerant: bool) -> Result<Batch> {
    if data.len() > MAX_IMPORT {
        return Err("Подписка больше 2 МиБ.".into());
    }
    let mut budget = Budget {
        tolerant,
        ..Budget::default()
    };
    let mut profiles = parse(data, 0, &mut budget)?;
    let mut seen = std::collections::HashSet::new();
    profiles.retain(|p| seen.insert(p.uri.clone()));
    if profiles.is_empty() && (budget.unavailable.is_empty() || !budget.recognized) {
        return Err("В подписке не найдено поддерживаемых серверов.".into());
    }
    if profiles.len() > 256 {
        return Err("В подписке больше 256 серверов.".into());
    }
    let mut seen = std::collections::HashSet::new();
    budget.unavailable.retain(|p| seen.insert(p.input.clone()));
    Ok(Batch {
        profiles,
        unavailable: budget.unavailable,
        metadata: budget.metadata,
    })
}

impl Budget {
    fn entry(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > 256 {
            return Err("Максимум 256 записей в подписке.".into());
        }
        Ok(())
    }
    fn preserve(&mut self, input: String, name: &str, error: String) -> Result<()> {
        if !self.tolerant {
            return Err(error);
        }
        if input.len() > 65536 {
            return Err("Слишком большая запись подписки.".into());
        }
        let name = clean(name);
        let reason = if error.contains("TLS")
            && (error.contains("провер") || error.contains("Провер"))
        {
            UnavailableReason::UnsafeTls
        } else if error.contains("UUID") || error.contains("ключ") || error.contains("парол")
        {
            UnavailableReason::Credentials
        } else if error.contains("протокол") || error.contains("Нужна ссылка VLESS")
        {
            UnavailableReason::UnsupportedProtocol
        } else if error.contains("параметр") || error.contains("транспорт") {
            UnavailableReason::UnsupportedParameter
        } else {
            UnavailableReason::Format
        };
        self.unavailable.push(Unavailable {
            name: if name.trim().is_empty() {
                format!("Запись {}", self.entries)
            } else {
                name
            },
            input,
            reason,
        });
        Ok(())
    }
}

// Recognize other common configuration documents as private, inert data.
// Never follow their URLs, file references, or scripts.
fn other_configuration(text: &str) -> bool {
    if text.starts_with("[Interface]") || text.starts_with("[Peer]") {
        return text.lines().any(|l| l.trim() == "[Interface]")
            && text.lines().any(|l| l.trim() == "[Peer]");
    }
    if text.starts_with(['{', '[']) {
        return false;
    }
    (text.lines().any(|l| l.trim() == "client")
        && text.lines().any(|l| l.trim_start().starts_with("remote ")))
        || text
            .lines()
            .any(|l| matches!(l.trim_end(), "proxies:" | "proxy-providers:"))
}

fn profile_link(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("http") {
        return rest
            .split(['/', '?', '#'])
            .next()
            .is_some_and(|authority| authority.contains('@'));
    }
    scheme.len() <= 32
        && !rest.is_empty()
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+.-".contains(&c))
        && !["https", "http", "file", "javascript", "data"]
            .iter()
            .any(|s| scheme.eq_ignore_ascii_case(s))
}

// Some exporters percent-encode an entire URI. Only unwrap the outer
// envelope: decoding an ordinary URI here would corrupt credentials and paths.
fn unwrapped_link(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("://")
        && text.contains('%')
        && let Ok(decoded) = percent_encoding::percent_decode_str(text).decode_utf8()
        && !decoded.contains(['\n', '\r', '\0'])
        && profile_link(&decoded)
    {
        return decoded;
    }
    std::borrow::Cow::Borrowed(text)
}

fn links(text: &str, budget: &mut Budget) -> Result<Vec<Profile>> {
    let mut profiles = Vec::new();
    for (i, line) in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .enumerate()
    {
        budget.entry()?;
        let decoded = unwrapped_link(line);
        let line = decoded.as_ref();
        budget.recognized |= profile_link(line);
        match parse_uri(line) {
            Ok(parsed) => profiles.push(Profile {
                name: parsed.name,
                uri: line.to_owned(),
            }),
            Err(e) => {
                let error = format!("Строка {}: {e}", i + 1);
                if !budget.tolerant {
                    return Err(error);
                }
                let label = line.split_once('#').map_or("", |(_, fragment)| fragment);
                let name = percent_encoding::percent_decode_str(label).decode_utf8_lossy();
                budget.preserve(line.to_owned(), &name, error)?;
            }
        }
    }
    Ok(profiles)
}

fn read_limited(reader: impl Read, budget: &mut Budget) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let remaining = MAX_IMPORT.saturating_sub(budget.expanded);
    reader
        .take(remaining as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| "Архив повреждён или использует неподдерживаемое сжатие.")?;
    if data.len() > remaining {
        return Err("Распакованная подписка больше 2 МиБ.".into());
    }
    budget.expanded += data.len();
    Ok(data)
}

fn decode_text(data: &[u8]) -> Result<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    let little = data.starts_with(b"\xff\xfe");
    if little || data.starts_with(b"\xfe\xff") {
        if !data.len().is_multiple_of(2) {
            return Err("Повреждённая кодировка UTF-16.".into());
        }
        let words = data[2..].as_chunks::<2>().0.iter().map(|p| {
            if little {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        });
        let text = char::decode_utf16(words)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| "Повреждённая кодировка UTF-16.")?;
        return Ok(Cow::Owned(text));
    }
    std::str::from_utf8(data)
        .map(Cow::Borrowed)
        .map_err(|_| "Нужны UTF-8, UTF-16 с BOM, ZIP или gzip/tar.gz.".into())
}

fn text_payload(text: &str) -> String {
    // Bound scratch memory by bytes, even on a document full of newlines.
    let text = text.trim_start_matches('\u{feff}').trim();
    if !text.contains(['\r', '#']) {
        return text.to_owned();
    }
    let mut payload = String::with_capacity(text.len());
    for line in text.split(['\n', '\r']) {
        if !line.is_empty() && !line.trim_start().starts_with('#') {
            if !payload.is_empty() {
                payload.push('\n');
            }
            payload.push_str(line);
        }
    }
    payload
}

fn decode_payload(data: &[u8], budget: &mut Budget) -> Result<String> {
    match decode_text(data) {
        Ok(decoded) => {
            let text = decoded.trim_start_matches('\u{feff}').trim();
            if text.contains('#') {
                budget.metadata.comments(text);
            }
            Ok(text_payload(text))
        }
        Err(error) => {
            // Only recover independent URI records. Never repair UTF-16,
            // JSON, YAML or a damaged password with replacement characters.
            if !budget.tolerant
                || data.starts_with(b"\xff\xfe")
                || data.starts_with(b"\xfe\xff")
                || data.contains(&0)
            {
                return Err(error);
            }
            let mut payload = String::with_capacity(data.len());
            for line in data
                .strip_prefix(b"\xef\xbb\xbf")
                .unwrap_or(data)
                .split(|c| matches!(c, b'\n' | b'\r'))
                .map(<[u8]>::trim_ascii)
            {
                if line.is_empty() || line.starts_with(b"#") {
                    continue;
                }
                if let Ok(text) = std::str::from_utf8(line) {
                    if !profile_link(&unwrapped_link(text)) {
                        return Err(error);
                    }
                    payload.push_str(text);
                    payload.push('\n');
                } else {
                    if line.len() > 49_152 || !line.windows(3).any(|s| s == b"://") {
                        return Err(error);
                    }
                    budget.entry()?;
                    budget.preserve(STANDARD.encode(line), "", error.clone())?;
                }
            }
            if payload.is_empty() {
                return Err(error);
            }
            Ok(payload)
        }
    }
}

pub(crate) fn strict_links(text: &str) -> Result<Vec<Profile>> {
    let mut profiles = links(text, &mut Budget::default())?;
    if profiles.is_empty() {
        return Err("Не найдено серверов.".into());
    }
    let mut seen = std::collections::HashSet::new();
    profiles.retain(|p| seen.insert(p.uri.clone()));
    Ok(profiles)
}

fn recognizable_text(text: &str) -> Result<bool> {
    let mut payload = text_payload(text);
    // Probe the same bounded wrappers as parse() so malformed configurations
    // cannot be mistaken for README text.
    for layer in 0..=MAX_BASE64_LAYERS {
        let text = payload.trim();
        if text.starts_with(['{', '['])
            || clash::looks_like(text)
            || text
                .lines()
                .any(|s| profile_link(&unwrapped_link(s.trim())))
            || [
                "vless://",
                "vmess://",
                "trojan://",
                "ss://",
                "hy2://",
                "hysteria2://",
                crate::xray::PREFIX,
            ]
            .iter()
            .any(|prefix| {
                text.get(..prefix.len())
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(prefix))
            })
        {
            return Ok(true);
        }
        if text.is_empty() || text.contains("://") {
            break;
        }
        let Some(decoded) = crate::catalog::decode_base64_bytes(text) else {
            break;
        };
        if layer == MAX_BASE64_LAYERS {
            return Err("Слишком много слоёв Base64 в подписке.".into());
        }
        // Lossy conversion is only used for recognition, never for a connection.
        payload = text_payload(&String::from_utf8_lossy(&decoded));
    }
    Ok(false)
}

fn member(name: &str, data: &[u8], depth: usize, budget: &mut Budget) -> Result<Vec<Profile>> {
    budget.files += 1;
    if budget.files > MAX_FILES {
        return Err("В архиве больше 32 файлов.".into());
    }
    let lower = name.to_ascii_lowercase();
    if (budget.tolerant && lower.ends_with(".ovpn"))
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".json")
        || lower.ends_with(".conf")
        || lower.ends_with(".zip")
        || lower.ends_with(".gz")
        || lower.ends_with(".tar")
    {
        return parse(data, depth, budget);
    }
    if lower.ends_with(".txt") || Path::new(name).extension().is_none() {
        // README and licenses are not configurations. Recognizable payloads remain strict.
        if data.starts_with(b"PK\x03\x04")
            || data.starts_with(b"PK\x05\x06")
            || data.starts_with(&[0x1f, 0x8b])
            || data.len() > 262 && &data[257..262] == b"ustar"
            || data.starts_with(b"\xff\xfe")
            || data.starts_with(b"\xfe\xff")
            || recognizable_text(&String::from_utf8_lossy(data))?
        {
            return parse(data, depth, budget);
        }
    }
    Ok(Vec::new())
}

fn parse(data: &[u8], depth: usize, budget: &mut Budget) -> Result<Vec<Profile>> {
    if depth > MAX_DEPTH {
        return Err("Слишком много вложенных архивов.".into());
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        let mut zip = zip::ZipArchive::new(Cursor::new(data)).map_err(|_| "Некорректный ZIP.")?;
        if zip.len() > MAX_FILES {
            return Err("В ZIP больше 32 записей.".into());
        }
        let mut all = Vec::new();
        for i in 0..zip.len() {
            let file = zip
                .by_index(i)
                .map_err(|_| "Зашифрованные и повреждённые ZIP не поддерживаются.")?;
            if file.is_dir() {
                continue;
            }
            if file.enclosed_name().is_none()
                || file.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000)
            {
                return Err("Небезопасный путь или ссылка в ZIP.".into());
            }
            if file.size() > MAX_IMPORT as u64 {
                return Err("Файл в архиве больше 2 МиБ.".into());
            }
            let name = file.name().to_owned();
            let bytes = read_limited(file, budget)?;
            all.extend(member(&name, &bytes, depth + 1, budget)?);
        }
        return Ok(all);
    }
    if data.starts_with(&[0x1f, 0x8b]) {
        let bytes = read_limited(flate2::read::MultiGzDecoder::new(data), budget)?;
        return parse(&bytes, depth + 1, budget);
    }
    if data.len() > 262 && &data[257..262] == b"ustar" {
        let mut tar = tar::Archive::new(Cursor::new(data));
        let mut all = Vec::new();
        for entry in tar.entries().map_err(|_| "Некорректный TAR.")? {
            let entry = entry.map_err(|_| "Некорректная запись TAR.")?;
            if entry.header().entry_type().is_dir() {
                continue;
            }
            if !entry.header().entry_type().is_file() {
                return Err("В TAR допустимы только обычные файлы.".into());
            }
            let path = entry.path().map_err(|_| "Неверный путь TAR.")?.into_owned();
            if path.is_absolute()
                || path
                    .components()
                    .any(|p| matches!(p, std::path::Component::ParentDir))
            {
                return Err("Небезопасный путь TAR.".into());
            }
            let bytes = read_limited(entry, budget)?;
            all.extend(member(&path.to_string_lossy(), &bytes, depth + 1, budget)?);
        }
        return Ok(all);
    }
    let mut payload = decode_payload(data, budget)?;
    for layer in 0..=MAX_BASE64_LAYERS {
        let content = payload.trim();
        if content.is_empty() {
            return Err("Сервис вернул пустую подписку или только информацию без серверов.".into());
        }
        if content.starts_with('<') {
            return Err("Сервис вернул HTML/XML-страницу вместо подписки. Проверьте ссылку и доступ у провайдера.".into());
        }
        if !content.starts_with(['{', '['])
            && content.contains("proxies")
            && clash::looks_like(content)
        {
            return clash::parse(content, budget);
        }
        if budget.tolerant && other_configuration(content) {
            budget.entry()?;
            budget.recognized = true;
            budget.preserve(
                content.to_owned(),
                "",
                "Этот формат пока нельзя подключить.".into(),
            )?;
            return Ok(Vec::new());
        }
        if content.starts_with(['{', '[']) {
            let json: Value = match serde_json::from_str(content) {
                Ok(v) => v,
                Err(_) if budget.tolerant && depth > 0 => {
                    budget.entry()?;
                    budget.preserve(
                        content.to_owned(),
                        "",
                        "Некорректный JSON в архиве.".into(),
                    )?;
                    return Ok(Vec::new());
                }
                Err(_) => return Err("Некорректный JSON подписки.".into()),
            };
            return json_profiles(&json, 0, budget);
        }
        if (content.contains("://") || content.contains('%'))
            && content
                .lines()
                .any(|line| profile_link(&unwrapped_link(line.trim())))
        {
            return links(content, budget);
        }
        if layer == MAX_BASE64_LAYERS {
            break;
        }
        let bytes = crate::catalog::decode_base64_bytes(content)
            .ok_or("Нужны ссылки, JSON, Clash YAML, Base64 или архив.")?;
        payload = decode_payload(&bytes, budget)?;
    }
    Err("Слишком много слоёв Base64 в подписке.".into())
}

pub fn import_file(path: &Path) -> Result<Vec<Profile>> {
    Ok(import_file_document(path)?.0)
}
pub fn import_file_document(path: &Path) -> Result<(Vec<Profile>, crate::catalog::Metadata)> {
    let batch = file_batch(path, false)?;
    Ok((batch.profiles, batch.metadata))
}

pub(crate) fn file_batch(path: &Path, tolerant: bool) -> Result<Batch> {
    let f = std::fs::File::open(path).map_err(|_| "Не удалось открыть файл подписки.")?;
    if !f
        .metadata()
        .map_err(|_| "Не удалось проверить файл.")?
        .is_file()
    {
        return Err("Выберите обычный файл.".into());
    }
    let data = read_limited(f, &mut Budget::default())?;
    decode_document(&data, tolerant)
}

fn string<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}
fn number(v: &Value, key: &str) -> Option<u64> {
    v.get(key)
        .and_then(Value::as_u64)
        .or_else(|| string(v, key).parse().ok())
}
fn allowed(v: &Value, fields: &[&str]) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or("Ожидался JSON-объект параметров сервера.")?;
    if obj.keys().any(|s| !fields.contains(&s.as_str())) {
        return Err("JSON содержит неподдерживаемые параметры подключения. Требуется расширить импорт этого формата.".into());
    }
    Ok(())
}

fn json_profiles(v: &Value, depth: usize, budget: &mut Budget) -> Result<Vec<Profile>> {
    if depth > 5 {
        return Err("JSON слишком глубоко вложен.".into());
    }
    let mut out = Vec::new();
    if let Some(list) = v.as_array() {
        if list.len() > 256 {
            return Err("В JSON больше 256 записей.".into());
        }
        for item in list {
            out.extend(json_profiles(item, depth + 1, budget)?);
            if out.len() > 256 {
                return Err("Слишком много серверов.".into());
            }
        }
    } else if let Some(text) = v.as_str() {
        if let Some(decoded) = (!text.contains("://"))
            .then(|| crate::catalog::decode_base64(text))
            .flatten()
        {
            out = links(&decoded, budget)?;
        } else {
            out = links(text, budget)?;
        }
    } else if let Some(proxies) = v.get("proxies").and_then(Value::as_array) {
        return clash::profiles(proxies, None, budget);
    } else if let Some(list) = v.get("outbounds").filter(|_| v.get("type").is_none()) {
        let before = budget.unavailable.len();
        out = json_profiles(list, depth + 1, budget)?;
        if out.is_empty()
            && budget.unavailable.len() == before + 1
            && !string(v, "remarks").is_empty()
        {
            budget.unavailable[before].name = clean(string(v, "remarks"));
        }
        if out.len() == 1 && !string(v, "remarks").is_empty() {
            out[0].name = clean(string(v, "remarks"));
        }
    } else if let Some(list) = v.get("configs") {
        out = json_profiles(list, depth + 1, budget)?;
    } else {
        budget.recognized |= v.get("protocol").is_some() && v.get("settings").is_some()
            || v.get("type").is_some() && (v.get("server").is_some() || v.get("peers").is_some())
            || v.get("endpoint").is_some() && v.get("public_key").is_some();
        let entry = if v.get("protocol").is_some() {
            xray(v)
        } else if v.get("type").is_some() {
            singbox(v)
        } else {
            Err("Неизвестная схема записи JSON.".into())
        };
        match entry {
            Ok(None) => {}
            Ok(Some(profile)) => {
                budget.entry()?;
                out.push(profile);
            }
            Err(e) => {
                budget.entry()?;
                budget.preserve(v.to_string(), string(v, "tag"), e)?;
            }
        }
    }
    Ok(out)
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}
fn make_uri(
    scheme: &str,
    server: &str,
    port: u64,
    auth: &str,
    name: &str,
    q: &[(String, String)],
) -> Result<Profile> {
    if server.is_empty() || port == 0 || port > 65535 {
        return Err("В JSON отсутствует адрес или правильный порт сервера.".into());
    }
    let mut u = Url::parse(&format!("{scheme}://placeholder.invalid"))
        .map_err(|_| "Неизвестный протокол.")?;
    let bracketed;
    let server = if server.parse::<std::net::Ipv6Addr>().is_ok() {
        bracketed = format!("[{server}]");
        &bracketed
    } else {
        server
    };
    u.set_host(Some(server))
        .map_err(|_| "Неверный адрес сервера.")?;
    u.set_port(Some(port as u16))
        .map_err(|_| "Неверный порт.")?;
    let auth =
        percent_encoding::utf8_percent_encode(auth, percent_encoding::NON_ALPHANUMERIC).to_string();
    u.set_username(&auth).map_err(|_| "Некорректный ключ.")?;
    if !q.is_empty() {
        u.query_pairs_mut()
            .extend_pairs(q.iter().map(|(k, v)| (k, v)));
    }
    u.set_fragment(Some(name));
    let uri = u.to_string();
    let parsed = parse_uri(&uri)?;
    Ok(Profile {
        name: if name.is_empty() {
            parsed.name
        } else {
            clean(name)
        },
        uri,
    })
}

fn add(q: &mut Vec<(String, String)>, key: &str, value: &str) {
    if !value.is_empty() {
        q.push((key.into(), value.into()));
    }
}
fn flag(entry: &Value, key: &str, default: bool) -> Result<bool> {
    match entry.get(key) {
        None => Ok(default),
        Some(Value::Bool(v)) => Ok(*v),
        Some(Value::Number(v)) if v.as_u64().is_some_and(|n| n <= 1) => Ok(v.as_u64() == Some(1)),
        Some(Value::String(v)) if v.eq_ignore_ascii_case("true") || v == "1" => Ok(true),
        Some(Value::String(v)) if v.eq_ignore_ascii_case("false") || v == "0" => Ok(false),
        _ => Err("Неверное логическое значение в профиле.".into()),
    }
}

fn add_alpn(q: &mut Vec<(String, String)>, v: &Value) -> Result<()> {
    match v.get("alpn") {
        None => (),
        Some(Value::String(value)) => add(q, "alpn", value),
        Some(Value::Array(values)) if values.iter().all(Value::is_string) => {
            add(
                q,
                "alpn",
                &values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        _ => return Err("Некорректный ALPN.".into()),
    }
    Ok(())
}

fn credentials<'a>(v: &'a Value, user: &str, pass: &str) -> Result<(&'a str, &'a str)> {
    if [user, pass]
        .iter()
        .any(|k| v.get(*k).is_some_and(|val| !val.is_string()))
    {
        return Err("Проверьте логин и пароль прокси.".into());
    }
    Ok((string(v, user), string(v, pass)))
}

fn singbox(v: &Value) -> Result<Option<Profile>> {
    let kind = string(v, "type");
    if ["direct", "block", "dns", "selector", "urltest"].contains(&kind) {
        return Ok(None);
    }
    let mut fields = vec!["type", "tag", "server", "server_port"];
    match kind {
        "socks" | "http" => {
            fields.extend(["username", "password"]);
            if kind == "socks" {
                fields.push("version");
                if v.get("version").is_some() && number(v, "version") != Some(5) {
                    return Err("Поддерживается только SOCKS5.".into());
                }
            }
            allowed(v, &fields)?;
            let (user, pass) = credentials(v, "username", "password")?;
            return crate::import::proxy::profile(
                kind == "socks",
                string(v, "server"),
                number(v, "server_port").unwrap_or(0),
                user,
                pass,
                string(v, "tag"),
            )
            .map(Some);
        }
        "vless" => fields.extend(["uuid", "flow", "tls", "transport", "packet_encoding"]),
        "trojan" => fields.extend(["password", "tls", "transport"]),
        "shadowsocks" => fields.extend(["password", "method"]),
        "vmess" => fields.extend(["uuid", "security", "alter_id", "tls", "transport"]),
        "hysteria2" => fields.extend(["password", "tls", "obfs", "server_ports", "hop_interval"]),
        _ => return Err("Неподдерживаемый протокол в sing-box JSON.".into()),
    }
    allowed(v, &fields)?;
    if v.get("packet_encoding").is_some_and(|p| p != "xudp") {
        return Err("Неподдерживаемый режим пакетов VLESS.".into());
    }
    let server = string(v, "server");
    let name = string(v, "tag");
    let mut q = Vec::new();
    let mut port = number(v, "server_port");
    if let Some(ranges) = v.get("server_ports") {
        let list = match ranges {
            Value::String(s) => s.clone(),
            Value::Array(values) if values.len() <= 64 => values
                .iter()
                .map(|p| p.as_str())
                .collect::<Option<Vec<_>>>()
                .ok_or("Неверные порты Hysteria2.")?
                .join(","),
            _ => return Err("Неверный список портов Hysteria2.".into()),
        };
        if list.is_empty() {
            return Err("Пустой список портов Hysteria2.".into());
        }
        let list = list.replace(':', "-");
        port = port.or_else(|| list.split([',', '-']).next()?.parse().ok());
        add(&mut q, "mport", &list);
    }
    if let Some(interval) = v.get("hop_interval") {
        add(
            &mut q,
            "hopInterval",
            interval.as_str().ok_or("Неверный интервал Hysteria2.")?,
        );
    }
    let port = port.ok_or("В JSON нет порта.")?;
    if kind != "shadowsocks" {
        let tls = v.get("tls").ok_or("Для этого подключения нужен TLS.")?;
        allowed(
            tls,
            &[
                "enabled",
                "server_name",
                "insecure",
                "alpn",
                "utls",
                "reality",
            ],
        )?;
        if !flag(tls, "enabled", false)? || flag(tls, "insecure", false)? {
            return Err("В JSON TLS выключен или проверка сертификата отключена.".into());
        }
        add(&mut q, "sni", string(tls, "server_name"));
        add_alpn(&mut q, tls)?;
        if let Some(utls) = tls.get("utls") {
            allowed(utls, &["enabled", "fingerprint"])?;
            if flag(utls, "enabled", false)? {
                add(&mut q, "fp", string(utls, "fingerprint"));
            }
        }
        let reality = if let Some(reality) = tls.get("reality") {
            allowed(reality, &["enabled", "public_key", "short_id"])?;
            flag(reality, "enabled", false)?.then_some(reality)
        } else {
            None
        };
        add(
            &mut q,
            "security",
            if reality.is_some() { "reality" } else { "tls" },
        );
        if let Some(r) = reality {
            add(&mut q, "pbk", string(r, "public_key"));
            add(&mut q, "sid", string(r, "short_id"));
        }
    }
    if let Some(t) = v.get("transport") {
        allowed(t, &["type", "path", "headers", "service_name"])?;
        add(&mut q, "type", string(t, "type"));
        add(&mut q, "path", string(t, "path"));
        add(&mut q, "serviceName", string(t, "service_name"));
        if let Some(h) = t.get("headers") {
            allowed(h, &["Host"])?;
            add(&mut q, "host", string(h, "Host"));
        }
    }
    add(&mut q, "flow", string(v, "flow"));
    if let Some(obfs) = v.get("obfs") {
        allowed(obfs, &["type", "password"])?;
        add(&mut q, "obfs", string(obfs, "type"));
        add(&mut q, "obfs-password", string(obfs, "password"));
    }
    if kind == "vmess" {
        let val = |key: &str| {
            q.iter()
                .find(|(k, _)| k == key)
                .map_or("", |(_, v)| v.as_str())
        };
        if val("security") != "tls" {
            return Err("VMess Reality не поддерживается.".into());
        }
        let net = if val("type").is_empty() {
            "tcp"
        } else {
            val("type")
        };
        let alter_id = match v.get("alter_id") {
            Some(_) => number(v, "alter_id").ok_or("Некорректный alter_id.")?,
            None => 0,
        };
        let data = json!({"v":"2","ps":name,"add":server,"port":port,"id":string(v,"uuid"),"aid":alter_id,"scy":string(v,"security"),"net":net,"type":"none","host":val("host"),"path":if net=="grpc"{val("serviceName")}else{val("path")},"tls":"tls","sni":val("sni"),"fp":val("fp"),"alpn":val("alpn")});
        let uri = format!("vmess://{}", STANDARD.encode(data.to_string()));
        let parsed = parse_uri(&uri)?;
        return Ok(Some(Profile {
            name: parsed.name,
            uri,
        }));
    }
    let (scheme, auth) = match kind {
        "vless" => ("vless", string(v, "uuid").to_owned()),
        "shadowsocks" => (
            "ss",
            STANDARD.encode(format!("{}:{}", string(v, "method"), string(v, "password"))),
        ),
        "trojan" => ("trojan", string(v, "password").into()),
        _ => ("hysteria2", string(v, "password").into()),
    };
    Ok(Some(make_uri(scheme, server, port, &auth, name, &q)?))
}

fn xray(v: &Value) -> Result<Option<Profile>> {
    let kind = string(v, "protocol");
    if ["freedom", "blackhole", "dns", "loopback"].contains(&kind) {
        return Ok(None);
    }
    if matches!(kind, "socks" | "http") {
        allowed(v, &["protocol", "tag", "settings"])?;
        let s = &v["settings"];
        let (endpoint, auth) = if let Some(servers) = s.get("servers") {
            allowed(s, &["servers"])?;
            let [server] = servers
                .as_array()
                .ok_or("Нужен список серверов.")?
                .as_slice()
            else {
                return Err("Нужен один сервер прокси.".into());
            };
            allowed(server, &["address", "port", "users"])?;
            let auth = match server.get("users") {
                None => &Value::Null,
                Some(users) => match users
                    .as_array()
                    .ok_or("Проверьте учётную запись прокси.")?
                    .as_slice()
                {
                    [] => &Value::Null,
                    [u] => {
                        allowed(u, &["user", "pass", "email", "level"])?;
                        u
                    }
                    _ => return Err("Прокси требует одну учётную запись.".into()),
                },
            };
            (server, auth)
        } else {
            allowed(s, &["address", "port", "user", "pass", "email", "level"])?;
            (s, s)
        };
        let (user, pass) = credentials(auth, "user", "pass")?;
        return crate::import::proxy::profile(
            kind == "socks",
            string(endpoint, "address"),
            number(endpoint, "port").unwrap_or(0),
            user,
            pass,
            string(v, "tag"),
        )
        .map(Some);
    }
    crate::xray::profile(v).map(Some)
}
