use crate::{
    Result,
    import::{EngineKind, parse_uri},
    routing::{Rule, parse_rules},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Proxy,
    Local,
    Tun,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequest {
    #[serde(default)]
    pub ru_preset: Option<crate::presets::RuPreset>,
    pub uri: String,
    pub bypass: Vec<String>,
    pub port: u16,
    #[serde(default)]
    pub bridge_port: Option<u16>,
    #[serde(default)]
    pub probe_port: Option<u16>,
    #[serde(default)]
    pub policies: Vec<crate::policy::PolicyRule>,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub connections: Vec<crate::network::Connection>,
}

pub fn generate(req: &ConnectRequest, mode: Mode) -> Result<Value> {
    generate_with_network(req, mode, &[])
}

pub fn generate_with_network(
    req: &ConnectRequest,
    mode: Mode,
    links: &[crate::network::Interface],
) -> Result<Value> {
    if req.kill_switch && !crate::platform::KILL_SWITCH_SUPPORTED {
        return Err("Kill switch пока доступен только в Linux.".into());
    }
    crate::network::validate(&req.connections)?;
    #[cfg(target_os = "linux")]
    if req.kill_switch && req.connections.iter().any(|c| c.gateway.is_some()) {
        return Err("Kill switch несовместим с обходом TUN для сервера другого VPN.".into());
    }
    if let Some(preset) = &req.ru_preset {
        preset.validate()?;
    }
    for rule in &req.policies {
        if let crate::policy::Action::Connection(id) = rule.action
            && !req.connections.iter().any(|connection| connection.id == id)
        {
            return Err("Правило ссылается на удалённый сетевой выход.".into());
        }
    }
    if req.kill_switch && mode != Mode::Tun {
        return Err("Защита от обрыва доступна только для TUN.".into());
    }
    if req.kill_switch
        && req
            .policies
            .iter()
            .any(|r| r.enabled && matches!(r.action, crate::policy::Action::Connection(_)))
    {
        return Err(
            "Kill switch несовместим с внешними сетевыми выходами. Отключите его в настройках."
                .into(),
        );
    }
    if req.port < 1024 {
        return Err("Выберите локальный порт от 1024 до 65535.".into());
    }
    let parsed = parse_uri(&req.uri)?;
    let outbound = if parsed.engine == EngineKind::Xray {
        let port = req
            .bridge_port
            .filter(|p| *p >= 1024 && *p != req.port)
            .ok_or("Для Xray не назначен служебный порт.")?;
        json!({"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":port,"version":"5"})
    } else {
        if req.bridge_port.is_some() {
            return Err("Служебный порт допустим только для Xray.".into());
        }
        parsed.outbound
    };
    let bypass = parse_rules(&req.bypass)?;
    let mut routes = vec![
        json!({"action":"sniff"}),
        json!({"protocol":"dns","action":"hijack-dns"}),
    ];
    if let Some(port) = req.probe_port {
        if port < 1024 || port == req.port || Some(port) == req.bridge_port {
            return Err("Некорректный порт проверки соединения.".into());
        }
        // The health check must exercise the selected server even if a user rule
        // would send its destination directly.
        routes.insert(
            0,
            json!({"inbound":["probe"],"action":"route","outbound":"proxy"}),
        );
    }
    let mut dns_rules = Vec::new();
    let mut extra_outbounds = Vec::new();
    let mut extra_dns = Vec::new();
    let mut available = std::collections::HashSet::new();
    let mut numeric_only = std::collections::HashSet::new();
    for connection in &req.connections {
        if !req.policies.iter().any(|rule| {
            rule.enabled && rule.action == crate::policy::Action::Connection(connection.id)
        }) {
            continue;
        }
        if let Some(servers) = connection.servers(links) {
            available.insert(connection.id);
            let dns_tag = format!("network-dns-{}", connection.id);
            // Use the primary advertised resolver. It remains bound to the same
            // interface; public DNS is never a fallback for a named exit.
            extra_dns.push(json!({"type":"udp", "tag":dns_tag,
                "server":servers[0].to_string(), "bind_interface":connection.interface}));
            extra_outbounds.push(
                json!({"type":"direct", "tag":format!("network-{}",connection.id),
                "bind_interface":connection.interface, "domain_resolver":dns_tag}),
            );
        } else if connection.active_link(links).is_some()
            && req.policies.iter().any(|rule| {
                rule.enabled
                    && rule.action == crate::policy::Action::Connection(connection.id)
                    && matches!(&rule.target, crate::policy::Target::Address(address)
                        if matches!(Rule::parse(address), Ok(Rule::Network(_))))
            })
        {
            numeric_only.insert(connection.id);
            extra_outbounds.push(
                json!({"type":"direct", "tag":format!("network-{}",connection.id),
                "bind_interface":connection.interface}),
            );
        }
    }
    crate::policy::validate_rules(&req.policies)?;
    for rule in req.policies.iter().filter(|r| r.enabled) {
        if mode != Mode::Tun && matches!(rule.target, crate::policy::Target::Application(_)) {
            continue;
        }
        let unavailable = matches!(rule.action, crate::policy::Action::Connection(id) if !available.contains(&id));
        let mut route = rule.target.matcher()?;
        // A live interface can carry an explicit IP without providing DNS.
        // Never allow an unresolved name to reach this outbound's default resolver.
        if matches!(rule.action, crate::policy::Action::Connection(id) if numeric_only.contains(&id))
            && route.get("ip_cidr").is_some()
        {
            routes.push(json!({
                "type":"logical", "mode":"and",
                "rules":[route, {"domain_regex":[".+"], "invert":true}],
                "action":"route", "outbound":rule.action.outbound()
            }));
        }
        if unavailable {
            route["action"] = json!("reject");
        } else {
            route["action"] = json!("route");
            route["outbound"] = json!(rule.action.outbound());
        }
        routes.push(route);
        if let crate::policy::Target::Address(address) = &rule.target
            && !matches!(Rule::parse(address)?, Rule::Network(_))
        {
            let mut dns = rule.target.matcher()?;
            if unavailable {
                dns["action"] = json!("reject");
            } else {
                dns["action"] = json!("route");
                dns["server"] = json!(match rule.action {
                    crate::policy::Action::Direct => "direct-dns".into(),
                    crate::policy::Action::Proxy => "proxy-dns".into(),
                    crate::policy::Action::Connection(id) => format!("network-dns-{id}"),
                });
            }
            dns_rules.push(dns);
        }
    }
    for rule in bypass {
        let mut route = rule.matcher();
        route["action"] = json!("route");
        route["outbound"] = json!("direct");
        routes.push(route);
        if !matches!(rule, Rule::Network(_)) {
            let mut dns = rule.matcher();
            dns["action"] = json!("route");
            dns["server"] = json!("direct-dns");
            dns_rules.push(dns);
        }
    }
    let preset_rules = req
        .ru_preset
        .as_ref()
        .map_or_else(Vec::new, |preset| preset.headless_rules());
    if !preset_rules.is_empty() {
        routes.push(json!({"rule_set":["ru-direct"],"action":"route","outbound":"direct"}));
        if let Some(mut dns) = req
            .ru_preset
            .as_ref()
            .and_then(|preset| preset.domain_matcher())
        {
            dns["action"] = json!("route");
            dns["server"] = json!("direct-dns");
            dns_rules.push(dns);
        }
    }
    let mut inbounds =
        vec![json!({"type":"mixed","tag":"local","listen":"127.0.0.1","listen_port":req.port})];
    if let Some(port) = req.probe_port {
        inbounds
            .push(json!({"type":"mixed","tag":"probe","listen":"127.0.0.1","listen_port":port}));
    }
    if mode == Mode::Tun {
        inbounds.push(json!({
            "type":"tun","tag":"tun","interface_name":crate::platform::TUN_NAME,
            "address":["172.31.250.1/30","fdfe:5645:4c55::1/126"],
            "mtu":1500,"auto_route":true,"strict_route":true,
            "dns_mode":crate::platform::TUN_DNS_MODE,"stack":"system"
        }));
    }
    let mut config = json!({
        "log":{"disabled":true},
        "dns":{
            "servers":[
                {"type":"local","tag":"bootstrap"},
                {"type":"https","tag":"direct-dns","server":"1.1.1.1"},
                {"type":"https","tag":"proxy-dns","server":"1.1.1.1","detour":"proxy"}
            ],
            "rules":dns_rules,"final":"proxy-dns","reverse_mapping":true
        },
        "inbounds":inbounds,
        "outbounds":[outbound,{"type":"direct","tag":"direct","domain_resolver":"direct-dns"}],
        "route":{"auto_detect_interface":true,"default_domain_resolver":"bootstrap","rules":routes,"final":"proxy"},
        "experimental":{"cache_file":{"enabled":false}}
    });
    config["outbounds"]
        .as_array_mut()
        .unwrap()
        .extend(extra_outbounds);
    config["dns"]["servers"]
        .as_array_mut()
        .unwrap()
        .extend(extra_dns);
    if !preset_rules.is_empty() {
        config["route"]["rule_set"] =
            json!([{"type":"inline","tag":"ru-direct","rules":preset_rules}]);
        for rule in config["route"]["rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .filter(|rule| rule["action"] == "sniff")
        {
            rule["domain_regex"] = json!([".+"]);
            rule["invert"] = json!(true);
        }
    }
    let has_cidr = |address: &str| matches!(Rule::parse(address), Ok(Rule::Network(_)));
    if req.ru_preset.as_ref().is_some_and(|preset| preset.has_networks())
        || req.bypass.iter().any(|address| has_cidr(address))
        || req.policies.iter().any(|rule| rule.enabled && matches!(&rule.target, crate::policy::Target::Address(address) if has_cidr(address)))
    {
        let prefix = resolution_rules(&config, req, mode)?;
        let routes = config["route"]["rules"].as_array_mut().unwrap();
        let position = routes
            .iter()
            .position(|rule| rule["action"] == "hijack-dns")
            .unwrap()
            + 1;
        routes.splice(position..position, prefix);
    }
    #[cfg(target_os = "linux")]
    if req.kill_switch {
        for outbound in config["outbounds"].as_array_mut().unwrap() {
            outbound["routing_mark"] = json!(crate::guard::MARK);
        }
        config["dns"]["servers"][0] = json!({"type":"https","tag":"bootstrap","server":"1.1.1.1","routing_mark":crate::guard::MARK});
        for server in config["dns"]["servers"].as_array_mut().unwrap() {
            if server["detour"] != "proxy" {
                server["routing_mark"] = json!(crate::guard::MARK);
            }
        }
    }
    Ok(config)
}

/// Resolve names before CIDR decisions, while honoring the first domain/app DNS policy.
pub(crate) fn resolution_rules(
    config: &Value,
    request: &ConnectRequest,
    mode: Mode,
) -> Result<Vec<Value>> {
    use crate::policy::{Action, Target};
    let mut prefix = Vec::new();
    // An IP rule needs real addresses. DNS selection follows the first
    // domain/application policy; CIDR cannot choose a resolver before DNS.
    let unresolved = json!({"ip_cidr":["0.0.0.0/0","::/0"],"invert":true});
    for rule in request.policies.iter().filter(|rule| rule.enabled) {
        if mode != Mode::Tun && matches!(rule.target, Target::Application(_)) {
            continue;
        }
        if matches!(&rule.target, Target::Address(address) if matches!(Rule::parse(address), Ok(Rule::Network(_))))
        {
            continue;
        }
        let mut resolver = json!({"type":"logical","mode":"and",
                "rules":[rule.target.matcher()?,unresolved.clone()]});
        let tag = match rule.action {
            Action::Direct => "direct-dns".to_owned(),
            Action::Proxy => "proxy-dns".to_owned(),
            Action::Connection(id) => format!("network-dns-{id}"),
        };
        let available = config["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|server| server["tag"] == tag);
        if available {
            resolver["action"] = json!("resolve");
            resolver["server"] = json!(tag);
        } else {
            resolver["action"] = json!("reject");
        }
        prefix.push(resolver);
    }
    for address in &request.bypass {
        let rule = Rule::parse(address)?;
        if !matches!(rule, Rule::Network(_)) {
            prefix.push(json!({"type":"logical","mode":"and",
                    "rules":[rule.matcher(),unresolved.clone()],
                    "action":"resolve","server":"direct-dns"}));
        }
    }
    if let Some(matcher) = request
        .ru_preset
        .as_ref()
        .and_then(|preset| preset.domain_matcher())
    {
        prefix.push(json!({"type":"logical","mode":"and", "rules":[matcher,unresolved.clone()], "action":"resolve","server":"direct-dns"}));
    }
    prefix.push(json!({"type":"logical","mode":"and",
            "rules":[{"domain_regex":[".+"]},unresolved],
            "action":"resolve","server":"proxy-dns"}));
    Ok(prefix)
}
