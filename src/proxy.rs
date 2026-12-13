//! Proxy selection from the environment.
//!
//! A machine that can only reach the internet through a proxy sets one of the
//! conventional variables; this module turns those into the agent configuration
//! the transport uses. The rules follow what curl does, because that is what
//! operators expect:
//!
//! * the scheme decides which variable is consulted: `https_proxy` for `https:`
//!   targets, `http_proxy` for `http:` targets, and `all_proxy` for either;
//! * both the lower- and upper-case spellings are accepted, lower-case first;
//! * `no_proxy` lists hosts that must be reached directly;
//! * a value that cannot be parsed is ignored, so a broken variable degrades to
//!   a direct connection instead of failing every request.

use std::env;

/// Which variable a proxy value came from, for reporting.
pub type Source = &'static str;

/// One configured proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The raw value, credentials included. Never printed.
    pub url: String,
    pub source: Source,
}

/// Environment snapshot, so selection can be tested without touching the
/// process environment.
#[derive(Debug, Clone, Default)]
pub struct Env {
    pairs: Vec<(String, String)>,
}

impl Env {
    pub fn from_process() -> Env {
        Env {
            pairs: env::vars().collect(),
        }
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Env
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Env {
            pairs: pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    /// First non-empty value among the given names, in order.
    fn pick(&self, names: &[&str]) -> Option<(String, Source)> {
        for name in names {
            for (key, value) in &self.pairs {
                // Exact match, plus the other case spelling on platforms whose
                // environment is case-sensitive.
                if key.eq_ignore_ascii_case(name) && !value.trim().is_empty() {
                    let source: Source = match key.as_str() {
                        "https_proxy" => "https_proxy",
                        "HTTPS_PROXY" => "HTTPS_PROXY",
                        "http_proxy" => "http_proxy",
                        "HTTP_PROXY" => "HTTP_PROXY",
                        "all_proxy" => "all_proxy",
                        "ALL_PROXY" => "ALL_PROXY",
                        _ => "proxy",
                    };
                    return Some((value.trim().to_string(), source));
                }
            }
        }
        None
    }

    /// The proxy to use for a target whose scheme is known.
    pub fn select(&self, scheme: &str) -> Option<Choice> {
        let names: &[&str] = if scheme.eq_ignore_ascii_case("https") {
            &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
        } else {
            &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
        };
        self.pick(names).map(|(url, source)| Choice { url, source })
    }

    /// The bypass list, split on commas.
    pub fn no_proxy(&self) -> Vec<String> {
        let value = self
            .pick(&["no_proxy", "NO_PROXY"])
            .map(|(v, _)| v)
            .unwrap_or_default();
        value
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

/// Split a URL into the parts proxy selection needs.
///
/// These URLs are built by the client itself, so a small manual split is
/// enough and avoids pulling a URL parser in for four fields.
pub fn split_url(url: &str) -> Option<(&str, &str, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    // A user:pass@host form is not expected for the API, but tolerate it.
    let host_port = authority.rsplit('@').next()?;
    match host_port.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            Some((scheme, host, port.parse().ok()?))
        }
        _ => Some((scheme, host_port, default_port)),
    }
}

/// Whether `no_proxy` covers this host and port.
///
/// Supported forms are the ones curl documents: `*`, a single host, a
/// `host:port` pair, and a suffix written with or without a leading dot.
/// A CIDR entry is not interpreted; it is kept but never matches, which
/// leaves the request proxied rather than silently direct.
pub fn is_bypassed(host: &str, port: u16, rules: &[String]) -> bool {
    rules.iter().any(|rule| {
        if rule == "*" {
            return true;
        }
        let (rule_host, rule_port) = match rule.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h, p.parse::<u16>().ok())
            }
            _ => (rule.as_str(), None),
        };
        if let Some(rp) = rule_port {
            if rp != port {
                return false;
            }
        }
        let rule_host = rule_host.trim_start_matches('.');
        if rule_host.is_empty() {
            return false;
        }
        host.eq_ignore_ascii_case(rule_host)
            || host
                .to_ascii_lowercase()
                .ends_with(&format!(".{}", rule_host.to_ascii_lowercase()))
    })
}

/// Strip credentials so a proxy can be named in a report.
pub fn masked(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some(parts) => parts,
        None => ("", url),
    };
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    let had_creds = host_part.len() != authority.len();
    let mut out = String::new();
    if !scheme.is_empty() {
        out.push_str(scheme);
        out.push_str("://");
    }
    if had_creds {
        out.push_str("***@");
    }
    out.push_str(host_part);
    out
}

/// A usable proxy configuration for one run.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Proxy for `https:` targets, already validated by the HTTP stack.
    pub https: Option<Choice>,
    /// Proxy for `http:` targets.
    pub http: Option<Choice>,
    pub no_proxy: Vec<String>,
    /// Values that were present but unusable, for the doctor to report.
    pub rejected: Vec<(Source, String)>,
}

impl Plan {
    /// Build the plan from an environment snapshot, asking `parse` to validate
    /// each candidate. `parse` returns false when the value is unusable.
    pub fn build<F>(env: &Env, mut parse: F) -> Plan
    where
        F: FnMut(&str) -> bool,
    {
        let mut plan = Plan {
            no_proxy: env.no_proxy(),
            ..Default::default()
        };
        for (scheme, slot) in [("https", 0), ("http", 1)] {
            if let Some(choice) = env.select(scheme) {
                if parse(&choice.url) {
                    if slot == 0 {
                        plan.https = Some(choice);
                    } else {
                        plan.http = Some(choice);
                    }
                } else {
                    plan.rejected.push((choice.source, masked(&choice.url)));
                }
            }
        }
        plan
    }

    /// The proxy a target should use, unless `no_proxy` covers it.
    pub fn for_url(&self, url: &str) -> Option<&Choice> {
        let (scheme, host, port) = split_url(url)?;
        if is_bypassed(host, port, &self.no_proxy) {
            return None;
        }
        if scheme.eq_ignore_ascii_case("https") {
            self.https.as_ref()
        } else {
            self.http.as_ref()
        }
    }

    /// Non-secret description for the doctor.
    pub fn summary(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(c) = &self.https {
            lines.push(format!(
                "https targets via {} ({})",
                masked(&c.url),
                c.source
            ));
        }
        if let Some(c) = &self.http {
            lines.push(format!(
                "http targets via {} ({})",
                masked(&c.url),
                c.source
            ));
        }
        if !self.no_proxy.is_empty() {
            lines.push(format!("bypass: {}", self.no_proxy.join(", ")));
        }
        for (source, url) in &self.rejected {
            lines.push(format!("ignored {source} (unusable): {url}"));
        }
        lines
    }

    pub fn is_direct(&self) -> bool {
        self.https.is_none() && self.http.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_target_prefers_https_proxy_over_all_proxy() {
        let env = Env::from_pairs([
            ("https_proxy", "http://p1:8080"),
            ("HTTPS_PROXY", "http://p2:8080"),
            ("all_proxy", "http://p3:8080"),
        ]);
        let c = env.select("https").expect("https proxy");
        assert_eq!(c.url, "http://p1:8080");
        assert_eq!(c.source, "https_proxy");
    }

    #[test]
    fn http_target_falls_back_to_all_proxy() {
        let env = Env::from_pairs([("ALL_PROXY", "http://p3:8080")]);
        let c = env.select("http").expect("all proxy");
        assert_eq!(c.source, "ALL_PROXY");
    }

    #[test]
    fn upper_case_spelling_is_accepted_when_lower_is_absent() {
        let env = Env::from_pairs([("HTTPS_PROXY", "http://p:8080")]);
        let c = env.select("https").expect("proxy");
        assert_eq!(c.source, "HTTPS_PROXY");
    }

    #[test]
    fn empty_values_are_ignored() {
        let env = Env::from_pairs([("https_proxy", "   ")]);
        assert!(env.select("https").is_none());
    }

    #[test]
    fn no_proxy_is_split_on_commas() {
        let env = Env::from_pairs([("NO_PROXY", " localhost , , example.com ")]);
        assert_eq!(env.no_proxy(), vec!["localhost", "example.com"]);
    }

    #[test]
    fn bypass_matches_host_suffix_and_port() {
        let rules = vec![
            "example.com".to_string(),
            "api.local:8443".to_string(),
            ".corp.test".to_string(),
        ];
        assert!(is_bypassed("example.com", 443, &rules));
        assert!(is_bypassed("sub.example.com", 443, &rules));
        assert!(is_bypassed("api.local", 8443, &rules));
        assert!(!is_bypassed("api.local", 9000, &rules));
        assert!(is_bypassed("db.corp.test", 443, &rules));
        assert!(is_bypassed("corp.test", 443, &rules));
        assert!(!is_bypassed("other.test", 443, &rules));
    }

    #[test]
    fn wildcard_bypasses_everything() {
        assert!(is_bypassed("anything.test", 1, &["*".to_string()]));
    }

    #[test]
    fn credentials_are_masked_in_reports() {
        assert_eq!(
            masked("http://user:secret@proxy.local:8080"),
            "http://***@proxy.local:8080"
        );
        assert_eq!(masked("proxy.local:8080"), "proxy.local:8080");
        assert_eq!(
            masked("socks5://u:p@1.2.3.4:1080"),
            "socks5://***@1.2.3.4:1080"
        );
    }

    #[test]
    fn a_plan_uses_no_proxy_before_choosing() {
        let env = Env::from_pairs([
            ("https_proxy", "http://p:8080"),
            ("no_proxy", "api.poyp.app"),
        ]);
        let plan = Plan::build(&env, |_| true);
        assert!(plan.for_url("https://api.poyp.app/api/x").is_none());
        assert!(plan.for_url("https://other.example/x").is_some());
    }

    #[test]
    fn an_unparseable_value_is_rejected_not_fatal() {
        let env = Env::from_pairs([("https_proxy", "ht!tp://bad")]);
        let plan = Plan::build(&env, |v| !v.contains("ht!tp"));
        assert!(plan.https.is_none());
        assert_eq!(plan.rejected.len(), 1);
        assert!(plan.is_direct());
    }

    #[test]
    fn url_split_handles_port_and_defaults() {
        assert_eq!(
            split_url("https://host.test/api/x").unwrap(),
            ("https", "host.test", 443)
        );
        assert_eq!(split_url("http://h:9/api").unwrap(), ("http", "h", 9));
        assert_eq!(split_url("http://[::1]:8/x").unwrap().2, 8);
        assert!(split_url("no-scheme").is_none());
    }
}
