// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Domain rules: a rule matches the name itself and every name under it.

/// A set of domain suffixes, lower-cased, without trailing dots.
#[derive(Debug, Clone)]
pub(crate) struct Rules {
    suffixes: Vec<String>,
}

impl Rules {
    /// From the configured domains; a leading `*.` is accepted and ignored since a
    /// rule covers subdomains anyway.
    pub fn new(domains: &[String]) -> Self {
        let suffixes = domains.iter().map(|d| normalise(d)).collect();
        Self { suffixes }
    }

    /// Whether any domain is listed.
    pub fn has_any(&self) -> bool {
        !self.suffixes.is_empty()
    }

    /// Whether `name` is one of the domains or under one of them.
    pub fn matches(&self, name: &str) -> bool {
        let name = normalise(name);
        self.suffixes.iter().any(|s| {
            name == *s
                || (name.len() > s.len()
                    && name.ends_with(s.as_str())
                    && name.as_bytes()[name.len() - s.len() - 1] == b'.')
        })
    }
}

/// Lower-case, no trailing dot, no leading wildcard label.
fn normalise(name: &str) -> String {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    name.strip_prefix("*.").unwrap_or(&name).to_owned()
}

/// Whether `domain` is acceptable as a rule: labels of letters, digits and
/// hyphens, separated by dots, with an optional leading `*.`.
pub fn valid_domain(domain: &str) -> bool {
    let d = normalise(domain);
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn rules_cover_the_domain_and_its_subdomains_only() {
        let rules = Rules::new(&["Bank.Example.".into(), "*.corp.example".into()]);
        assert!(rules.matches("bank.example"));
        assert!(rules.matches("www.bank.example."));
        assert!(rules.matches("deep.sub.corp.example"));
        assert!(rules.matches("corp.example"));
        assert!(!rules.matches("notbank.example"));
        assert!(!rules.matches("example"));
        assert!(!rules.matches("bank.example.evil"));
    }

    #[test]
    fn domain_syntax() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("*.example.com"));
        assert!(valid_domain("xn--bcher-kva.example"));
        assert!(!valid_domain(""));
        assert!(!valid_domain("bad domain.example"));
        assert!(!valid_domain("a..b"));
        assert!(!valid_domain("*"));
    }
}
