//! The backend settings: which backend runs each algorithm (Blueprint Section 6.4).
//!
//! `crypto.backend` (`core` by default, `native`, or `auto`), `crypto.provider_order` (the order
//! `auto` tries, by default `["core", "native"]`) and `crypto.algorithm_backends` (pins of single
//! algorithms) mean the same in every language, with the same checks and messages; the
//! conformance vectors `backend-map-v1` check them. The environment variable
//! `PQCA_CRYPTO_BACKEND` overrides `crypto.backend`.
//!
//! `native` is the language's own runtime cryptography. For a Rust application that is the Rust
//! core itself, so `native` and `core` are served by the same providers (`crypto.core_providers`),
//! and the map reports `core`. Through the C ABI the language package serves `native` and removes
//! these settings before the core sees them, so a `native` that reaches the C ABI is refused.

use std::sync::atomic::{AtomicBool, Ordering};

use pqc_agility_core::chain::{ProviderChain, Resolution};
use pqc_agility_core::policy::{registry_algorithm_type, registry_algorithms};
use serde_json::Value;

use crate::{Error, Result};

static THROUGH_C_ABI: AtomicBool = AtomicBool::new(false);
static NATIVE_NOTE: AtomicBool = AtomicBool::new(false);

/// Marks this process as serving the C ABI, so that the language package's settings are its own:
/// the environment variable is left to the package, and `native` is refused. Called by the C
/// library when a handle is opened.
#[doc(hidden)]
pub fn serve_through_c_abi() {
    THROUGH_C_ABI.store(true, Ordering::Relaxed);
}

fn through_c_abi() -> bool {
    THROUGH_C_ABI.load(Ordering::Relaxed)
}

/// Who runs an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// The Rust core.
    Core,
    /// The language's own runtime cryptography.
    Native,
    /// No backend the settings allow serves it.
    None,
}

impl Backend {
    /// `core`, `native`, or `none`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Native => "native",
            Self::None => "none",
        }
    }

    fn parse(v: &Value) -> Option<Self> {
        match v.as_str()? {
            "core" => Some(Self::Core),
            "native" => Some(Self::Native),
            _ => None,
        }
    }
}

/// The three settings as written, checked (the rules shared by every language).
#[derive(Debug, Clone)]
pub(crate) struct BackendSettings {
    backend: &'static str,
    order: Vec<Backend>,
    pins: Vec<(String, Backend)>,
}

/// What the backends serve, for [`BackendSettings::resolve`].
pub(crate) struct Served<'a> {
    /// Whether the core serves the algorithm.
    pub core: &'a dyn Fn(&str) -> bool,
    /// Why the native backend cannot serve the algorithm, or `None` when it can.
    pub native_gap: &'a dyn Fn(&str) -> Option<String>,
    /// Whether the native backend runs inside a validated module.
    pub native_validated: bool,
}

impl BackendSettings {
    /// Reads the three settings of a `crypto` section; `env` is `PQCA_CRYPTO_BACKEND`.
    pub(crate) fn parse(crypto: &Value, env: Option<&str>) -> Result<Self> {
        let env = env.filter(|e| !e.is_empty());
        let written = match env {
            Some(e) => Some(Value::String(e.to_owned())),
            None => crypto.get("backend").cloned(),
        };
        let backend = match written.as_ref().map(|v| v.as_str()) {
            None => "core",
            Some(Some("core")) => "core",
            Some(Some("native")) => "native",
            Some(Some("auto")) => "auto",
            Some(_) => {
                return Err(Error::config(format!(
                    "crypto.backend must be core, native, or auto{}",
                    if env.is_some() {
                        " (PQCA_CRYPTO_BACKEND)"
                    } else {
                        ""
                    }
                )));
            }
        };
        let order = match crypto.get("provider_order") {
            None => vec![Backend::Core, Backend::Native],
            Some(Value::Array(list)) => {
                let order: Option<Vec<Backend>> = list.iter().map(Backend::parse).collect();
                match order {
                    Some(o) if matches!(o.as_slice(), [_] | [_, _]) && o.first() != o.get(1) => o,
                    _ => return Err(order_error()),
                }
            }
            Some(_) => return Err(order_error()),
        };
        let mut pins = Vec::new();
        match crypto.get("algorithm_backends") {
            None => {}
            Some(Value::Object(map)) => {
                let mut names: Vec<&String> = map.keys().collect();
                names.sort();
                for name in names {
                    if registry_algorithm_type(name).is_none() {
                        return Err(Error::config(format!(
                            "crypto.algorithm_backends: {name} is not in the algorithm registry"
                        )));
                    }
                    let b = Backend::parse(&map[name]).ok_or_else(|| {
                        Error::config(format!(
                            "crypto.algorithm_backends: {name} must be core or native"
                        ))
                    })?;
                    pins.push((name.clone(), b));
                }
            }
            Some(_) => {
                return Err(Error::config("crypto.algorithm_backends must be an object"));
            }
        }
        Ok(Self {
            backend,
            order,
            pins,
        })
    }

    /// Whether any setting asks for the native backend.
    pub(crate) fn asks_native(&self) -> bool {
        self.backend == "native"
            || (self.backend == "auto" && self.order.first() == Some(&Backend::Native))
            || self.pins.iter().any(|(_, b)| *b == Backend::Native)
    }

    /// The backend of every registry algorithm, in registry order. A pin that its backend cannot
    /// serve refuses (fail closed), naming the algorithm and, where known, what is missing.
    pub(crate) fn resolve(
        &self,
        served: &Served<'_>,
        require_validated_module: bool,
    ) -> Result<Vec<(&'static str, Backend)>> {
        let serves = |b: Backend, a: &str| match b {
            Backend::Core => (served.core)(a),
            Backend::Native => (served.native_gap)(a).is_none(),
            Backend::None => false,
        };
        for (a, b) in &self.pins {
            if !serves(*b, a) {
                let gap = match b {
                    Backend::Native => (served.native_gap)(a),
                    _ => None,
                };
                return Err(Error::config(format!(
                    "crypto.algorithm_backends: {a} is pinned to {}, which cannot serve it{}",
                    b.as_str(),
                    gap.map(|g| format!(": {g}")).unwrap_or_default()
                )));
            }
        }
        let mut map = Vec::new();
        for a in registry_algorithms() {
            let pinned = self.pins.iter().find(|(p, _)| p == a).map(|(_, b)| *b);
            let b = match (pinned, self.backend) {
                (Some(b), _) => b,
                (None, "core") => Backend::Core,
                (None, "native") => Backend::Native,
                (None, _) => self
                    .order
                    .iter()
                    .copied()
                    .find(|b| serves(*b, a))
                    .unwrap_or(Backend::None),
            };
            let b = if b != Backend::None && !serves(b, a) {
                Backend::None
            } else {
                b
            };
            map.push((a, b));
        }
        if require_validated_module
            && !served.native_validated
            && map.iter().any(|(_, b)| *b == Backend::Native)
        {
            return Err(Error::config(
                "crypto.require_validated_module: the native backend is not a validated module; use the core",
            ));
        }
        Ok(map)
    }
}

fn order_error() -> Error {
    Error::config("crypto.provider_order must list core and native, each at most once")
}

/// Which backend, and which provider, runs each algorithm.
#[derive(Debug, Clone)]
pub struct BackendMap {
    backends: Vec<(&'static str, Backend)>,
    providers: Vec<(&'static str, String)>,
}

impl BackendMap {
    /// The backend of every registry algorithm, in registry order: `core`, or `none` when no
    /// provider serves it. In Rust the core is the native backend, so `native` settings report
    /// `core`; through the C ABI this is the core's part of the language package's map.
    pub fn backends(&self) -> &[(&'static str, Backend)] {
        &self.backends
    }

    /// The provider serving each algorithm the core serves (for example `aws-lc`), in registry
    /// order; a hybrid or composite served by two providers names both (`aws-lc + rustcrypto`).
    pub fn providers(&self) -> &[(&'static str, String)] {
        &self.providers
    }

    /// The map as JSON: `{"backends": {...}, "providers": {...}}`, names in registry order.
    pub fn to_json(&self) -> Value {
        let mut b = serde_json::Map::new();
        for (a, x) in &self.backends {
            b.insert((*a).to_owned(), Value::String(x.as_str().to_owned()));
        }
        serde_json::json!({ "backends": b, "providers": self.providers_json() })
    }

    /// [`Self::providers`] as a JSON object.
    pub fn providers_json(&self) -> Value {
        let mut p = serde_json::Map::new();
        for (a, x) in &self.providers {
            p.insert((*a).to_owned(), Value::String(x.clone()));
        }
        Value::Object(p)
    }

    /// Builds the map over a provider chain (the Rust core's providers).
    pub(crate) fn build(
        settings: &BackendSettings,
        chain: &ProviderChain,
        require_validated_module: bool,
    ) -> Result<Self> {
        let core = |a: &str| chain.resolve(a).is_ok();
        let c_abi = through_c_abi();
        let rust_gap = |a: &str| (!core(a)).then(|| "no core provider serves it".to_owned());
        let package_gap =
            |_: &str| Some("the language package runs every algorithm in the core".to_owned());
        let served = Served {
            core: &core,
            native_gap: if c_abi { &package_gap } else { &rust_gap },
            // In Rust the native backend is the core, whose chain applies the validated-module rule.
            native_validated: !c_abi,
        };
        if c_abi && settings.backend == "native" {
            return Err(Error::config(
                "crypto.backend native: the language package runs every algorithm in the core (native settings never reach the C ABI)",
            ));
        }
        if c_abi && settings.backend == "auto" && !settings.order.contains(&Backend::Core) {
            return Err(Error::config(
                "crypto.provider_order without core: the language package runs every algorithm in the core (native settings never reach the C ABI)",
            ));
        }
        let resolved = settings.resolve(&served, require_validated_module)?;
        if !c_abi && settings.asks_native() && !NATIVE_NOTE.swap(true, Ordering::Relaxed) {
            crate::warn_line("crypto.backend native: in Rust the core is the native backend");
        }
        let backends: Vec<(&'static str, Backend)> = resolved
            .into_iter()
            .map(|(a, b)| {
                (
                    a,
                    if b == Backend::Native {
                        Backend::Core
                    } else {
                        b
                    },
                )
            })
            .collect();
        let name = |i: usize| {
            chain
                .provider(i)
                .map(|p| p.info().name)
                .unwrap_or("unknown")
        };
        let providers = backends
            .iter()
            .filter(|(_, b)| *b == Backend::Core)
            .filter_map(|(a, _)| {
                let n = match chain.resolve(a).ok()? {
                    Resolution::Direct(i) => name(i).to_owned(),
                    Resolution::Composed { pq, classical } if name(pq) == name(classical) => {
                        name(pq).to_owned()
                    }
                    Resolution::Composed { pq, classical } => {
                        format!("{} + {}", name(pq), name(classical))
                    }
                };
                Some((*a, n))
            })
            .collect();
        Ok(Self {
            backends,
            providers,
        })
    }
}

/// Reads the environment variable for a Rust application; through the C ABI it is the
/// package's.
pub(crate) fn env_backend() -> Option<String> {
    if through_c_abi() {
        None
    } else {
        std::env::var("PQCA_CRYPTO_BACKEND").ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn resolve(
        crypto: Value,
        env: Option<&str>,
        native: &[&str],
    ) -> Result<Vec<(&'static str, Backend)>> {
        let native: Vec<String> = native.iter().map(|s| (*s).to_owned()).collect();
        let core = |_: &str| true;
        let gap = move |a: &str| (!native.iter().any(|n| n == a)).then(|| "missing".to_owned());
        let s = BackendSettings::parse(&crypto, env)?;
        s.resolve(
            &Served {
                core: &core,
                native_gap: &gap,
                native_validated: false,
            },
            false,
        )
    }

    fn get(map: &[(&'static str, Backend)], a: &str) -> Backend {
        map.iter().find(|(n, _)| *n == a).unwrap().1
    }

    /// Every case of `spec/conformance/vectors/backend-map-v1.json`.
    #[test]
    fn backend_map_vectors() {
        let dir = std::env::var_os("PQCA_SPEC_DIR").map_or_else(
            || std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec"),
            std::path::PathBuf::from,
        );
        let text = std::fs::read_to_string(dir.join("conformance/vectors/backend-map-v1.json"))
            .expect("backend-map-v1.json (run `git submodule update --init` or set PQCA_SPEC_DIR)");
        let doc: Value = serde_json::from_str(&text).unwrap();
        let registry: Vec<&str> = doc["registry"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            registry,
            registry_algorithms().collect::<Vec<_>>(),
            "the vectors' registry"
        );
        let names = |v: &Value| -> Vec<String> {
            v.as_array()
                .map(|a| a.iter().map(|x| x.as_str().unwrap().to_owned()).collect())
                .unwrap_or_default()
        };
        for case in doc["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let native = names(&case["native_serves"]);
            let core_all = case["core_serves"] == "all";
            let core_list = names(&case["core_serves"]);
            let core = |a: &str| core_all || core_list.iter().any(|c| c == a);
            let gap = |a: &str| (!native.iter().any(|n| n == a)).then(|| "missing".to_owned());
            let served = Served {
                core: &core,
                native_gap: &gap,
                native_validated: case["native_validated"] == true,
            };
            let crypto = &case["crypto"];
            let require = crypto["require_validated_module"] == true;
            let got = BackendSettings::parse(crypto, case["env"].as_str())
                .and_then(|s| s.resolve(&served, require));
            if let Some(refused) = case.get("refused") {
                let e = got.expect_err(name);
                assert_eq!(e.reason, refused["reason"].as_str().unwrap(), "{name}");
                let want = refused["message"].as_str().unwrap();
                let rest = e
                    .message
                    .strip_prefix(want)
                    .unwrap_or_else(|| panic!("{name}: {}", e.message));
                assert!(
                    rest.is_empty()
                        || (refused["detail_may_follow"] == true && rest.starts_with(": ")),
                    "{name}: {}",
                    e.message
                );
            } else {
                let map = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                let want_native = names(&case["expected"]["native"]);
                let want_none = names(&case["expected"]["none"]);
                for (a, b) in map {
                    let want = if want_native.iter().any(|n| n == a) {
                        Backend::Native
                    } else if want_none.iter().any(|n| n == a) {
                        Backend::None
                    } else {
                        Backend::Core
                    };
                    assert_eq!(b, want, "{name}: {a}");
                }
            }
        }
    }

    #[test]
    fn default_is_core() {
        let m = resolve(json!({}), None, &["ML-DSA-65"]).unwrap();
        assert!(m.iter().all(|(_, b)| *b == Backend::Core));
    }

    #[test]
    fn auto_native_first_falls_back() {
        let m = resolve(
            json!({"backend": "auto", "provider_order": ["native", "core"]}),
            None,
            &["ML-DSA-65"],
        )
        .unwrap();
        assert_eq!(get(&m, "ML-DSA-65"), Backend::Native);
        assert_eq!(get(&m, "KMAC256"), Backend::Core);
    }

    #[test]
    fn env_overrides_and_pins_fail_closed() {
        let m = resolve(json!({"backend": "core"}), Some("native"), &["ML-DSA-65"]).unwrap();
        assert_eq!(get(&m, "ML-DSA-65"), Backend::Native);
        assert_eq!(get(&m, "KMAC256"), Backend::None);
        let e = resolve(
            json!({"algorithm_backends": {"KMAC256": "native"}}),
            None,
            &[],
        )
        .unwrap_err();
        assert_eq!(
            e.message,
            "crypto.algorithm_backends: KMAC256 is pinned to native, which cannot serve it: missing"
        );
        let e = resolve(json!({"backend": "fast"}), None, &[]).unwrap_err();
        assert_eq!(e.message, "crypto.backend must be core, native, or auto");
        let e = resolve(json!({}), Some("fast"), &[]).unwrap_err();
        assert_eq!(
            e.message,
            "crypto.backend must be core, native, or auto (PQCA_CRYPTO_BACKEND)"
        );
        let e = resolve(json!({"provider_order": ["core", "core"]}), None, &[]).unwrap_err();
        assert_eq!(
            e.message,
            "crypto.provider_order must list core and native, each at most once"
        );
    }
}
