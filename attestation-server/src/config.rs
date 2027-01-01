use std::net::IpAddr;

use serde::Deserialize;

#[derive(Deserialize)]
pub struct ServerConfig {
    pub address: IpAddr,
    pub port: u16,
    pub gateway: crate::ohttp::ReverseProxyConfig,
    #[serde(default)]
    pub debug: DebugConfig,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct DebugConfig {
    /// Replace both hardware attestation providers with untrusted mocks.
    pub mock_attestation: bool,
    /// Enables the raw key fetching path
    pub raw_key_endpoint: bool,
}

impl ServerConfig {
    pub fn load() -> anyhow::Result<Self> {
        use config::*;

        let env_source = Environment::with_prefix("RETICLE")
            .prefix_separator("_")
            .separator("__")
            .try_parsing(true);

        let config = Config::builder()
            .add_source(File::with_name("config.toml"))
            .add_source(env_source)
            .build()?
            .try_deserialize()?;

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use config::{Config, Environment, File, FileFormat};

    use super::*;

    const BASE: &str = r#"
        address = "127.0.0.1"
        port = 8000
        [gateway]
        routes = []
    "#;

    const MOCK_ENABLED: &str = "[debug]\nmock_attestation = true";
    const MOCK_DISABLED: &str = "[debug]\nmock_attestation = false";

    fn parse(debug: &str) -> ServerConfig {
        toml::from_str(&format!("{BASE}\n{debug}")).unwrap()
    }

    fn with_mock_override(debug: &str, value: &str) -> ServerConfig {
        let source = HashMap::from([("RETICLE_DEBUG__MOCK_ATTESTATION".into(), value.into())]);
        let environment = Environment::with_prefix("RETICLE")
            .prefix_separator("_")
            .separator("__")
            .try_parsing(true)
            .source(Some(source));
        let file = format!("{BASE}\n{debug}");

        Config::builder()
            .add_source(File::from_str(&file, FileFormat::Toml))
            .add_source(environment)
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap()
    }

    /// Existing configurations, including an empty debug table, must continue
    /// using hardware. Only an explicit true value opts into untrusted mocks.
    #[test]
    fn mock_attestation_is_explicit_opt_in() {
        assert!(!parse("").debug.mock_attestation);
        assert!(!parse("[debug]").debug.mock_attestation);
        assert!(!parse(MOCK_DISABLED).debug.mock_attestation);
        assert!(parse(MOCK_ENABLED).debug.mock_attestation);
    }

    /// The documented nested environment key must override TOML in both
    /// directions, so an operator can also turn mocks off. Inject the source
    /// map rather than mutating process-wide environment variables.
    #[test]
    fn environment_overrides_mock_attestation() {
        let enabled = with_mock_override(MOCK_DISABLED, "true");
        let disabled = with_mock_override(MOCK_ENABLED, "false");

        assert!(enabled.debug.mock_attestation);
        assert!(!disabled.debug.mock_attestation);
    }
}
