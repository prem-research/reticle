use std::net::IpAddr;

use serde::Deserialize;

#[derive(Deserialize)]
pub struct ServerConfig {
    pub address: IpAddr,
    pub port: u16,
    pub gateway: crate::ohttp::ReverseProxyConfig,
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
