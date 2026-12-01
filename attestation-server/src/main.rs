use std::net::IpAddr;

use anyhow::{Context, bail};
use attestation_protocol::modules::{CpuModule, GpuModule};
use attestation_server::{cors::cors, ohttp};
use axum::{Router, http::StatusCode, middleware};
use log::LevelFilter;
use serde::Deserialize;
use sev::firmware::guest::Firmware;
use tokio::{net::TcpListener, sync::Mutex};

mod metadata;
mod modules;
mod nonce;
mod platforms;

use crate::{
    modules::ModuleDetector,
    platforms::{
        attest::{AttestationState, CpuAttestation},
        azure::TpmDevice,
        nvidia::NvidiaInitializer,
        tdx::TdxProvider,
    },
};

#[derive(Deserialize)]
struct Config {
    gateway: ohttp::ReverseProxyConfig,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::builder()
        .filter_level(LevelFilter::Info)
        .parse_default_env()
        .init();

    let config_path = std::env::var_os("RETICLE_CONFIG").unwrap_or_else(|| "./config.toml".into());
    let config: Config = toml::from_str(
        &std::fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read configuration {config_path:?}"))?,
    )
    .context("failed to parse configuration")?;

    let reverse_proxy = config.gateway.build()?;
    let address: IpAddr = bind_setting("RETICLE_ADDRESS", "ROCKET_ADDRESS", "127.0.0.1")
        .parse()
        .context("invalid server bind address")?;

    let port: u16 = bind_setting("RETICLE_PORT", "ROCKET_PORT", "8000")
        .parse()
        .context("invalid server port")?;

    // generate ohttp server ephermal key
    let ohttp_server = ohttp::generate_key_server();

    let modules = ModuleDetector.detect()?;
    let manifest = metadata::fetch_claims(ohttp_server.config())?;
    let cpu = match modules.cpu() {
        CpuModule::Sev => CpuAttestation::Sev(Mutex::new(
            Firmware::open().context("failed to open sev-snp firmware")?,
        )),
        CpuModule::Tdx => CpuAttestation::Tdx(TdxProvider),
        CpuModule::Azure => {
            let tpm = TpmDevice::auto_detect().context("could not detect default tpm device")?;
            tpm.create_context()
                .context("failed to initialize TPM context")?;
            CpuAttestation::Azure(tpm)
        }
        _ => bail!("cpu module not yet supported by attestation-server"),
    };
    let gpu = match modules.gpu() {
        Some(GpuModule::Nvidia) => Some(NvidiaInitializer::initialize().await?),
        Some(_) => bail!("gpu module not yet supported by attestation-server"),
        None => None,
    };

    let app = Router::new()
        .merge(platforms::attest::router(AttestationState {
            modules,
            manifest: manifest.clone(),
            cpu,
            gpu: gpu.clone(),
        }))
        .merge(ohttp::router(ohttp::GatewayState {
            reverse_proxy,
            server: ohttp_server,
            manifest,
        }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "route not found") })
        .layer(middleware::from_fn(cors));

    let result = async {
        let listener = TcpListener::bind((address, port))
            .await
            .context("failed to bind HTTP listener")?;
        log::info!("Listening on {}", listener.local_addr()?);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("HTTP server failed")
    }
    .await;

    if let Some(sdk) = gpu {
        sdk.shutdown();
    }
    result
}

fn bind_setting(name: &str, legacy_name: &str, default: &str) -> String {
    std::env::var(name)
        .or_else(|_| std::env::var(legacy_name))
        .unwrap_or_else(|_| default.to_owned())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl-C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    log::info!("Shutting down HTTP server");
}
