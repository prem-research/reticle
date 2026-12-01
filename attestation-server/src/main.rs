use std::{mem::DropGuard, net::IpAddr};

use anyhow::{Context, bail};
use attestation_protocol::modules::{CpuModule, GpuModule};
use attestation_server::{cors::cors, ohttp};
use axum::{Router, http::StatusCode, middleware};
use config::{Config, Environment, File};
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
struct ServerConfig {
    address: IpAddr,
    port: u16,
    gateway: ohttp::ReverseProxyConfig,
}

impl ServerConfig {
    pub fn load() -> anyhow::Result<Self> {
        let config = Config::builder()
            .add_source(File::with_name("config.toml"))
            .add_source(
                Environment::with_prefix("RETICLE")
                    .prefix_separator("_")
                    .separator("__")
                    .try_parsing(true),
            )
            .build()?
            .try_deserialize()?;

        Ok(config)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::builder()
        .filter_level(LevelFilter::Info)
        .parse_default_env()
        .init();

    let config = ServerConfig::load().context("failed loading server configuration")?;
    let listen_address = (config.address, config.port);

    // generate ohttp server ephermal key
    let ohttp_server = ohttp::generate_key_server();

    let modules = ModuleDetector.detect()?;
    let manifest = metadata::fetch_claims(ohttp_server.config())?;

    // fetch the correct guest tee module for the cpu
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

    // if nvidia gpu is required, initialize
    // and produce an nvidia sdk handle
    let gpu = match modules.gpu() {
        Some(GpuModule::Nvidia) => Some(NvidiaInitializer::initialize().await?),
        Some(_) => bail!("gpu module not yet supported by attestation-server"),
        None => None,
    };

    // dropguard for correctly shutting down the sdk when the server stops
    let gpu = DropGuard::new(gpu, |gpu| {
        if let Some(gpu) = gpu {
            gpu.shutdown();
        }
    });

    let app = Router::new()
        .merge(platforms::attest::router(AttestationState {
            modules,
            manifest: manifest.clone(),
            cpu,
            gpu: gpu.clone(),
        }))
        .merge(ohttp::router(ohttp::GatewayState {
            reverse_proxy: config.gateway.build()?,
            server: ohttp_server,
            manifest,
        }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "route not found") })
        .layer(middleware::from_fn(cors));

    let listener = TcpListener::bind(listen_address)
        .await
        .context("failed to bind HTTP listener")?;
    log::info!("Listening on {}", listener.local_addr()?);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server failed")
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
