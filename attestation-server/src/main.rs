use anyhow::{Context, bail};
use attestation_protocol::modules::{CpuModule, GpuModule};
use attestation_server::ohttp;
use axum::{Router, http::StatusCode};
use log::LevelFilter;
use sev::firmware::guest::Firmware;
use tokio::{net::TcpListener, sync::Mutex};
use tower_http::{cors::CorsLayer, normalize_path::NormalizePathLayer};

mod config;
mod metadata;
mod modules;
mod nonce;
mod platforms;

use crate::{
    config::ServerConfig,
    modules::ModuleDetector,
    platforms::{
        attest::{AttestationState, CpuAttestation},
        azure::TpmDevice,
        nvidia::NvidiaInitializer,
        tdx::TdxProvider,
    },
};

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
        .layer(NormalizePathLayer::trim_trailing_slash()) // treats /route and /route/ equally
        .layer(CorsLayer::permissive()); // permissive CORS policies. All methods allowed, all origins.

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
    // ctrl_c is handled by tokio
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl-C handler");
    };

    // termination kill signal
    let terminate = async {
        #[cfg(unix)]
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;

        #[cfg(not(unix))]
        std::future::pending::<()>().await;
    };

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    log::warn!("Shutting down HTTP server");
}
