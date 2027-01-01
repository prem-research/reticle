use anyhow::Context;
use attestation_protocol::modules::{CpuModule, GpuModule, Modules};
use attestation_server::{ohttp, response};
use axum::{Router, http::StatusCode};
use log::LevelFilter;
use sev::firmware::guest::Firmware;
use tokio::{net::TcpListener, sync::Mutex};
use tower_http::{cors::CorsLayer, normalize_path::NormalizePathLayer};

mod attestation;
mod config;
mod metadata;
mod modules;
mod nonce;

#[cfg(target_arch = "x86_64")]
use crate::attestation::nvidia::{NvidiaInitializer, NvidiaProvider};
use crate::{
    attestation::{
        AttestationState,
        attest::{CpuAttestation, GpuAttestation, NoGpu},
        azure::TpmDevice,
        mock::{MockCpu, MockGpu},
        tdx::TdxProvider,
    },
    config::ServerConfig,
    modules::ModuleDetector,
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
    let manifest = metadata::fetch_claims(ohttp_server.config())?;

    let modules = if config.debug.mock_attestation {
        log::warn!("Mock CPU and GPU attestation enabled!");
        Modules::mock()
    } else {
        ModuleDetector.detect()?
    };

    let cpu: Box<dyn CpuAttestation + Send + Sync> = match modules.cpu() {
        CpuModule::Mock => Box::new(MockCpu {}),
        CpuModule::Sev => Box::new(Firmware::open().context("failed to open snp firmware")?),
        CpuModule::Tdx => Box::new(TdxProvider),
        CpuModule::Azure => {
            let tpm = TpmDevice::auto_detect().context("could not detect default tpm device")?;
            tpm.create_context()
                .context("failed to initialize TPM context")?;

            Box::new(tpm)
        }
        _ => anyhow::bail!("this cpu module hasn't been implemented"),
    };

    let gpu: Box<dyn GpuAttestation + Send + Sync> = match modules.gpu() {
        Some(GpuModule::Mock) => Box::new(MockGpu {}),
        #[cfg(target_arch = "x86_64")]
        Some(GpuModule::Nvidia) => {
            let nvidia = NvidiaInitializer::initialize().await?;
            let nvidia = NvidiaProvider::new(nvidia);

            Box::new(nvidia)
        }
        Some(_) => anyhow::bail!("this gpu modules hasn't been implemented"),
        None => Box::new(NoGpu),
    };

    let app = Router::new()
        .merge(attestation::router(AttestationState {
            modules,
            manifest: manifest.clone(),
            cpu: Mutex::new(cpu),
            gpu: Mutex::new(gpu),
        }))
        .merge(ohttp::router(ohttp::GatewayState {
            reverse_proxy: config.gateway.build()?,
            server: ohttp_server,
            raw_key_endpoint: config.debug.raw_key_endpoint,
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
