// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use secrecy::ExposeSecret;
use std::net::{SocketAddr, SocketAddrV4};
use tap::TapFallible;
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};
use v_api_telemetry::opentelemetry::VApiOpenTelemetryLayers;

use crate::{
    context::Context,
    server::{ServerConfig, server},
    settings::Settings,
};

mod context;
mod endpoints;
mod oauth;
mod oidc;
mod policy;
mod providers;
mod server;
mod settings;
mod token;
mod util;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    let mut args = std::env::args();
    let _ = args.next();
    let config_path = args.next();
    let settings = Settings::new(config_path.map(|path| vec![path]))?;

    let telemetry_server = settings
        .telemetry_server
        .as_ref()
        .map(|server| {
            server
                .resolve(settings.params_base_path.as_deref())
                .map(|server| server.expose_secret().to_string())
        })
        .transpose()?;
    let _log_guard = register_logger(
        settings.log_directory.as_deref(),
        telemetry_server.as_deref(),
    )?;

    let address = SocketAddr::V4(SocketAddrV4::new(
        "0.0.0.0".parse()?,
        settings.port.unwrap_or(8080),
    ));
    let context = Context::new(settings).await?;

    tracing::info!("Constructed context");

    let http = server(ServerConfig {
        context,
        server_address: address,
    })
    .or_else(|err| anyhow::bail!(err))?;

    http.start()
        .await
        .tap_err(|err| {
            tracing::error!(error = ?err, "HTTP server failed");
        })
        .or_else(|err| anyhow::bail!(err))?;

    Ok(())
}

/// Installs the global logger.
fn register_logger(
    log_directory: Option<&str>,
    telemetry_server: Option<&str>,
) -> anyhow::Result<WorkerGuard> {
    let (writer, guard) = if let Some(log_directory) = log_directory {
        let file_appender = tracing_appender::rolling::daily(log_directory, "oidcx.log");
        tracing_appender::non_blocking(file_appender)
    } else {
        NonBlocking::new(std::io::stdout())
    };

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_file(false)
        .with_line_number(false)
        .with_writer(writer)
        .json();

    let (log_layer, trace_layer) = match telemetry_server {
        Some(endpoint) => {
            let telemetry = VApiOpenTelemetryLayers::new("oidcx", endpoint)
                .with_version(env!("CARGO_PKG_VERSION"));
            (Some(telemetry.log_layer()?), Some(telemetry.trace_layer()?))
        }
        None => (None, None),
    };

    tracing_subscriber::registry()
        .with(EnvFilter::from_default_env())
        .with(fmt_layer)
        .with(log_layer)
        .with(trace_layer)
        .init();

    tracing::info!("Initialized logger");

    Ok(guard)
}
