#![forbid(unsafe_code)]

use std::{fs::File, io::Read};
use sub2api_server::{
    cli::Args,
    config::{ConfigError, MAX_CONFIG_BYTES, RuntimeConfig},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse(std::env::args().skip(1))
        .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))?;
    if args.version {
        println!(
            "sub2api-rust {} (experimental, no production parity)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }
    if args.help {
        println!(
            "sub2api-rust [--config FILE.json] [--check-config] [--version]\n\nExperimental Rust rewrite. No production parity yet.\nWithout a configuration file, only local health checks are useful."
        );
        return Ok(());
    }
    let config = if let Some(path) = args.config {
        let file =
            File::open(path).map_err(|_| ConfigError("cannot open the configuration file"))?;
        let mut bytes = Vec::new();
        file.take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ConfigError("cannot read the configuration file"))?;
        RuntimeConfig::from_json(&bytes)?
    } else {
        RuntimeConfig::default()
    };
    config.validate()?;
    if args.check_config {
        println!("Configuration is valid. No listener started; no upstream contacted.");
        return Ok(());
    }
    eprintln!(
        "EXPERIMENTAL: relay/billing migration is unfinished; do not use as a production replacement."
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        eprintln!("Listening on {}", listener.local_addr()?);
        axum::serve(
            listener,
            sub2api_server::application(config)?
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown())
        .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
