use alpine_core::{
    proxy::{Engine, serve},
    router::FileConfig,
};
use std::{io, sync::Arc};
#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("usage: alpine <config.json>"))?;
    let cfg: FileConfig = serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|_| io::Error::other("invalid JSON configuration"))?;
    if !cfg.listen.ip().is_loopback() {
        return Err(io::Error::other("loopback listener required"));
    }
    let engine = Arc::new(Engine::configured(cfg.settings)?);
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    println!("SOCKS5 / HTTP CONNECT {}", listener.local_addr()?);
    serve(listener, engine).await
}
