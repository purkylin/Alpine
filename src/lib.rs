pub mod dns;
pub mod proxy;
pub mod router;
pub mod stack;

#[cfg(any(target_os = "ios", target_os = "macos", test))]
mod apple;

pub mod transport;
mod vless;

mod grpc;
pub mod quic;
pub mod vision;
pub mod vmess;

#[cfg(any(target_os = "ios", target_os = "macos", test))]
fn apple_forward(engine: std::sync::Arc<proxy::Engine>) -> Option<(
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
    std::future::Ready<()>,
)> {
    let (tx, rx) = proxy::forward(engine);
    Some((tx, rx, std::future::ready(())))
}
