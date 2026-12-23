//! Delegate REALITY authentication and Vision's TLS stream transitions to MeowZ.
use crate::{
    proxy::{Outbound, Pipe, Target},
    transport::Transport,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use meowz_common::{Metadata, Network, ProxyAdapter, ProxyPacketConn};
use meowz_proxy::{TransportChain, VlessAdapter, VlessFlow, dialer::DirectDialer};
use meowz_transport::tls::{RealityConfig, TlsConfig, TlsLayer};
use std::{io, net::SocketAddr, sync::Arc};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reality {
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
}
#[derive(serde::Deserialize)]
pub enum Flow {
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}
pub(crate) struct Client(VlessAdapter);
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid VLESS Reality/Vision configuration",
    )
}
impl Client {
    pub fn build(out: &Outbound) -> io::Result<Option<Self>> {
        let Outbound::Vless {
            server,
            uuid,
            tls,
            server_name,
            transport,
            flow,
            reality,
        } = out
        else {
            return Ok(None);
        };
        if flow.is_none() && reality.is_none() {
            return Ok(None);
        }
        if !*tls || !matches!(transport, Transport::Tcp) {
            return Err(invalid());
        }
        let name = server_name.as_ref().ok_or_else(invalid)?;
        let mut config = TlsConfig::new(name.clone());
        if let Some(opts) = reality {
            let public_key: [u8; 32] = URL_SAFE_NO_PAD
                .decode(&opts.public_key)
                .map_err(|_| invalid())?
                .try_into()
                .map_err(|_| invalid())?;
            if public_key == [0; 32] || opts.short_id.len() > 16 {
                return Err(invalid());
            }
            let mut short_id = [0; 8];
            let bytes = hex::decode(&opts.short_id).map_err(|_| invalid())?;
            short_id[..bytes.len()].copy_from_slice(&bytes);
            config.reality = Some(RealityConfig {
                public_key,
                short_id,
                support_x25519_mlkem768: false,
                protocol_clock: None,
            });
        }
        let addr = server
            .parse::<http::uri::Authority>()
            .map_err(|_| invalid())?;
        let mut chain = TransportChain::empty();
        chain.push(Box::new(TlsLayer::new(&config).map_err(|_| invalid())?));
        let client = VlessAdapter::new(
            "alpine",
            addr.host().trim_matches(['[', ']']),
            addr.port_u16().ok_or_else(invalid)?,
            *uuid.as_bytes(),
            flow.as_ref().map(|_| VlessFlow::XtlsRprxVision),
            true,
            chain,
            Arc::new(DirectDialer),
        );
        Ok(Some(Self(client)))
    }
    fn metadata(t: &Target, network: Network) -> Metadata {
        let mut m = Metadata::default();
        m.network = network;
        m.dst_port = t.1;
        if let Ok(ip) = t.0.parse() {
            m.dst_ip = Some(ip)
        } else {
            m.host = t.0.as_str().into()
        }
        m
    }
    pub async fn tcp(&self, t: &Target) -> io::Result<Pipe> {
        let stream = self
            .0
            .dial_tcp(&Self::metadata(t, Network::Tcp))
            .await
            .map_err(io::Error::other)?;
        Ok(Box::new(stream))
    }
    pub async fn udp(&self, target: SocketAddr) -> io::Result<Box<dyn ProxyPacketConn>> {
        self.0
            .dial_udp(&Self::metadata(&target.into(), Network::Udp))
            .await
            .map_err(io::Error::other)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Engine;
    use meowz_proxy::vless_inbound::{
        VisionServerConn, VisionServerMode, VlessRequestCommand, read_vless_request,
    };
    use meowz_transport::reality_server::{
        RealityServer, RealityServerAccept, RealityServerConfig,
    };
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    const ID: &str = "00010203-0405-4607-8809-0a0b0c0d0e0f";
    #[tokio::test]
    async fn reality_with_vision() {
        tokio::time::timeout(Duration::from_secs(8),async{
let mut private_key=[0;32];getrandom::fill(&mut private_key).unwrap();
let public=x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key));
let l=TcpListener::bind("127.0.0.1:0").await.unwrap();
let config=serde_json::json!({"type":"vless","server":l.local_addr().unwrap(),"uuid":ID,"tls":true,"server_name":"localhost","flow":"xtls-rprx-vision","reality":{"public_key":URL_SAFE_NO_PAD.encode(public.as_bytes()),"short_id":"1234"}});
let client=Engine::new(serde_json::from_value(config).unwrap()).unwrap();
let server=RealityServer::new(&RealityServerConfig{private_key,short_ids:vec![[0x12,0x34,0,0,0,0,0,0]],server_names:["localhost".into()].into_iter().collect(),max_time_difference:None,now:None}).unwrap();
let task=tokio::spawn(async move{
let RealityServerAccept::Authenticated(mut socket)=server.accept(Box::new(l.accept().await.unwrap().0)).await.unwrap()else{panic!("not authenticated")};
let request=read_vless_request(&mut socket).await.unwrap();
assert_eq!(request.uuid,*ID.parse::<uuid::Uuid>().unwrap().as_bytes());
assert!(matches!(request.command,VlessRequestCommand::Tcp{port:443,..}));
let mut stream=VisionServerConn::new(socket,request.uuid,VisionServerMode::Tcp);
let mut data=[0;4];
stream.read_exact(&mut data).await.unwrap();
assert_eq!(&data,b"ping");
stream.write_all(b"pong").await.unwrap();
stream.flush().await.unwrap();
});
let mut s=client.connect(&Target("example.org".into(),443)).await.unwrap();
s.write_all(b"ping").await.unwrap();s.flush().await.unwrap();
let mut b=[0;4];s.read_exact(&mut b).await.unwrap();
assert_eq!(&b,b"pong");task.await.unwrap()
}).await.unwrap()
    }
}
