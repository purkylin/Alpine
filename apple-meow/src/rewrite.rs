use super::Engine;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Request, Response,
    body::{Body, Bytes, Incoming},
    http::{HeaderName, HeaderValue, Uri},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use meow_common::Metadata;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
#[path = "rewrite/script.rs"]
mod script;
const BODY_LIMIT: usize = 1024 * 1024;
type Payload = UnsyncBoxBody<Bytes, hyper::Error>;
fn full(bytes: Bytes) -> Payload {
    Full::new(bytes).map_err(|e| match e {}).boxed_unsync()
}

#[derive(Deserialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Redirect,
    MapLocal,
    RequestHeader,
    ResponseHeader,
    RequestBody,
    ResponseBody,
    RequestScript,
    ResponseScript,
}
#[derive(Deserialize)]
pub struct Rule {
    kind: Kind,
    pattern: String,
    #[serde(default)]
    field: String,
    value: String,
    #[serde(default)]
    body: bool,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    arguments: Value,
}
pub struct Compiled {
    rule: Rule,
    url: Regex,
    search: Option<Regex>,
}
pub fn compile(rules: Vec<Rule>) -> anyhow::Result<Vec<Compiled>> {
    rules
        .into_iter()
        .map(|rule| {
            let re = |s: &str| {
                regex::RegexBuilder::new(s)
                    .size_limit(256 * 1024)
                    .dfa_size_limit(128 * 1024)
                    .build()
            };
            anyhow::ensure!(!rule.pattern.is_empty());
            match rule.kind {
                Kind::Redirect => anyhow::ensure!(matches!(rule.status.unwrap_or(302), 301 | 302 | 303 | 307 | 308)),
                Kind::MapLocal => {
                    anyhow::ensure!((200..=599).contains(&rule.status.unwrap_or(200)));
                    let mut h = HeaderMap::new();
                    for (key, value) in &rule.headers {
                        anyhow::ensure!(header(&mut h, key, value).is_some());
                    }
                }
                _ => {}
            }
            let url = re(&rule.pattern)?;
            let search = if matches!(rule.kind, Kind::RequestBody | Kind::ResponseBody) {
                anyhow::ensure!(!rule.field.is_empty());
                Some(re(&rule.field)?)
            } else {
                None
            };
            Ok(Compiled { rule, url, search })
        })
        .collect()
}
fn header(h: &mut HeaderMap, key: &str, value: &str) -> Option<()> {
    let name = HeaderName::try_from(key).ok()?;
    if matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "content-encoding"
            | "trailer"
    ) {
        return None;
    }
    if value.is_empty() {
        h.remove(name);
    } else {
        h.insert(name, HeaderValue::try_from(value).ok()?);
    }
    Some(())
}
fn patch(h: &mut HeaderMap, data: &mut Option<String>, out: &Value) -> Option<()> {
    let mut next = h.clone();
    if let Some(headers) = out.get("headers") {
        for (k, v) in headers.as_object()? {
            if next
                .get(k)
                .is_some_and(|x| Some(x.as_bytes()) == v.as_str().map(str::as_bytes))
            {
                continue;
            }
            header(&mut next, k, v.as_str()?)?;
        }
    }
    if let Some(v) = out.get("body") {
        let s = v.as_str()?;
        if s.len() > BODY_LIMIT {
            return None;
        }
        *data = Some(s.to_owned());
    }
    *h = next;
    Some(())
}
fn local(out: &Value) -> Option<Response<Payload>> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = hyper::StatusCode::from_u16(
        out.get("status")
            .map_or(Some(200), |s| s.as_u64()?.try_into().ok())?,
    )
    .ok()?;
    if response.status().is_informational() {
        return None;
    }
    let mut data = None;
    patch(response.headers_mut(), &mut data, out)?;
    *response.body_mut() = full(data.unwrap_or_default().into());
    Some(response)
}
fn fields(headers: &HeaderMap) -> Value {
    Value::Object(
        headers
            .iter()
            .filter_map(|(k, v)| Some((k.to_string(), Value::String(v.to_str().ok()?.into()))))
            .collect(),
    )
}
fn replace(re: &Regex, text: &str, template: &str) -> Option<String> {
    if template.len() > 4096 {
        return None;
    }
    let mut result = String::new();
    let mut prev = 0;
    for c in re.captures_iter(text) {
        let m = c.get(0)?;
        result.push_str(&text[prev..m.start()]);
        if template.matches('$').count().saturating_mul(text.len()) > 4 * BODY_LIMIT {
            return None;
        }
        c.expand(template, &mut result);
        prev = m.end();
        if result.len() > BODY_LIMIT {
            return None;
        }
    }
    result.push_str(&text[prev..]);
    (result.len() <= BODY_LIMIT).then_some(result)
}

async fn transform(
    rules: &[&Compiled],
    h: &mut HeaderMap,
    body: &mut Payload,
    req: &mut Value,
    status: Option<u16>,
) -> anyhow::Result<Option<Response<Payload>>> {
    use Kind::*;
    let (head, content, js) = if status.is_some() {
        (ResponseHeader, ResponseBody, ResponseScript)
    } else {
        (RequestHeader, RequestBody, RequestScript)
    };
    let needs = rules
        .iter()
        .any(|r| r.rule.kind == content || (r.rule.kind == js && r.rule.body));
    // Bound aggregate body buffering across simultaneous transfers.
    static BUFFERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let mut data = None;
    let eligible = needs
        && !h.contains_key("content-encoding")
        && !h.contains_key("content-range")
        && body
            .size_hint()
            .exact()
            .is_some_and(|n| n <= BODY_LIMIT as u64);
    let permit = if eligible {
        tokio::time::timeout(std::time::Duration::from_secs(3), BUFFERS.acquire())
            .await
            .ok()
            .and_then(Result::ok)
    } else {
        None
    };
    if permit.is_some() {
        let bytes = body.collect().await?.to_bytes();
        data = std::str::from_utf8(&bytes).ok().map(str::to_owned);
        *body = full(bytes);
    }
    let mut changed = false;
    // Preserve document order across headers, body replacements and scripts.
    for compiled in rules {
        let r = &compiled.rule;
        if r.kind == head {
            header(h, &r.field, &r.value);
            continue;
        }
        if r.kind == content {
            if let Some(s) = &data
                && let Some(v) = replace(compiled.search.as_ref().unwrap(), s, &r.value)
            {
                data = Some(v);
                changed = true;
            }
            continue;
        }
        if r.kind != js || (r.body && data.is_none()) {
            continue;
        }
        let mut arg = json!({"headers":fields(h)});
        if r.body {
            arg["body"] = json!(data);
        }
        let response = if let Some(code) = status {
            arg["status"] = json!(code);
            arg
        } else {
            req["headers"] = arg["headers"].take();
            if r.body {
                req["body"] = arg["body"].take();
            } else {
                req.as_object_mut().unwrap().remove("body");
            }
            Value::Null
        };
        if let Some(out) = script::run(r.value.clone(), req.clone(), response, r.arguments.clone()).await {
            if status.is_none()
                && let Some(reply) = out.get("response").and_then(local)
            {
                return Ok(Some(reply));
            }
            if (r.body || out.get("body").is_none()) && patch(h, &mut data, &out).is_some() {
                changed |= out.get("body").is_some();
            }
        }
    }
    if changed && let Some(s) = data {
        h.insert("content-length", s.len().into());
        h.remove("etag");
        h.remove("content-md5");
        *body = full(s.into());
    }
    Ok(None)
}
fn url(host: &str, path: &str) -> String {
    format!("http://{host}{path}")
}
pub fn matches(rules: &[Compiled], prefix: &[u8]) -> bool {
    if rules.is_empty() {
        return false;
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(prefix), Ok(httparse::Status::Complete(_)))
        || req.version != Some(1)
        || req
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("upgrade"))
    {
        return false;
    }
    let Some(path) = req.path.filter(|p| p.starts_with('/')) else {
        return false;
    };
    let Some(host) = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
    else {
        return false;
    };
    let u = url(host, path);
    rules.iter().any(|r| r.url.is_match(&u))
}
async fn dispatch(
    e: Arc<Engine>,
    m: Metadata,
    req: Request<Incoming>,
    secure: Option<String>,
) -> anyhow::Result<Response<Payload>> {
    let (mut parts, incoming) = req.into_parts();
    let u = if let Some(host) = secure.as_deref() {
        let matches = |name: &str| {
            name.eq_ignore_ascii_case(host) || name.eq_ignore_ascii_case(&format!("{host}:443"))
        };
        if let Some(authority) = parts.uri.authority() {
            anyhow::ensure!(matches(authority.as_str()));
        }
        if let Some(header) = parts.headers.get("host") {
            anyhow::ensure!(matches(header.to_str()?));
        }
        anyhow::ensure!(parts.uri.authority().is_some() || parts.headers.contains_key("host"));
        anyhow::ensure!(parts.uri.scheme_str().is_none_or(|s| s == "https"));
        anyhow::ensure!(parts.method != hyper::Method::CONNECT);
        parts.headers.insert("host", HeaderValue::try_from(host)?);
        let path = parts
            .uri
            .path_and_query()
            .ok_or_else(|| anyhow::anyhow!("missing path"))?
            .as_str()
            .to_owned();
        anyhow::ensure!(path.starts_with('/'));
        parts.uri = path.parse()?;
        parts.version = hyper::Version::HTTP_11;
        format!("https://{host}{path}")
    } else {
        url(
            parts
                .headers
                .get("host")
                .ok_or_else(|| anyhow::anyhow!("missing host"))?
                .to_str()?,
            &parts.uri.to_string(),
        )
    };
    let rules: Vec<_> = e.5.iter().filter(|r| r.url.is_match(&u)).collect();
    for r in &rules {
        match r.rule.kind {
            Kind::Redirect => {
                let dest = r.url.replace(&u, r.rule.value.as_str()).into_owned();
                let uri = dest.parse::<Uri>()?;
                anyhow::ensure!(
                    matches!(uri.scheme_str(), Some("https" | "http")) && uri.host().is_some()
                );
                return Ok(Response::builder()
                    .status(r.rule.status.unwrap_or(302))
                    .header("location", dest)
                    .body(full(Bytes::new()))?);
            }
            Kind::MapLocal => {
                let mut reply = Response::builder()
                    .status(r.rule.status.unwrap_or(200))
                    .header("content-type", if r.rule.field.is_empty() {
                        "application/json"
                    } else {
                        r.rule.field.as_str()
                    })
                    .body(full(r.rule.value.clone().into()))?;
                for (k, v) in &r.rule.headers {
                    anyhow::ensure!(header(reply.headers_mut(), k, v).is_some());
                }
                return Ok(reply);
            }
            _ => {}
        }
    }
    let mut request = json!({"url":u,"method":parts.method.as_str()});
    let mut payload = incoming.boxed_unsync();
    if let Some(local) =
        transform(&rules, &mut parts.headers, &mut payload, &mut request, None).await?
    {
        return Ok(local);
    }
    request["headers"] = fields(&parts.headers);
    request.as_object_mut().unwrap().remove("body");
    if rules.iter().any(|r| {
        r.rule.kind == Kind::ResponseBody || (r.rule.kind == Kind::ResponseScript && r.rule.body)
    }) {
        parts
            .headers
            .insert("accept-encoding", HeaderValue::from_static("identity"));
    }
    parts
        .headers
        .insert("connection", HeaderValue::from_static("close"));
    let (local, mut stream) = tokio::io::duplex(32768);
    let upstream = e.clone();
    tokio::spawn(async move {
        meow_tunnel::tcp::handle_tcp_stream(upstream.0.inner(), &mut stream, m, &mut Vec::new())
            .await;
    });
    let outbound = Request::from_parts(parts, payload);
    let resp = if let Some(host) = secure {
        let tls =
            e.6.as_ref()
                .ok_or_else(|| anyhow::anyhow!("HTTPS disabled"))?
                .connect(&host, local)
                .await?;
        send(tls, outbound).await?
    } else {
        send(local, outbound).await?
    };
    let (mut parts, body) = resp.into_parts();
    let mut payload = body.boxed_unsync();
    transform(
        &rules,
        &mut parts.headers,
        &mut payload,
        &mut request,
        Some(parts.status.as_u16()),
    )
    .await?;
    Ok(Response::from_parts(parts, payload))
}
async fn send<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    req: Request<Payload>,
) -> anyhow::Result<Response<Incoming>> {
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn);
    Ok(sender.send_request(req).await?)
}
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    e: Arc<Engine>,
    stream: S,
    m: Metadata,
    prefix: Vec<u8>,
) {
    let (reader, writer) = tokio::io::split(stream);
    let io = tokio::io::join(std::io::Cursor::new(prefix).chain(reader), writer);
    serve_http(e, io, m, None, false).await;
}
pub(super) async fn serve_http<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    e: Arc<Engine>,
    stream: S,
    m: Metadata,
    secure: Option<String>,
    h2: bool,
) {
    let io = TokioIo::new(stream);
    let handler = service_fn(move |req| {
        let e = e.clone();
        let m = m.clone();
        let secure = secure.clone();
        async move {
            let mut res = dispatch(e, m, req, secure).await.unwrap_or_else(|_| {
                Response::builder()
                    .status(502)
                    .body(full(Bytes::new()))
                    .unwrap()
            });
            if h2 {
                for name in [
                    "connection",
                    "transfer-encoding",
                    "keep-alive",
                    "proxy-connection",
                    "upgrade",
                ] {
                    res.headers_mut().remove(name);
                }
            }
            Ok::<_, std::convert::Infallible>(res)
        }
    });
    if h2 {
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .max_concurrent_streams(8)
            .max_send_buf_size(65536)
            .max_header_list_size(32768)
            .serve_connection(io, handler)
            .await;
        return;
    }
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(io, handler)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    fn engine(rules: Value) -> Arc<Engine> {
        Arc::new(
            Engine::configured(
                serde_json::from_value(json!({"outbound":{"type":"direct"},"rewrites":rules}))
                    .unwrap(),
            )
            .unwrap(),
        )
    }
    async fn fetch(e: Arc<Engine>, port: u16) -> String {
        let prefix = b"GET /test HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
        assert!(matches(&e.5, &prefix));
        let (mut client, server) = tokio::io::duplex(4096);
        let m = Metadata {
            network: meow_common::Network::Tcp,
            dst_ip: Some("127.0.0.1".parse().unwrap()),
            dst_port: port,
            ..Default::default()
        };
        tokio::spawn(serve(e, server, m, prefix));
        let mut data = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_string(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        data
    }
    #[tokio::test]
    async fn ordered_module() {
        let e = engine(json!([
            {"kind":"mapLocal","pattern":"localhost","status":201,"headers":{"X-Test":"yes"},"value":"first"},
            {"kind":"redirect","pattern":"localhost","value":"https://example.org"}
        ]));
        let reply = fetch(e, 1).await;
        assert!(reply.contains("201") && reply.contains("x-test: yes") && reply.ends_with("first"));
        let e = engine(json!([
            {"kind":"requestHeader","pattern":"localhost","field":"x-id","value":"first"},
            {"kind":"requestScript","pattern":"localhost","arguments":{"tag":"!"},"value":"$done({response:{body:$request.headers['x-id']+$argument.tag}})"},
            {"kind":"requestHeader","pattern":"localhost","field":"x-id","value":"last"}
        ]));
        assert!(fetch(e, 1).await.ends_with("first!"));
    }
    #[tokio::test]
    async fn local_and_script() {
        let e = engine(json!([{"kind":"mapLocal","pattern":"localhost","value":"local"}]));
        assert!(!matches(&e.5, b"GET / HTTP/1.1\r\nHost: other\r\n\r\n"));
        assert!(fetch(e, 1).await.ends_with("local"));
        let e = engine(
            json!([{"kind":"requestScript","pattern":"localhost","value":"$done({response:{status:201,body:$request.url}})"}]),
        );
        assert!(fetch(e, 1).await.ends_with("http://localhost/test"));
    }
    #[tokio::test]
    async fn origin() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let n = conn.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).contains("x-test: yes"));
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold")
                .await
                .unwrap();
        });
        let e = engine(json!([
        {"kind":"requestHeader","pattern":"localhost","field":"x-test","value":"yes"},
        {"kind":"responseBody","pattern":"localhost","field":"old","value":"new"},
        {"kind":"responseScript","pattern":"localhost","body":true,"value":"$done({body:$response.body+'!'})"}
        ]));
        let result = fetch(e, port).await;
        assert!(result.ends_with("new!"), "{result}");
        server.await.unwrap();
    }
    #[tokio::test]
    async fn limit() {
        let e = engine(
            json!([{"kind":"responseScript","pattern":"localhost","body":true,"value":"$done({body:'ok'})"}]),
        );
        for n in [BODY_LIMIT, BODY_LIMIT + 1] {
            let mut b = full(vec![b'x'; n].into());
            transform(
                &[&e.5[0]],
                &mut HeaderMap::new(),
                &mut b,
                &mut json!({}),
                Some(200),
            )
            .await
            .unwrap();
            assert_eq!(
                b.size_hint().exact(),
                Some(if n == BODY_LIMIT { 2 } else { n as u64 })
            );
        }
    }
}
