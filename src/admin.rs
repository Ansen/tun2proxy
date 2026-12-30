use crate::router::{ProxyRouter, RouteConfigEntry};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

/// 单条或批量添加路由请求体
#[derive(Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum PostRoutesRequest {
    Single(RouteConfigEntry),
    Batch(Vec<RouteConfigEntry>),
    Wrapped { routes: Vec<RouteConfigEntry> },
}

/// PUT /routes 原地更新请求体
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PutRouteRequest {
    src_ip: IpAddr,
    proxy: String,
    #[serde(default)]
    fwmark: Option<u32>,
    #[serde(default)]
    tun_name: Option<String>,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
}

#[derive(Clone, Default)]
pub struct AdminConfig {
    pub token: Option<String>,
}

/// Loopback-only convenience entry point. General API uses an already bound
/// listener so a bind failure is reported before the data plane starts.
pub async fn run_admin_server(listen_addr: SocketAddr, router: Arc<ProxyRouter>, shutdown: CancellationToken) -> crate::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    serve_admin_listener(listener, router, shutdown).await
}

pub async fn serve_admin_listener(listener: TcpListener, router: Arc<ProxyRouter>, shutdown: CancellationToken) -> crate::Result<()> {
    serve_admin_listener_with_config(listener, router, AdminConfig::default(), shutdown).await
}

pub async fn serve_admin_listener_with_config(
    listener: TcpListener,
    router: Arc<ProxyRouter>,
    config: AdminConfig,
    shutdown: CancellationToken,
) -> crate::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() && config.token.is_none() {
        return Err("non-loopback Admin API requires a bearer token".into());
    }
    if config
        .token
        .as_ref()
        .is_some_and(|token| token.is_empty() || token.bytes().any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control()))
    {
        return Err("invalid Admin API bearer token".into());
    }
    let budget = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            accept = listener.accept() => {
                match accept {
                    Ok((stream, peer)) => {
                        let Ok(permit) = budget.clone().try_acquire_owned() else { continue; };
                        let router = Arc::clone(&router);
                        let config = config.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let result = tokio::time::timeout(Duration::from_secs(30), handle_admin_connection_with_config(stream, router, &config)).await;
                            if !matches!(result, Ok(Ok(()))) { log::debug!("Admin request from {peer} failed or timed out"); }
                        });
                    }
                    Err(err) => { log::warn!("Admin accept error: {err}"); tokio::time::sleep(Duration::from_millis(20)).await; }
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

fn token_matches(received: &str, expected: &str) -> bool {
    let mut difference = received.len() ^ expected.len();
    for (index, byte) in expected.bytes().enumerate() {
        difference |= usize::from(byte ^ received.as_bytes().get(index).copied().unwrap_or(0));
    }
    difference == 0
}

async fn read_with_deadline(stream: &mut TcpStream, buffer: &mut [u8], deadline: tokio::time::Instant) -> std::io::Result<usize> {
    tokio::time::timeout_at(deadline, stream.read(buffer))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Admin request read timed out"))?
}

/// 处理单个 HTTP/1.1 管理请求连接
pub async fn handle_admin_connection(stream: TcpStream, router: Arc<ProxyRouter>) -> std::io::Result<()> {
    handle_admin_connection_with_config(stream, router, &AdminConfig::default()).await
}

async fn handle_admin_connection_with_config(mut stream: TcpStream, router: Arc<ProxyRouter>, config: &AdminConfig) -> std::io::Result<()> {
    const MAX_HEADER_BYTES: usize = 64 * 1024;
    const MAX_BODY_BYTES: usize = 1024 * 1024;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    let mut buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 4096];

    let (method, raw_target, header_end, content_length) = loop {
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(end)) => {
                let method = req.method.unwrap_or("").to_string();
                let path = req.path.unwrap_or("").to_string();
                if end > MAX_HEADER_BYTES {
                    return write_json_response(
                        &mut stream,
                        431,
                        "Request Header Fields Too Large",
                        &ErrorResponse {
                            error: "request headers too large".into(),
                        },
                    )
                    .await;
                }
                let mut content_len = None;
                let mut authorization = None;
                let mut invalid = false;
                for header in req.headers.iter() {
                    if header.name.eq_ignore_ascii_case("content-length") {
                        let value = std::str::from_utf8(header.value)
                            .ok()
                            .and_then(|value| value.trim().parse::<usize>().ok());
                        if content_len.is_some() || value.is_none() {
                            invalid = true;
                        }
                        content_len = value;
                    }
                    if header.name.eq_ignore_ascii_case("transfer-encoding") {
                        invalid = true;
                    }
                    if header.name.eq_ignore_ascii_case("authorization") {
                        if authorization.is_some() {
                            invalid = true;
                        }
                        authorization = std::str::from_utf8(header.value).ok();
                    }
                }
                if invalid {
                    return write_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &ErrorResponse {
                            error: "invalid HTTP framing or duplicate headers".into(),
                        },
                    )
                    .await;
                }
                if let Some(ref token) = config.token {
                    let authorized = authorization
                        .and_then(|value| value.strip_prefix("Bearer "))
                        .is_some_and(|value| token_matches(value, token));
                    if !authorized {
                        return write_json_response(
                            &mut stream,
                            401,
                            "Unauthorized",
                            &ErrorResponse {
                                error: "bearer token required".into(),
                            },
                        )
                        .await;
                    }
                }
                let content_len = content_len.unwrap_or(0);
                break (method, path, end, content_len);
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= MAX_HEADER_BYTES {
                    write_json_response(
                        &mut stream,
                        431,
                        "Request Header Fields Too Large",
                        &ErrorResponse {
                            error: "请求头过大".to_string(),
                        },
                    )
                    .await?;
                    return Ok(());
                }
            }
            Err(err) => {
                write_json_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    &ErrorResponse {
                        error: format!("无效 HTTP 请求: {err}"),
                    },
                )
                .await?;
                return Ok(());
            }
        }

        let n = read_with_deadline(&mut stream, &mut temp, deadline).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&temp[..n]);
    };

    if content_length > MAX_BODY_BYTES {
        write_json_response(
            &mut stream,
            413,
            "Payload Too Large",
            &ErrorResponse {
                error: "请求体过大".to_string(),
            },
        )
        .await?;
        return Ok(());
    }

    // 读满 Content-Length 指定的请求体
    let total_expected = header_end + content_length;
    while buf.len() < total_expected {
        let n = read_with_deadline(&mut stream, &mut temp, deadline).await?;
        if n == 0 {
            return write_json_response(
                &mut stream,
                400,
                "Bad Request",
                &ErrorResponse {
                    error: "truncated request body".into(),
                },
            )
            .await;
        }
        buf.extend_from_slice(&temp[..n]);
    }
    let body = &buf[header_end..buf.len().min(total_expected)];

    let (path, query) = split_path_and_query(&raw_target);
    dispatch_request(&mut stream, &router, &method, path, query, body).await
}

async fn dispatch_request(
    stream: &mut TcpStream,
    router: &Arc<ProxyRouter>,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    match (method, path) {
        ("GET", "/health") => write_json_response(stream, 200, "OK", &HealthResponse { status: "ok" }).await,
        ("GET", "/ready") => {
            let ready = router.is_ready();
            write_json_response(
                stream,
                if ready { 200 } else { 503 },
                if ready { "OK" } else { "Service Unavailable" },
                &HealthResponse {
                    status: if ready { "ready" } else { "not_ready" },
                },
            )
            .await
        }
        ("GET", "/stats") => {
            let stats = router.stats().await;
            write_json_response(stream, 200, "OK", &stats).await
        }
        ("GET", "/routes") => {
            let routes = router.list_routes();
            write_json_response(stream, 200, "OK", &routes).await
        }
        ("POST", "/routes") => {
            let req: PostRoutesRequest = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(err) => {
                    return write_json_response(
                        stream,
                        400,
                        "Bad Request",
                        &ErrorResponse {
                            error: format!("JSON 解析失败: {err}"),
                        },
                    )
                    .await;
                }
            };
            match req {
                PostRoutesRequest::Single(entry) => {
                    match router
                        .add_route_with_tun(&entry.proxy, entry.src_ip, entry.fwmark, entry.tun_name, entry.is_default)
                        .await
                    {
                        Ok(info) => {
                            log::info!("Admin POST /routes created src_ip={} proxy={}", info.src_ip, info.proxy);
                            write_json_response(stream, 201, "Created", &info).await
                        }
                        Err(err) => write_json_response(stream, 400, "Bad Request", &ErrorResponse { error: err.to_string() }).await,
                    }
                }
                PostRoutesRequest::Batch(items) | PostRoutesRequest::Wrapped { routes: items } => {
                    match router.add_routes_batch(items).await {
                        Ok(infos) => {
                            log::info!("Admin POST /routes batch created count={}", infos.len());
                            write_json_response(stream, 201, "Created", &infos).await
                        }
                        Err(err) => write_json_response(stream, 400, "Bad Request", &ErrorResponse { error: err.to_string() }).await,
                    }
                }
            }
        }
        ("PUT", "/routes") => {
            let req: PutRouteRequest = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(err) => {
                    return write_json_response(
                        stream,
                        400,
                        "Bad Request",
                        &ErrorResponse {
                            error: format!("JSON 解析失败: {err}"),
                        },
                    )
                    .await;
                }
            };
            match router
                .upsert_route_with_tun(req.src_ip, &req.proxy, req.fwmark, req.tun_name.as_deref())
                .await
            {
                Ok(info) => {
                    log::info!("Admin PUT /routes updated src_ip={} proxy={}", info.src_ip, info.proxy);
                    write_json_response(stream, 200, "OK", &info).await
                }
                Err(err) => write_json_response(stream, 400, "Bad Request", &ErrorResponse { error: err.to_string() }).await,
            }
        }
        ("DELETE", "/routes") => {
            let params = parse_query_params(query.unwrap_or(""));
            if let Some(ip_str) = params.get("src_ip") {
                let src_ip: IpAddr = match ip_str.parse() {
                    Ok(ip) => ip,
                    Err(err) => {
                        return write_json_response(
                            stream,
                            400,
                            "Bad Request",
                            &ErrorResponse {
                                error: format!("无效的 src_ip '{ip_str}': {err}"),
                            },
                        )
                        .await;
                    }
                };
                match router.remove_route_by_ip(src_ip).await {
                    Ok(info) => {
                        log::info!("Admin DELETE /routes removed src_ip={} proxy={}", info.src_ip, info.proxy);
                        write_json_response(stream, 200, "OK", &info).await
                    }
                    Err(err) => write_json_response(stream, 404, "Not Found", &ErrorResponse { error: err.to_string() }).await,
                }
            } else if let Some(proxy_str) = params.get("proxy") {
                match router.remove_route_by_proxy(proxy_str).await {
                    Ok(info) => {
                        log::info!("Admin DELETE /routes removed src_ip={} proxy={}", info.src_ip, info.proxy);
                        write_json_response(stream, 200, "OK", &info).await
                    }
                    Err(err) => write_json_response(stream, 404, "Not Found", &ErrorResponse { error: err.to_string() }).await,
                }
            } else {
                write_json_response(
                    stream,
                    400,
                    "Bad Request",
                    &ErrorResponse {
                        error: "DELETE /routes 需要提供 ?src_ip=... 或 ?proxy=... 参数".to_string(),
                    },
                )
                .await
            }
        }
        ("POST", "/reload") => match router.reload_from_file().await {
            Ok(report) => {
                log::info!(
                    "Admin POST /reload kept={} updated={} added={} removed={} total={}",
                    report.kept,
                    report.updated,
                    report.added,
                    report.removed,
                    report.total
                );
                write_json_response(stream, 200, "OK", &report).await
            }
            Err(err) => write_json_response(stream, 400, "Bad Request", &ErrorResponse { error: err.to_string() }).await,
        },
        _ => {
            write_json_response(
                stream,
                404,
                "Not Found",
                &ErrorResponse {
                    error: format!("未找到路由: {method} {path}"),
                },
            )
            .await
        }
    }
}

fn split_path_and_query(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw, None),
    }
}

fn parse_query_params(query: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let decoded_k = percent_decode_str(k).decode_utf8_lossy().into_owned();
        let decoded_v = percent_decode_str(v).decode_utf8_lossy().into_owned();
        map.insert(decoded_k, decoded_v);
    }
    map
}

async fn write_json_response<T: Serialize>(stream: &mut TcpStream, status: u16, reason: &str, payload: &T) -> std::io::Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{RouteInfo, RouterConfig, RouterStats};
    use std::str::FromStr;
    use tproxy_config::IpCidr;

    async fn send_http_request(addr: SocketAddr, req: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let status_line = head.lines().next().unwrap();
        let code: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
        (code, body.to_string())
    }

    #[test]
    fn route_mutations_reject_unknown_fields() {
        for body in [
            r#"{"proxy":"socks5://127.0.0.1:1080","src_ipp":"10.128.0.1"}"#,
            r#"{"routes":[],"routs":[]}"#,
            r#"[{"proxy":"socks5://127.0.0.1:1080","fwmarks":1000}]"#,
        ] {
            assert!(serde_json::from_str::<PostRoutesRequest>(body).is_err(), "accepted {body}");
        }
        let body = r#"{"proxy":"socks5://127.0.0.1:1080","src_ip":"10.128.0.1","fwmarks":1000}"#;
        assert!(serde_json::from_str::<PutRouteRequest>(body).is_err());
    }

    #[tokio::test]
    async fn admin_api_crud_and_reload_integration() {
        let temp_dir = std::env::temp_dir();
        let routes_path = temp_dir.join(format!("tun2proxy_admin_test_{}.txt", std::process::id()));
        std::fs::write(&routes_path, "socks5://u1:p1@127.0.0.1:10801\n").unwrap();

        let cfg = RouterConfig {
            routes_file: Some(routes_path.clone()),
            ip_pool: Some(IpCidr::from_str("10.128.0.0/24").unwrap()),
            fwmark_base: 1000,
            ..Default::default()
        };
        let router = Arc::new(ProxyRouter::from_file(cfg).await.unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = CancellationToken::new();
        let server_token = token.clone();
        let server_router = Arc::clone(&router);
        let server_task = tokio::spawn(async move {
            serve_admin_listener(listener, server_router, server_token).await.unwrap();
        });

        // 1. GET /health
        let (code, body) = send_http_request(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(code, 200);
        assert!(body.contains("\"ok\""));

        // 2. POST /routes 单条自动分配
        let post_body = r#"{"proxy":"socks5://alice:secret123@127.0.0.1:10802"}"#;
        let post_req = format!(
            "POST /routes HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            post_body.len(),
            post_body
        );
        let (code, body) = send_http_request(addr, &post_req).await;
        assert_eq!(code, 201);
        let created: RouteInfo = serde_json::from_str(&body).unwrap();
        assert_eq!(created.src_ip, "10.128.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(created.fwmark, 1001);
        assert!(!body.contains("secret123"), "密码必须脱敏");

        // 3. GET /routes 验证列表与脱敏
        let (code, body) = send_http_request(addr, "GET /routes HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(code, 200);
        let list: Vec<RouteInfo> = serde_json::from_str(&body).unwrap();
        assert_eq!(list.len(), 2);

        // 4. PUT /routes 原地更新上游代理
        let put_body = format!(
            r#"{{"src_ip":"{}","proxy":"socks5://bob:newpass@127.0.0.1:10803"}}"#,
            created.src_ip
        );
        let put_req = format!(
            "PUT /routes HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            put_body.len(),
            put_body
        );
        let (code, body) = send_http_request(addr, &put_req).await;
        assert_eq!(code, 200);
        let updated: RouteInfo = serde_json::from_str(&body).unwrap();
        assert_eq!(updated.src_ip, created.src_ip);
        assert_eq!(updated.fwmark, created.fwmark);
        assert!(updated.proxy.contains("10803"));

        // 5. DELETE /routes?src_ip=...
        let del_req = format!("DELETE /routes?src_ip={} HTTP/1.1\r\nHost: localhost\r\n\r\n", created.src_ip);
        let (code, _) = send_http_request(addr, &del_req).await;
        assert_eq!(code, 200);

        // 6. GET /stats 验证回收
        let (code, body) = send_http_request(addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(code, 200);
        let stats: RouterStats = serde_json::from_str(&body).unwrap();
        assert_eq!(stats.total_routes, 1);
        assert_eq!(stats.pool_allocated, 1);

        // 7. POST /reload 热重载
        std::fs::write(&routes_path, "socks5://u1:p1@127.0.0.1:10801\nsocks5://u3:p3@127.0.0.1:10804\n").unwrap();
        let (code, body) = send_http_request(addr, "POST /reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n").await;
        assert_eq!(code, 200);
        assert!(body.contains("\"kept\":1"));
        assert!(body.contains("\"added\":1"));

        token.cancel();
        server_task.await.unwrap();
        let _ = std::fs::remove_file(&routes_path);
    }
    #[tokio::test]
    async fn admin_auth_readiness_framing_and_shutdown() {
        let router = Arc::new(ProxyRouter::new(RouterConfig::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let server = tokio::spawn(serve_admin_listener_with_config(
            listener,
            router.clone(),
            AdminConfig {
                token: Some("test-token".into()),
            },
            shutdown.clone(),
        ));
        assert_eq!(
            send_http_request(addr, "GET /routes HTTP/1.1\r\nHost: localhost\r\n\r\n").await.0,
            401
        );
        let ready = "GET /ready HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\n\r\n";
        assert_eq!(send_http_request(addr, ready).await.0, 503);
        router.set_dataplane_ready(true);
        assert_eq!(send_http_request(addr, ready).await.0, 200);
        let duplicate = "POST /routes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\nx";
        assert_eq!(send_http_request(addr, duplicate).await.0, 400);
        let chunked =
            "POST /routes HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-token\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(send_http_request(addr, chunked).await.0, 400);
        let mut slow = TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"POST /routes HTTP/1.1\r\n").await.unwrap();
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut buf = [0; 8];
        assert!(matches!(slow.read(&mut buf).await, Ok(0) | Err(_)));
    }
}
