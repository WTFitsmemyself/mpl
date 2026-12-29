//! regulog proof records written by the proxy (`mpl.proof_records_dir`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{routing::post, Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;

use mpl_core::proof_record::{
    canonical_json_value, parse_json, sha256_hex, verify_record_file, CanonValue, RecordStatus,
};
use mpl_proxy::config::{MplConfig, ObservabilityConfig, ProxyConfig, TransportConfig};
use mpl_proxy::handlers;
use mpl_proxy::proxy::ProxyState;

async fn start_upstream() -> SocketAddr {
    let app = Router::new().route(
        "/*path",
        post(|Json(req): Json<Value>| async move {
            Json(json!({"jsonrpc": "2.0", "id": req["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn config(upstream: SocketAddr, dir: Option<&Path>) -> ProxyConfig {
    ProxyConfig {
        transport: TransportConfig {
            listen: "127.0.0.1:0".to_string(),
            upstream: upstream.to_string(),
            ..Default::default()
        },
        mpl: MplConfig {
            registry: "../../registry".to_string(),
            proof_records_dir: dir.map(|d| d.display().to_string()),
            ..Default::default()
        },
        observability: ObservabilityConfig {
            metrics_port: None,
            ..Default::default()
        },
        routing: vec![],
        limits: Default::default(),
    }
}

async fn start_proxy(config: ProxyConfig) -> SocketAddr {
    let state = Arc::new(ProxyState::new(config).await.unwrap());
    let app = Router::new()
        .route("/*path", axum::routing::any(handlers::proxy_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "mpl-proxy-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn records(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|rd| rd.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default()
}

fn tool_call(id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": "get_quote", "arguments": {"symbol": "VOD.L", "note": "Zürich", "limit": 1e-7}}
    })
}

#[tokio::test]
async fn writes_one_verifiable_record_per_tool_call() {
    let dir = temp_dir("records");
    let upstream = start_upstream().await;
    let proxy = start_proxy(config(upstream, Some(&dir))).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("http://{proxy}/mcp"))
        .header("X-MPL-Actor", "agent:desk-1")
        .json(&tool_call(1))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let upstream_body = resp.bytes().await.unwrap();

    // Not a tool call: no record.
    let resp = client
        .post(format!("http://{proxy}/mcp"))
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let files = records(&dir);
    assert_eq!(files.len(), 1, "{files:?}");
    let path = &files[0];
    assert_eq!(
        verify_record_file(path).unwrap().status,
        RecordStatus::Valid
    );

    let record = parse_json(&std::fs::read_to_string(path).unwrap()).unwrap();
    let id = record.get("proof_id").unwrap().as_str().unwrap();
    assert!(id.starts_with("MPL-"));
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        format!("{id}.json")
    );
    let inputs = record.get("inputs").unwrap();
    assert_eq!(
        inputs.get("kind").unwrap().as_str(),
        Some("mpl.interaction")
    );
    assert_eq!(inputs.get("tool").unwrap().as_str(), Some("get_quote"));
    assert_eq!(inputs.get("actor").unwrap().as_str(), Some("agent:desk-1"));
    assert_eq!(
        inputs.get("server").unwrap().as_str(),
        Some(upstream.to_string().as_str())
    );
    let args = tool_call(1)["params"]["arguments"].clone();
    assert_eq!(
        inputs.get("arguments_sha256").unwrap().as_str().unwrap(),
        sha256_hex(canonical_json_value(&args).unwrap().as_bytes())
    );
    let verdict = record.get("verdict").unwrap();
    assert_eq!(verdict.get("forwarded"), Some(&CanonValue::Bool(true)));
    assert_eq!(
        verdict.get("upstream_status"),
        Some(&CanonValue::Int("200".into()))
    );
    let upstream_json: Value = serde_json::from_slice(&upstream_body).unwrap();
    assert_eq!(
        verdict.get("response_sha256").unwrap().as_str().unwrap(),
        sha256_hex(canonical_json_value(&upstream_json).unwrap().as_bytes())
    );
    assert_eq!(verdict.get("closegate"), Some(&CanonValue::Null));
    assert_eq!(verdict.get("regulus"), Some(&CanonValue::Null));
    assert!(record
        .get("rule_pack_digests")
        .unwrap()
        .get("mpl.contracts")
        .and_then(CanonValue::as_str)
        .is_some_and(|d| d.len() == 64));

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn off_by_default() {
    let upstream = start_upstream().await;
    let cfg = config(upstream, None);
    assert!(cfg.mpl.proof_records_dir.is_none());
    let state = ProxyState::new(cfg).await.unwrap();
    assert!(state.proof_recorder.is_none());
}

#[tokio::test]
async fn fails_closed_when_records_cannot_be_written() {
    // Startup: the directory cannot be created.
    let blocker = temp_dir("blocker");
    std::fs::write(&blocker, "not a directory").unwrap();
    let upstream = start_upstream().await;
    assert!(ProxyState::new(config(upstream, Some(&blocker)))
        .await
        .is_err());
    std::fs::remove_file(&blocker).unwrap();

    // At run time: the directory went away and a file took its place.
    let dir = temp_dir("gone");
    let proxy = start_proxy(config(upstream, Some(&dir))).await;
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::write(&dir, "not a directory").unwrap();
    let resp = reqwest::Client::new()
        .post(format!("http://{proxy}/mcp"))
        .json(&tool_call(3))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "E-PROOF-RECORD");
    std::fs::remove_file(&dir).unwrap();
}

#[tokio::test]
async fn records_calls_that_strict_mode_blocks() {
    let dir = temp_dir("blocked");
    let upstream = start_upstream().await;
    let mut cfg = config(upstream, Some(&dir));
    cfg.mpl.mode = mpl_proxy::config::ProxyMode::Strict;
    let proxy = start_proxy(cfg).await;

    // The body does not match the SType it claims, so strict mode blocks it.
    let resp = reqwest::Client::new()
        .post(format!("http://{proxy}/mcp"))
        .header("X-MPL-SType", "org.calendar.Event.v1")
        .json(&tool_call(4))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    let files = records(&dir);
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(
        verify_record_file(&files[0]).unwrap().status,
        RecordStatus::Valid
    );
    let record = parse_json(&std::fs::read_to_string(&files[0]).unwrap()).unwrap();
    let verdict = record.get("verdict").unwrap();
    assert_eq!(verdict.get("forwarded"), Some(&CanonValue::Bool(false)));
    assert_eq!(verdict.get("upstream_status"), Some(&CanonValue::Null));
    let contract = verdict.get("contract").unwrap();
    assert_eq!(contract.get("checked"), Some(&CanonValue::Bool(true)));
    assert_eq!(contract.get("valid"), Some(&CanonValue::Bool(false)));
    assert_eq!(
        verdict.get("qom_scores_bp").unwrap().get("sf"),
        Some(&CanonValue::Int("0".into()))
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
