use crate::browser_bridge::{constant_time_eq, generate_bridge_token};
use crate::desktop_tools::{classify_tool_risk, desktop_tool_schemas, DesktopToolRisk};
use crate::session_manager::SessionManager;
use crate::storage::{
  default_local_mcp_port, AccountRecord, AuthState, ComputerUseApprovalMode, GroupReplyStatus,
  LocalMcpServerConfig, LocalMcpStatus, McpDiscoveredToolInfo, McpServerConfig, McpTransportKind,
};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const MCP_DISCOVER_TIMEOUT: Duration = Duration::from_secs(25);
#[cfg(desktop)]
const MCP_HTTP_DISCOVER_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(desktop)]
const MCP_CALL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct DiscoveredMcpBinding {
  pub server: McpServerConfig,
  pub remote_name: String,
}

pub fn sanitize_mcp_input_schema(raw: Value) -> Value {
  let mut obj = match raw {
    Value::Object(map) => map,
    _ => serde_json::Map::new(),
  };
  obj.remove("$schema");
  if !obj.get("type").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty()) {
    obj.insert("type".to_string(), json!("object"));
  }
  if !obj.get("properties").is_some_and(|v| v.is_object()) {
    obj.insert("properties".to_string(), json!({}));
  }
  Value::Object(obj)
}

fn sanitize_ident_segment(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for ch in raw.chars() {
    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
      out.push(ch);
    } else {
      out.push('_');
    }
  }
  let trimmed = out.trim_matches('_');
  if trimmed.is_empty() {
    "item".to_string()
  } else {
    trimmed.to_string()
  }
}

pub fn build_namespaced_tool_name(
  server_id: &str,
  tool_name: &str,
  used: &mut HashMap<String, DiscoveredMcpBinding>,
) -> String {
  let sid: String = sanitize_ident_segment(server_id).chars().take(18).collect();
  let tname: String = sanitize_ident_segment(tool_name).chars().take(34).collect();
  let base = format!("mcp__{sid}__{tname}");
  if !used.contains_key(&base) {
    return base;
  }
  for idx in 2..=99 {
    let cand = format!("{base}_{idx}");
    if cand.len() <= 64 && !used.contains_key(&cand) {
      return cand;
    }
  }
  format!("mcp_{}", used.len() + 1)
}

fn parse_sse_or_json_rpc(raw_body: &str, expected_id: u64) -> Result<Value, String> {
  let trimmed = raw_body.trim();
  if trimmed.is_empty() {
    return Err("MCP HTTP 响应为空".to_string());
  }
  if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
    return Ok(val);
  }
  let mut candidate: Option<Value> = None;
  for line in trimmed.lines() {
    let l = line.trim();
    if let Some(data) = l.strip_prefix("data:") {
      let json_str = data.trim();
      if json_str.is_empty() || json_str == "[DONE]" {
        continue;
      }
      if let Ok(val) = serde_json::from_str::<Value>(json_str) {
        if val.get("id").and_then(|v| v.as_u64()) == Some(expected_id) {
          return Ok(val);
        }
        candidate = Some(val);
      }
    }
  }
  candidate.ok_or_else(|| "无法解析 MCP HTTP 响应 JSON".to_string())
}

fn extract_jsonrpc_result(resp: Value) -> Result<Value, String> {
  if let Some(err) = resp.get("error") {
    let msg = err
      .get("message")
      .and_then(|v| v.as_str())
      .unwrap_or("MCP server error");
    let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    return Err(format!("MCP 错误 ({code}): {msg}"));
  }
  Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

fn format_mcp_call_result_text(result: &Value) -> String {
  if let Some(arr) = result.get("content").and_then(|v| v.as_array()) {
    let parts: Vec<String> = arr
      .iter()
      .filter_map(|item| {
        let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("text");
        if kind == "text" {
          item.get("text").and_then(|v| v.as_str()).map(ToString::to_string)
        } else {
          Some(item.to_string())
        }
      })
      .collect();
    if !parts.is_empty() {
      let joined = parts.join("\n");
      if result.get("isError").and_then(|v| v.as_bool()) == Some(true) {
        return format!("ERROR: {joined}");
      }
      return joined;
    }
  }
  serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string())
}

struct StdioMcpSession {
  child: std::process::Child,
  stdin: Option<std::process::ChildStdin>,
  line_rx: std::sync::mpsc::Receiver<Result<String, String>>,
  next_id: u64,
  cancelled: Arc<AtomicBool>,
}

impl StdioMcpSession {
  fn write_msg(stdin: &mut std::process::ChildStdin, val: &Value) -> Result<(), String> {
    let s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    stdin.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    stdin.write_all(b"\n").map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())
  }

  fn wait_for_id(
    line_rx: &std::sync::mpsc::Receiver<Result<String, String>>,
    cancelled: &AtomicBool,
    target_id: u64,
    method: &str,
    timeout: Duration,
  ) -> Result<Value, String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
      if cancelled.load(Ordering::Relaxed) {
        return Err("MCP 操作已取消".to_string());
      }
      let now = std::time::Instant::now();
      if now >= deadline {
        return Err(format!("等待 MCP 响应超时（method={method}）"));
      }
      let slice = deadline
        .saturating_duration_since(now)
        .min(Duration::from_millis(200));
      match line_rx.recv_timeout(slice) {
        Ok(Ok(line)) => {
          let t = line.trim();
          if t.is_empty() {
            continue;
          }
          if let Ok(val) = serde_json::from_str::<Value>(t) {
            if val.get("id").and_then(|v| v.as_u64()) == Some(target_id) {
              return Ok(val);
            }
          }
        }
        Ok(Err(e)) => return Err(format!("读取 MCP 输出失败: {e}")),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
          return Err(format!("MCP 进程已退出（method={method}）"));
        }
      }
    }
  }

  fn open(
    cfg: &McpServerConfig,
    timeout: Duration,
    cancelled: Arc<AtomicBool>,
  ) -> Result<Self, String> {
    let cmd = cfg.command.trim();
    if cmd.is_empty() {
      return Err("Stdio MCP 命令不能为空".to_string());
    }
    let mut command = Command::new(cmd);
    command
      .args(&cfg.args)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::null());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      command.creation_flags(0x08000000);
    }
    let mut child = command
      .spawn()
      .map_err(|e| format!("启动 MCP 进程「{cmd}」失败: {e}"))?;

    let mut stdin = child
      .stdin
      .take()
      .ok_or_else(|| "无法打开 MCP 标准输入".to_string())?;
    let stdout = child
      .stdout
      .take()
      .ok_or_else(|| "无法打开 MCP 标准输出".to_string())?;

    let (line_tx, line_rx) = std::sync::mpsc::channel::<Result<String, String>>();
    std::thread::spawn(move || {
      let mut reader = BufReader::new(stdout);
      let mut line = String::new();
      loop {
        line.clear();
        match reader.read_line(&mut line) {
          Ok(0) => break,
          Ok(_) => {
            if line_tx.send(Ok(line.clone())).is_err() {
              break;
            }
          }
          Err(e) => {
            let _ = line_tx.send(Err(e.to_string()));
            break;
          }
        }
      }
    });

    let init_req = json!({
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": { "name": "diehao", "version": env!("CARGO_PKG_VERSION") }
      }
    });
    let notify_init = json!({
      "jsonrpc": "2.0",
      "method": "notifications/initialized"
    });

    let init_res = (|| {
      Self::write_msg(&mut stdin, &init_req)
        .map_err(|e| format!("写入 MCP initialize 失败: {e}"))?;
      let init_resp = Self::wait_for_id(&line_rx, &cancelled, 1, "initialize", timeout)?;
      let _ = extract_jsonrpc_result(init_resp)?;
      Self::write_msg(&mut stdin, &notify_init)
        .map_err(|e| format!("发送 MCP initialized 失败: {e}"))?;
      Ok::<(), String>(())
    })();

    if let Err(err) = init_res {
      drop(stdin);
      let _ = child.kill();
      let _ = child.wait();
      return Err(err);
    }

    Ok(Self {
      child,
      stdin: Some(stdin),
      line_rx,
      next_id: 2,
      cancelled,
    })
  }

  fn request(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
    let req_id = self.next_id;
    self.next_id = self.next_id.saturating_add(1);
    let req = json!({
      "jsonrpc": "2.0",
      "id": req_id,
      "method": method,
      "params": params,
    });
    let stdin = self
      .stdin
      .as_mut()
      .ok_or_else(|| "MCP 标准输入已关闭".to_string())?;
    Self::write_msg(stdin, &req).map_err(|e| format!("发送 MCP {method} 失败: {e}"))?;
    let resp = Self::wait_for_id(&self.line_rx, &self.cancelled, req_id, method, timeout)?;
    extract_jsonrpc_result(resp)
  }
}

impl Drop for StdioMcpSession {
  fn drop(&mut self) {
    self.cancelled.store(true, Ordering::Relaxed);
    drop(self.stdin.take());
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

fn stdio_jsonrpc_exchange(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
  timeout: Duration,
) -> Result<Value, String> {
  let cancelled = Arc::new(AtomicBool::new(false));
  let mut session = StdioMcpSession::open(cfg, timeout, cancelled)?;
  session.request(method, params, timeout)
}

async fn http_initialize_session(
  client: &reqwest::Client,
  cfg: &McpServerConfig,
  url: &str,
) -> Result<Option<String>, String> {
  let build_req = |rpc_body: Value, session_id: Option<&str>| {
    let mut req = client
      .post(url)
      .header(reqwest::header::CONTENT_TYPE, "application/json")
      .header(reqwest::header::ACCEPT, "application/json, text/event-stream");
    if !cfg.bearer_token.trim().is_empty() {
      req = req.bearer_auth(cfg.bearer_token.trim());
    }
    if let Some(sid) = session_id {
      if !sid.is_empty() {
        req = req.header("Mcp-Session-Id", sid);
      }
    }
    req.json(&rpc_body)
  };

  let init_resp = build_req(
    json!({
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": { "name": "diehao", "version": env!("CARGO_PKG_VERSION") }
      }
    }),
    None,
  )
  .send()
  .await
  .map_err(|e| format!("初始化 MCP HTTP 会话失败: {e}"))?;
  let init_status = init_resp.status();
  let session_id = init_resp
    .headers()
    .get("mcp-session-id")
    .and_then(|v| v.to_str().ok())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  if !init_status.is_success() {
    let err_body = init_resp.text().await.unwrap_or_default();
    return Err(format!("MCP HTTP initialize {init_status}: {err_body}"));
  }
  let _ = build_req(
    json!({
      "jsonrpc": "2.0",
      "method": "notifications/initialized",
      "params": {}
    }),
    session_id.as_deref(),
  )
  .send()
  .await;
  Ok(session_id)
}

async fn http_send_rpc(
  client: &reqwest::Client,
  cfg: &McpServerConfig,
  url: &str,
  session_id: Option<&str>,
  method: &str,
  params: Value,
) -> Result<Value, (u16, String)> {
  let mut req = client
    .post(url)
    .header(reqwest::header::CONTENT_TYPE, "application/json")
    .header(reqwest::header::ACCEPT, "application/json, text/event-stream");
  if !cfg.bearer_token.trim().is_empty() {
    req = req.bearer_auth(cfg.bearer_token.trim());
  }
  if let Some(sid) = session_id {
    if !sid.is_empty() {
      req = req.header("Mcp-Session-Id", sid);
    }
  }
  let resp = req
    .json(&json!({
      "jsonrpc": "2.0",
      "id": 2,
      "method": method,
      "params": params
    }))
    .send()
    .await
    .map_err(|e| (0u16, format!("请求 MCP HTTP 服务失败: {e}")))?;

  let status = resp.status();
  let text = resp
    .text()
    .await
    .map_err(|e| (0u16, format!("读取 MCP HTTP 响应失败: {e}")))?;
  if !status.is_success() {
    return Err((status.as_u16(), format!("MCP HTTP {status}: {text}")));
  }
  let parsed = parse_sse_or_json_rpc(&text, 2).map_err(|e| (0u16, e))?;
  extract_jsonrpc_result(parsed).map_err(|e| (0u16, e))
}

async fn http_jsonrpc_exchange(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
  timeout: Duration,
) -> Result<Value, String> {
  let url = cfg.url.trim();
  if url.is_empty() {
    return Err("HTTP MCP URL 不能为空".to_string());
  }
  let client = crate::platform::new_reqwest_client_builder()
    .connect_timeout(Duration::from_secs(8))
    .timeout(timeout)
    .build()
    .map_err(|e| format!("初始化 HTTP MCP 客户端失败: {e}"))?;

  let session_id = http_initialize_session(&client, cfg, url).await?;
  http_send_rpc(&client, cfg, url, session_id.as_deref(), method, params)
    .await
    .map_err(|(_, msg)| msg)
}

async fn mcp_jsonrpc_call(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
  timeout: Duration,
) -> Result<Value, String> {
  match cfg.transport {
    McpTransportKind::Stdio => {
      let cfg_owned = cfg.clone();
      let m_owned = method.to_string();
      tokio::task::spawn_blocking(move || {
        stdio_jsonrpc_exchange(&cfg_owned, &m_owned, params, timeout)
      })
      .await
      .map_err(|e| format!("Stdio MCP 执行异常: {e}"))?
    }
    McpTransportKind::Http => http_jsonrpc_exchange(cfg, method, params, timeout).await,
  }
}

fn extract_raw_tools(result: &Value) -> Vec<(String, String, Value)> {
  result
    .get("tools")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default()
    .into_iter()
    .filter_map(|t| {
      let name = t.get("name").and_then(|v| v.as_str())?.trim().to_string();
      if name.is_empty() {
        return None;
      }
      let desc = t
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let schema = sanitize_mcp_input_schema(
        t.get("inputSchema")
          .cloned()
          .unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
      );
      Some((name, desc, schema))
    })
    .collect()
}

pub async fn list_server_tools(cfg: &McpServerConfig) -> Result<Vec<McpDiscoveredToolInfo>, String> {
  let result = mcp_jsonrpc_call(cfg, "tools/list", json!({}), MCP_DISCOVER_TIMEOUT).await?;
  Ok(
    extract_raw_tools(&result)
      .into_iter()
      .map(|(name, description, _)| McpDiscoveredToolInfo { name, description })
      .collect(),
  )
}

#[cfg(desktop)]
pub struct McpClientPool {
  stdio_sessions: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<StdioMcpSession>>>>,
  stdio_cancel_flags: StdMutex<Vec<Arc<AtomicBool>>>,
  http_sessions: tokio::sync::Mutex<HashMap<String, String>>,
}

#[cfg(desktop)]
impl Drop for McpClientPool {
  fn drop(&mut self) {
    if let Ok(flags) = self.stdio_cancel_flags.lock() {
      for flag in flags.iter() {
        flag.store(true, Ordering::Relaxed);
      }
    }
  }
}

#[cfg(desktop)]
impl McpClientPool {
  pub fn new() -> Self {
    Self {
      stdio_sessions: tokio::sync::Mutex::new(HashMap::new()),
      stdio_cancel_flags: StdMutex::new(Vec::new()),
      http_sessions: tokio::sync::Mutex::new(HashMap::new()),
    }
  }

  fn track_cancel_flag(&self, flag: Arc<AtomicBool>) {
    if let Ok(mut flags) = self.stdio_cancel_flags.lock() {
      flags.push(flag);
    }
  }

  async fn open_and_store_stdio_session(
    &self,
    cfg: &McpServerConfig,
  ) -> Result<Arc<tokio::sync::Mutex<StdioMcpSession>>, String> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    self.track_cancel_flag(Arc::clone(&cancel_flag));
    let cfg_owned = cfg.clone();
    let session = tokio::task::spawn_blocking(move || {
      StdioMcpSession::open(&cfg_owned, MCP_DISCOVER_TIMEOUT, cancel_flag)
    })
    .await
    .map_err(|e| format!("启动 MCP「{}」异常: {e}", cfg.name))??;
    let arc = Arc::new(tokio::sync::Mutex::new(session));
    self
      .stdio_sessions
      .lock()
      .await
      .insert(cfg.id.clone(), Arc::clone(&arc));
    Ok(arc)
  }

  async fn discover_single_server(
    &self,
    srv: &McpServerConfig,
  ) -> Result<Vec<(String, String, Value)>, String> {
    match srv.transport {
      McpTransportKind::Stdio => {
        let session_arc = self.open_and_store_stdio_session(srv).await?;
        let mut guard = session_arc.lock_owned().await;
        let res = tokio::task::spawn_blocking(move || {
          guard.request("tools/list", json!({}), MCP_DISCOVER_TIMEOUT)
        })
        .await
        .map_err(|e| format!("读取 MCP「{}」工具列表异常: {e}", srv.name))?;
        match res {
          Ok(val) => Ok(extract_raw_tools(&val)),
          Err(err) => {
            self.stdio_sessions.lock().await.remove(&srv.id);
            Err(err)
          }
        }
      }
      McpTransportKind::Http => {
        let url = srv.url.trim();
        if url.is_empty() {
          return Err("HTTP MCP URL 不能为空".to_string());
        }
        let client = crate::platform::new_reqwest_client_builder()
          .connect_timeout(Duration::from_secs(8))
          .timeout(MCP_HTTP_DISCOVER_TIMEOUT)
          .build()
          .map_err(|e| format!("初始化 HTTP MCP 客户端失败: {e}"))?;
        let session_id = http_initialize_session(&client, srv, url).await?;
        if let Some(ref sid) = session_id {
          self.http_sessions.lock().await.insert(srv.id.clone(), sid.clone());
        }
        let val = http_send_rpc(
          &client,
          srv,
          url,
          session_id.as_deref(),
          "tools/list",
          json!({}),
        )
        .await
        .map_err(|(_, msg)| msg)?;
        Ok(extract_raw_tools(&val))
      }
    }
  }

  pub async fn discover_enabled_tools(
    &self,
    servers: &[McpServerConfig],
  ) -> (Vec<Value>, HashMap<String, DiscoveredMcpBinding>, Vec<String>) {
    let enabled: Vec<McpServerConfig> = servers.iter().filter(|s| s.enabled).cloned().collect();
    if enabled.is_empty() {
      return (Vec::new(), HashMap::new(), Vec::new());
    }
    let futs = enabled.into_iter().map(|srv| async move {
      let res = self.discover_single_server(&srv).await;
      (srv, res)
    });
    let results = futures_util::future::join_all(futs).await;
    let mut schemas = Vec::new();
    let mut map: HashMap<String, DiscoveredMcpBinding> = HashMap::new();
    let mut warnings = Vec::new();
    for (srv, res) in results {
      let tools = match res {
        Ok(t) => t,
        Err(err) => {
          warnings.push(format!("{}：{}", srv.name, err));
          continue;
        }
      };
      for (remote_name, description, input_schema) in tools {
        let exposed_name = build_namespaced_tool_name(&srv.id, &remote_name, &mut map);
        let safe_desc = if description.trim().is_empty() {
          format!("[MCP:{}] {}", srv.name, remote_name)
        } else {
          format!("[MCP:{}] {}", srv.name, description.trim())
        };
        let binding = DiscoveredMcpBinding {
          server: srv.clone(),
          remote_name,
        };
        schemas.push(json!({
          "type": "function",
          "function": {
            "name": exposed_name,
            "description": safe_desc,
            "parameters": input_schema,
          }
        }));
        map.insert(exposed_name, binding);
      }
    }
    (schemas, map, warnings)
  }

  pub async fn call_tool(
    &self,
    binding: &DiscoveredMcpBinding,
    arguments: Value,
  ) -> Result<String, String> {
    let params = json!({
      "name": binding.remote_name,
      "arguments": arguments,
    });
    let result = match binding.server.transport {
      McpTransportKind::Stdio => {
        let existing = self
          .stdio_sessions
          .lock()
          .await
          .get(&binding.server.id)
          .cloned();
        let session_arc = match existing {
          Some(s) => s,
          None => self.open_and_store_stdio_session(&binding.server).await?,
        };
        let mut guard = session_arc.lock_owned().await;
        let res = tokio::task::spawn_blocking(move || {
          guard.request("tools/call", params, MCP_CALL_TIMEOUT)
        })
        .await
        .map_err(|e| format!("Stdio MCP 执行异常: {e}"))?;
        if res.is_err() {
          self.stdio_sessions.lock().await.remove(&binding.server.id);
        }
        res?
      }
      McpTransportKind::Http => {
        let url = binding.server.url.trim();
        if url.is_empty() {
          return Err("HTTP MCP URL 不能为空".to_string());
        }
        let client = crate::platform::new_reqwest_client_builder()
          .connect_timeout(Duration::from_secs(8))
          .timeout(MCP_CALL_TIMEOUT)
          .build()
          .map_err(|e| format!("初始化 HTTP MCP 客户端失败: {e}"))?;
        let mut sid = self.http_sessions.lock().await.get(&binding.server.id).cloned();
        if sid.is_none() {
          sid = http_initialize_session(&client, &binding.server, url).await?;
          if let Some(ref s) = sid {
            self
              .http_sessions
              .lock()
              .await
              .insert(binding.server.id.clone(), s.clone());
          }
        }
        match http_send_rpc(
          &client,
          &binding.server,
          url,
          sid.as_deref(),
          "tools/call",
          params.clone(),
        )
        .await
        {
          Ok(val) => val,
          Err((code, msg)) if code == 400 || code == 404 => {
            let new_sid = http_initialize_session(&client, &binding.server, url).await?;
            if let Some(ref s) = new_sid {
              self
                .http_sessions
                .lock()
                .await
                .insert(binding.server.id.clone(), s.clone());
            } else {
              self.http_sessions.lock().await.remove(&binding.server.id);
            }
            http_send_rpc(
              &client,
              &binding.server,
              url,
              new_sid.as_deref(),
              "tools/call",
              params,
            )
            .await
            .map_err(|(_, e)| if e.is_empty() { msg } else { e })?
          }
          Err((_, msg)) => return Err(msg),
        }
      }
    };
    Ok(format_mcp_call_result_text(&result))
  }
}

pub fn build_openai_tool_schemas_with_mcp(
  base_schemas: &[Value],
  mcp_schemas: &[Value],
) -> Vec<Value> {
  let studio_schemas: Vec<Value> = diehao_studio_tools_to_mcp_list()
    .into_iter()
    .map(|t| {
      json!({
        "type": "function",
        "function": {
          "name": t["name"],
          "description": t["description"],
          "parameters": t["inputSchema"],
        }
      })
    })
    .collect();
  let mut combined = Vec::with_capacity(base_schemas.len() + mcp_schemas.len() + studio_schemas.len());
  combined.extend_from_slice(base_schemas);
  combined.extend_from_slice(mcp_schemas);
  combined.extend(studio_schemas);
  combined
}

pub fn desktop_tools_to_mcp_list() -> Vec<Value> {
  desktop_tool_schemas()
    .into_iter()
    .filter_map(|item| {
      let fn_obj = item.get("function")?;
      let name = fn_obj.get("name")?.as_str()?;
      let description = fn_obj.get("description").and_then(|v| v.as_str()).unwrap_or("");
      let input_schema = fn_obj
        .get("parameters")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
      Some(json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
      }))
    })
    .collect()
}

#[derive(Debug, Clone)]
struct LocalMcpTaskRecord {
  task_id: String,
  kind: String,
  provider_id: String,
  account_uuid: String,
  account_alias: String,
  group_id: String,
  user_msg_id: String,
  assistant_msg_id: String,
  expected_media_kind: Option<String>,
  prompt_hint: String,
  remote_thread_url: Option<String>,
  created_at_ms: u64,
  completed: bool,
}

type LocalMcpTaskMap = Arc<tokio::sync::Mutex<HashMap<String, LocalMcpTaskRecord>>>;

pub fn diehao_studio_tools_to_mcp_list() -> Vec<Value> {
  vec![
    json!({
      "name": "diehao_studio_list_projects",
      "description": "列出叠号创意工作台（Studio）的无限画布项目与能力池。",
      "inputSchema": { "type": "object", "properties": {} }
    }),
    json!({
      "name": "diehao_studio_create_workflow",
      "description": "在叠号创意工作台（无限画布）自动创建多节点工作流并自动排版连线，可选自动运行。节点类型支持 text/asset/ai_write/ai_image/pick_image/ai_video/export。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "name": { "type": "string", "description": "工作流项目名称。" },
          "nodes": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "key": { "type": "string" },
                "kind": { "type": "string" },
                "title": { "type": "string" },
                "prompt": { "type": "string" },
                "image_path": { "type": "string", "description": "可选，本地参考图绝对路径。" },
                "duration_secs": { "type": "number", "description": "可选，视频时长（1~600 秒）。" },
                "aspect_ratio": { "type": "string", "description": "可选，如 16:9 / 9:16 / 1:1。" },
                "candidate_count": { "type": "number" },
                "provider_id": { "type": "string" },
                "account_uuid": { "type": "string" },
                "pool_id": { "type": "string" }
              },
              "required": ["kind"]
            }
          },
          "edges": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "from": { "type": "string" },
                "to": { "type": "string" },
                "from_port": { "type": "string" },
                "to_port": { "type": "string" }
              },
              "required": ["from", "to"]
            }
          },
          "auto_run": { "type": "boolean", "description": "可选，创建后是否立即启动运行。" }
        },
        "required": ["nodes"]
      }
    }),
    json!({
      "name": "diehao_studio_run_workflow",
      "description": "启动指定的创意工作台画布项目运行。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "project_id": { "type": "string" },
          "target_node_id": { "type": "string" },
          "scope": { "type": "string", "description": "full_canvas / single_node / downstream" }
        },
        "required": ["project_id"]
      }
    }),
    json!({
      "name": "diehao_studio_get_status",
      "description": "查询指定创意工作台画布项目的节点状态与已完成产物的本地文件路径。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "project_id": { "type": "string" }
        },
        "required": ["project_id"]
      }
    }),
  ]
}

pub fn diehao_tools_to_mcp_list() -> Vec<Value> {
  let mut list = vec![
    json!({
      "name": "diehao_list_accounts",
      "description": "查询叠号中已登录的 AI 账号列表、在线状态、剩余额度与支持能力（严格脱敏，不包含 Cookie、Token 或代理凭证）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "provider_id": { "type": "string", "description": "可选，按平台筛选（如 muse、hark、cue、xiaodou、dot、external）。" },
          "only_online": { "type": "boolean", "description": "可选，为 true 时仅返回在线（未登出）账号。" }
        }
      }
    }),
    json!({
      "name": "diehao_ask_account",
      "description": "调用叠号中的指定 AI 账号（或按平台自动优选在线且额度充足的账号）发送消息并等待回复。支持传入本地附件路径（参考图/文档），以及可选的生图/生视频结构化参数（task_type / video_model / duration_secs / aspect_ratio / wait_for_media）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "prompt": { "type": "string", "description": "要发送给 AI 账号的提示词或任务描述。" },
          "account_uuid": { "type": "string", "description": "可选，精确指定账号 UUID。" },
          "alias": { "type": "string", "description": "可选，按账号别名/昵称匹配。" },
          "provider_id": { "type": "string", "description": "可选，指定平台（如 muse、hark、cue、xiaodou、dot、external）。未指定账号时自动选最优在线账号。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（最多 6 个，单文件不超过 50MB）。"
          },
          "task_type": {
            "type": "string",
            "description": "可选，任务类型：chat / image / video。设为 video 时豆包（xiaodou）将走网页版视频生成协议（chat_ability=17 / 图生视频），Cue / Muse 会自动附带时长与比例要求并追踪异步推片。"
          },
          "video_model": {
            "type": "string",
            "description": "可选，视频/生图模型标识。豆包视频支持 seedance_v2.0_mini（默认免费档）/ seedance_v2.0（Fast）/ seedance_v2.0_std（2.0）/ seedance_v2.5。"
          },
          "duration_secs": {
            "type": "integer",
            "minimum": 1,
            "maximum": 60,
            "description": "可选，目标视频时长（整数秒）。豆包支持 4~15（默认 5），Cue / Muse 支持 1~60。"
          },
          "aspect_ratio": {
            "type": "string",
            "description": "可选，画幅比例，仅支持 auto / 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9。"
          },
          "watermark_free": {
            "type": "boolean",
            "description": "可选，豆包视频是否优先尝试无水印接口下载（默认 true，不可用时自动兜底原链）。"
          },
          "wait_for_media": {
            "type": "boolean",
            "description": "可选，是否持续轮询远端会话直到异步媒体（视频/图片）落盘；当 task_type 为 video/image 时默认 true。"
          },
          "include_history": {
            "type": "boolean",
            "description": "可选，是否把本地近期聊天记录拼接到本次提示词中。传 false 原样直发 prompt；不传时 Muse 默认跟随叠号设置（默认关闭，使用 Muse 服务端自带会话记忆），外部无状态 Agent 默认开启。"
          },
          "wait_timeout_secs": {
            "type": "integer",
            "minimum": 5,
            "maximum": 600,
            "description": "可选，同步等待回复的超时整数秒数（默认 90，范围 5~600）。"
          }
        },
        "required": ["prompt"]
      }
    }),
    json!({
      "name": "diehao_start_task",
      "description": "异步提交耗时任务（如生图、文生视频、图生视频）到叠号指定账号，立即返回 task_id，后续可用 diehao_get_task(sync_remote=true) 或 diehao_sync_task 轮询进度与本地成片路径。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "prompt": { "type": "string", "description": "任务提示词。" },
          "account_uuid": { "type": "string", "description": "可选，精确指定账号 UUID。" },
          "alias": { "type": "string", "description": "可选，按账号别名匹配。" },
          "provider_id": { "type": "string", "description": "可选，指定平台，自动选最优在线账号。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（最多 6 个）。"
          },
          "task_type": {
            "type": "string",
            "description": "可选，任务类型：chat / image / video。"
          },
          "video_model": {
            "type": "string",
            "description": "可选，视频/生图模型（豆包支持 seedance_v2.0_mini / seedance_v2.0 / seedance_v2.0_std / seedance_v2.5）。"
          },
          "duration_secs": {
            "type": "integer",
            "minimum": 1,
            "maximum": 60,
            "description": "可选，目标视频时长（整数秒）。豆包支持 4~15（默认 5），Cue / Muse 支持 1~60。"
          },
          "aspect_ratio": {
            "type": "string",
            "description": "可选，画幅比例，仅支持 auto / 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9。"
          },
          "watermark_free": {
            "type": "boolean",
            "description": "可选，豆包视频是否优先尝试无水印接口下载（默认 true）。"
          },
          "include_history": {
            "type": "boolean",
            "description": "可选，是否把本地近期聊天记录拼接到本次提示词中。传 false 原样直发 prompt；不传时 Muse 默认跟随叠号设置（默认关闭，使用 Muse 服务端自带会话记忆），外部无状态 Agent 默认开启。"
          }
        },
        "required": ["prompt"]
      }
    }),
    json!({
      "name": "diehao_generate_video",
      "description": "专用视频生成工具：统一调度叠号中的 Muse / Cue / 豆包（xiaodou）账号生成文生视频或图生视频，支持模型、时长、画幅比例、参考图与无水印优先下载，自动聚合异步推片并缓存为本地 MP4 路径。默认 wait_timeout_secs=0 立即异步返回 task_id（推荐配合 diehao_get_task(sync_remote=true) 轮询，避免客户端超时）；传入 5~600 可阻塞等待成片落盘。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "prompt": { "type": "string", "description": "视频画面与动作提示词。" },
          "provider_id": { "type": "string", "description": "可选，指定视频平台：xiaodou（豆包 Seedance）/ cue（Cue MiniMax H3）/ muse（Meta Muse）。不传时自动优选可用在线视频账号。" },
          "account_uuid": { "type": "string", "description": "可选，精确指定账号 UUID。" },
          "alias": { "type": "string", "description": "可选，按账号别名匹配。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，图生视频/多图参考的本地图片绝对路径列表（最多 6 张）。"
          },
          "video_model": {
            "type": "string",
            "description": "可选，视频模型。豆包默认 seedance_v2.0_mini（免费档），可选 seedance_v2.0（Fast）/ seedance_v2.0_std（2.0）/ seedance_v2.5。"
          },
          "duration_secs": {
            "type": "integer",
            "minimum": 1,
            "maximum": 60,
            "description": "可选，视频时长（整数秒）。豆包支持 4~15（默认 5），Cue / Muse 支持 1~60。"
          },
          "aspect_ratio": {
            "type": "string",
            "description": "可选，画幅比例，仅支持 auto / 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9。"
          },
          "watermark_free": {
            "type": "boolean",
            "description": "可选，豆包视频是否优先使用无水印接口下载（默认 true）。"
          },
          "wait_timeout_secs": {
            "type": "integer",
            "minimum": 0,
            "maximum": 600,
            "description": "可选，等待成片落盘的超时整数秒数（默认 0 立即返回 task_id；传入 5~600 则持续同步等待直到视频落盘或超时）。"
          }
        },
        "required": ["prompt"]
      }
    }),
    json!({
      "name": "diehao_get_task",
      "description": "根据 task_id 查询通过 diehao_start_task / diehao_ask_account / diehao_generate_video / diehao_send_group 提交的任务状态、文本回复与已缓存媒体的本地绝对路径。传入 sync_remote=true 可主动从 Muse / Cue / 豆包（xiaodou）远端会话补拉最新异步成片并自动落盘。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "task_id": { "type": "string", "description": "任务 ID。" },
          "sync_remote": { "type": "boolean", "description": "可选，设为 true 时主动从远端会话补拉最新回复与异步生成媒体（支持 Muse / Cue / 豆包）并自动落盘。" }
        },
        "required": ["task_id"]
      }
    }),
    json!({
      "name": "diehao_sync_task",
      "description": "主动从远端会话（支持 Muse / Cue / 豆包 xiaodou）同步指定任务的最新回复与异步生成媒体（如视频/图片），自动落盘缓存并返回更新后的本地文件路径。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "task_id": { "type": "string", "description": "任务 ID。" }
        },
        "required": ["task_id"]
      }
    }),
    json!({
      "name": "diehao_list_groups",
      "description": "列出叠号中的多 Agent 群聊及其脱敏成员信息。",
      "inputSchema": {
        "type": "object",
        "properties": {}
      }
    }),
    json!({
      "name": "diehao_send_group",
      "description": "向叠号多 Agent 群聊发送消息并触发群内成员协作回复。wait_timeout_secs=0 时立即异步返回 task_id。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "content": { "type": "string", "description": "发送给群聊的消息内容。" },
          "group_id": { "type": "string", "description": "可选，群聊 ID。" },
          "group_name": { "type": "string", "description": "可选，按群聊名称匹配。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（最多 6 个）。"
          },
          "wait_timeout_secs": { "type": "number", "description": "可选，等待群聊回复的超时秒数（默认 90，范围 0~600；0 表示异步返回 task_id）。" }
        },
        "required": ["content"]
      }
    }),
    json!({
      "name": "diehao_list_notes",
      "description": "搜索或列出叠号笔记本中的笔记条目。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "query": { "type": "string", "description": "可选，关键词过滤（匹配标题、内容、标签）。" },
          "limit": { "type": "number", "description": "可选，返回数量上限（默认 20，最大 100）。" }
        }
      }
    }),
    json!({
      "name": "diehao_upsert_note",
      "description": "新建或更新叠号笔记本中的一条笔记（可用于跨 Agent 共享记忆与上下文）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "id": { "type": "string", "description": "可选，指定要更新的笔记 ID；为空则新建。" },
          "title": { "type": "string", "description": "笔记标题。" },
          "content": { "type": "string", "description": "笔记正文（支持 Markdown）。" },
          "tags": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，标签列表。"
          },
          "pinned": { "type": "boolean", "description": "可选，是否置顶。" }
        },
        "required": ["title", "content"]
      }
    }),
  ];
  list.extend(diehao_studio_tools_to_mcp_list());
  list
}

fn now_epoch_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn account_capabilities_for_provider(pid: &str) -> Vec<&'static str> {
  match pid {
    "muse" => vec!["text", "image_gen", "video_gen", "attachment"],
    "hark" => vec!["text", "image_gen", "attachment"],
    "cue" => vec!["text", "image_gen", "video_gen", "attachment"],
    "xiaodou" => vec!["text", "image_gen", "video_gen", "attachment"],
    "dot" => vec!["text", "image_gen", "attachment"],
    "external" => vec!["text", "attachment"],
    _ => vec!["text"],
  }
}

fn supports_video_gen_provider(pid: &str) -> bool {
  matches!(pid, "muse" | "cue" | "xiaodou")
}

fn supports_direct_chat_provider(pid: &str) -> bool {
  matches!(pid, "muse" | "hark" | "cue" | "xiaodou" | "dot" | "external")
}

fn sanitize_account_for_mcp(acc: &AccountRecord, provider_name: &str) -> Value {
  let pid = acc.provider_id.as_str();
  let auth_state = match acc.auth_state {
    AuthState::Authenticated => "logged_in",
    AuthState::LoggedOut => "logged_out",
    AuthState::Unknown => "unknown",
  };
  let quota_summary = acc
    .quota_text
    .clone()
    .unwrap_or_default();
  let quota_detail = acc.quota_detail.as_ref().map(|d| serde_json::to_value(d).unwrap_or(Value::Null));
  json!({
    "provider_id": pid,
    "provider_name": provider_name,
    "account_uuid": acc.uuid,
    "alias": acc.alias,
    "auth_state": auth_state,
    "quota_summary": quota_summary,
    "quota_percent": acc.quota_percent,
    "quota_detail": quota_detail,
    "supports_direct_chat": supports_direct_chat_provider(pid),
    "capabilities": account_capabilities_for_provider(pid),
  })
}

fn resolve_target_account<'a>(
  accounts: &'a [AccountRecord],
  account_uuid: Option<&str>,
  alias: Option<&str>,
  provider_id: Option<&str>,
  video_only: bool,
) -> Result<&'a AccountRecord, String> {
  let provider_filter = provider_id.map(str::trim).filter(|p| !p.is_empty());
  if let Some(pf) = provider_filter {
    if video_only && !supports_video_gen_provider(&pf.to_ascii_lowercase()) {
      return Err(format!(
        "平台「{pf}」暂不支持视频生成，请选择 muse / cue / xiaodou"
      ));
    }
  }
  if let Some(uid) = account_uuid.map(str::trim).filter(|s| !s.is_empty()) {
    let acc = accounts
      .iter()
      .find(|a| a.uuid == uid)
      .ok_or_else(|| format!("未找到 UUID 为「{uid}」的账号"))?;
    if let Some(pf) = provider_filter {
      if !acc.provider_id.as_str().eq_ignore_ascii_case(pf) {
        return Err(format!(
          "账号「{}」所属平台为「{}」，与指定的 provider_id「{pf}」不一致",
          acc.alias,
          acc.provider_id.as_str()
        ));
      }
    }
    if acc.auth_state != AuthState::Authenticated {
      return Err(format!("账号「{}」尚未完成登录授权（状态非在线），请先在叠号中登录", acc.alias));
    }
    if video_only && !supports_video_gen_provider(acc.provider_id.as_str()) {
      return Err(format!(
        "账号「{}」所属平台「{}」暂不支持视频生成（支持 muse / cue / xiaodou）",
        acc.alias,
        acc.provider_id.as_str()
      ));
    }
    return Ok(acc);
  }
  if let Some(name) = alias.map(str::trim).filter(|s| !s.is_empty()) {
    let lower = name.to_lowercase();
    let matches_provider = |a: &&AccountRecord| -> bool {
      provider_filter
        .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
        .unwrap_or(true)
    };
    let found = accounts
      .iter()
      .filter(|a| matches_provider(a) && a.auth_state == AuthState::Authenticated)
      .find(|a| a.alias.to_lowercase() == lower)
      .or_else(|| {
        accounts
          .iter()
          .filter(|a| matches_provider(a) && a.auth_state == AuthState::Authenticated)
          .find(|a| a.alias.to_lowercase().contains(&lower))
      })
      .ok_or_else(|| {
        if let Some(pf) = provider_filter {
          format!("未在平台「{pf}」找到别名匹配「{name}」的在线账号")
        } else {
          format!("未找到别名匹配「{name}」的在线账号")
        }
      })?;
    if video_only && !supports_video_gen_provider(found.provider_id.as_str()) {
      return Err(format!(
        "账号「{}」所属平台「{}」暂不支持视频生成（支持 muse / cue / xiaodou）",
        found.alias,
        found.provider_id.as_str()
      ));
    }
    return Ok(found);
  }
  let mut candidates: Vec<&AccountRecord> = accounts
    .iter()
    .filter(|a| {
      if video_only {
        supports_video_gen_provider(a.provider_id.as_str())
      } else {
        supports_direct_chat_provider(a.provider_id.as_str())
      }
    })
    .filter(|a| {
      provider_filter
        .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
        .unwrap_or(true)
    })
    .filter(|a| a.auth_state == AuthState::Authenticated)
    .collect();
  if candidates.is_empty() {
    return Err(if video_only {
      "未找到可用的在线视频账号，请先在叠号中登录 Muse / Cue / 豆包账号".to_string()
    } else {
      "未找到可用的在线账号，请先在叠号中登录账号".to_string()
    });
  }
  candidates.sort_by_key(|a| a.quota_percent.unwrap_or(50));
  Ok(candidates[0])
}

fn parse_strict_u64_param(args: &Value, key: &str) -> Result<Option<u64>, String> {
  let Some(v) = args.get(key) else {
    return Ok(None);
  };
  if v.is_null() {
    return Ok(None);
  }
  v.as_u64()
    .map(Some)
    .ok_or_else(|| format!("参数 {key} 必须是非负整数"))
}

fn parse_strict_bool_param(args: &Value, key: &str) -> Result<Option<bool>, String> {
  let Some(v) = args.get(key) else {
    return Ok(None);
  };
  if v.is_null() {
    return Ok(None);
  }
  v.as_bool()
    .map(Some)
    .ok_or_else(|| format!("参数 {key} 必须是布尔值"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ValidatedDirectWaitParams {
  requested_wait_secs: Option<u64>,
  wait_for_media: bool,
  include_history: Option<bool>,
}

fn validate_mcp_direct_wait_params(
  tool_name: &str,
  args: &Value,
  video_only: bool,
  expected_media_kind: Option<&str>,
) -> Result<ValidatedDirectWaitParams, String> {
  let requested_wait_secs = parse_strict_u64_param(args, "wait_timeout_secs")?;
  if let Some(secs) = requested_wait_secs {
    if tool_name == "diehao_ask_account" {
      if !(5..=600).contains(&secs) {
        return Err(format!(
          "参数 wait_timeout_secs 超出范围（5~600 秒），当前传入 {secs}"
        ));
      }
    } else if secs != 0 && !(5..=600).contains(&secs) {
      return Err(format!(
        "参数 wait_timeout_secs 超出范围（必须为 0 或 5~600 秒），当前传入 {secs}"
      ));
    }
  }
  let wait_for_media = parse_strict_bool_param(args, "wait_for_media")?
    .unwrap_or(video_only || expected_media_kind.is_some());
  let include_history = parse_strict_bool_param(args, "include_history")?
    .or(if video_only { Some(false) } else { None });
  Ok(ValidatedDirectWaitParams {
    requested_wait_secs,
    wait_for_media,
    include_history,
  })
}

fn validate_mcp_group_wait_params(args: &Value) -> Result<u64, String> {
  let secs = parse_strict_u64_param(args, "wait_timeout_secs")?.unwrap_or(90);
  if secs > 600 {
    return Err(format!(
      "参数 wait_timeout_secs 超出范围（0~600 秒），当前传入 {secs}"
    ));
  }
  Ok(secs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirectTaskState {
  is_refusal: bool,
  waiting_async_media: bool,
  done: bool,
  turn_done: bool,
  phase: &'static str,
}

#[allow(clippy::too_many_arguments)]
fn compute_direct_task_state(
  any_in_flight: bool,
  effective_status: GroupReplyStatus,
  expected_media_kind: Option<&str>,
  local_media_ready: bool,
  media_cache_failed: bool,
  cancelled: bool,
  submission_unknown: bool,
  merged_content: &str,
) -> DirectTaskState {
  // Normal chat (expected_media_kind == None) or in-flight streaming MUST NEVER be classified
  // as a media refusal or cause early termination on keywords in prose.
  let is_refusal = !any_in_flight
    && expected_media_kind.is_some()
    && !local_media_ready
    && is_terminal_media_refusal(merged_content);
  let waiting_async_media = !cancelled
    && !submission_unknown
    && !any_in_flight
    && effective_status == GroupReplyStatus::Done
    && expected_media_kind.is_some()
    && !local_media_ready
    && !is_refusal;
  let turn_done = !any_in_flight;
  let done = turn_done && !waiting_async_media;
  let phase = if cancelled {
    "cancelled"
  } else if effective_status == GroupReplyStatus::NeedsAuth {
    "auth_required"
  } else if submission_unknown {
    "submission_unknown"
  } else if effective_status == GroupReplyStatus::Error {
    "failed"
  } else if matches!(effective_status, GroupReplyStatus::Queued | GroupReplyStatus::Sending) {
    "submitting"
  } else if any_in_flight {
    "rendering"
  } else if is_refusal {
    "refused"
  } else if media_cache_failed {
    "downloading"
  } else if waiting_async_media {
    "rendering"
  } else {
    "completed"
  };
  DirectTaskState {
    is_refusal,
    waiting_async_media,
    done,
    turn_done,
    phase,
  }
}

fn should_return_direct_wait_loop(
  phase: &str,
  done: bool,
  turn_done: bool,
  wait_for_media: bool,
  local_media_ready: bool,
  waiting_async_media: bool,
) -> bool {
  let is_terminal = matches!(
    phase,
    "completed" | "refused" | "auth_required" | "failed" | "cancelled" | "submission_unknown"
  );
  if is_terminal {
    true
  } else if !wait_for_media {
    turn_done
  } else {
    done && (local_media_ready || !waiting_async_media)
  }
}

fn is_network_or_unc_path(path: &std::path::Path) -> bool {
  let raw = path.to_string_lossy();
  let low = raw.to_ascii_lowercase();
  if low.starts_with(r"\\?\unc\") || low.starts_with(r"\\.\unc\") {
    return true;
  }
  if low.starts_with(r"\\?\") || low.starts_with(r"\\.\") {
    return false;
  }
  raw.starts_with(r"\\") || raw.starts_with("//")
}

fn redact_mcp_json_value(val: &mut Value) {
  match val {
    Value::Object(map) => {
      for (k, v) in map.iter_mut() {
        // Only exempt validated local file paths (never URLs) so every other field
        // — including mime_type, kind, name, content, error, replies — is redacted.
        if k.as_str() == "local_path" {
          if let Value::String(s) = v {
            if !s.contains("://") {
              continue;
            }
          }
        }
        redact_mcp_json_value(v);
      }
    }
    Value::Array(arr) => {
      for item in arr.iter_mut() {
        redact_mcp_json_value(item);
      }
    }
    Value::String(s) => {
      let cleaned = crate::protocol_client::redact_sensitive_text(s);
      if cleaned != *s {
        *s = cleaned;
      }
    }
    _ => {}
  }
}

fn parse_generation_options_from_mcp_args(
  args: &Value,
  force_video: bool,
  resolved_provider_id: Option<&str>,
) -> Result<Option<crate::protocol_client::DirectGenerationOptions>, String> {
  let task_type = if force_video {
    Some("video".to_string())
  } else if let Some(raw_tt) = args.get("task_type") {
    if raw_tt.is_null() {
      None
    } else {
      let s = raw_tt
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "参数 task_type 必须为字符串（chat / image / video）".to_string())?;
      let low = s.to_ascii_lowercase();
      if !matches!(low.as_str(), "chat" | "image" | "image_gen" | "video" | "video_gen") {
        return Err(format!(
          "不支持的 task_type「{s}」，仅支持 chat / image / video"
        ));
      }
      Some(low)
    }
  } else {
    None
  };
  let is_video = force_video
    || task_type
      .as_deref()
      .is_some_and(|t| matches!(t, "video" | "video_gen"));
  let video_model = if let Some(v) = args.get("video_model") {
    if v.is_null() {
      None
    } else {
      let s = v
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "参数 video_model 必须为非空字符串".to_string())?;
      Some(s.to_string())
    }
  } else {
    None
  };
  let duration_secs = match parse_strict_u64_param(args, "duration_secs")? {
    Some(d) => {
      if d == 0 || d > 60 {
        return Err(format!("参数 duration_secs 超出范围（1~60 秒），当前传入 {d}"));
      }
      Some(d as u32)
    }
    None => None,
  };
  let aspect_ratio = if let Some(v) = args.get("aspect_ratio") {
    if v.is_null() {
      None
    } else {
      let s = v
        .as_str()
        .map(str::trim)
        .ok_or_else(|| "参数 aspect_ratio 必须为字符串".to_string())?;
      crate::protocol_client::DirectGenerationOptions::validate_aspect_ratio(s)?
    }
  } else {
    None
  };
  let watermark_free = if let Some(v) = args.get("watermark_free") {
    if v.is_null() {
      None
    } else {
      Some(
        v.as_bool()
          .ok_or_else(|| "参数 watermark_free 必须为布尔值".to_string())?,
      )
    }
  } else {
    None
  };
  if is_video && resolved_provider_id == Some("xiaodou") {
    crate::protocol_xiaodou::validate_doubao_video_model(video_model.as_deref())?;
    crate::protocol_xiaodou::validate_doubao_video_duration(duration_secs)?;
  }
  if task_type.is_none()
    && video_model.is_none()
    && duration_secs.is_none()
    && aspect_ratio.is_none()
    && watermark_free.is_none()
  {
    return Ok(None);
  }
  Ok(Some(crate::protocol_client::DirectGenerationOptions {
    task_type,
    video_model,
    duration_secs,
    aspect_ratio,
    watermark_free,
    wait_for_media: None,
  }))
}

pub(crate) fn is_terminal_media_refusal(text: &str) -> bool {
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return false;
  }
  if [
    "不可用于创作",
    "升级正式订阅",
    "免费体验套餐",
    "订阅标准套餐专属能力",
    "免费次数已用完",
    "免费额度已用完",
    "额度已用完",
    "次数已用完",
    "视频生成额度已用完",
    "畅享更多额度",
    "视频生成失败",
    "内容未通过",
    "审核未通过",
    "回复“我同意”",
    "回复\"我同意\"",
    "需要你确认一次",
    "触发网关拦截",
    "触发网关风控",
    "触发频率限制",
  ]
  .iter()
  .any(|kw| trimmed.contains(kw))
  {
    return true;
  }
  (trimmed.contains("请开通订阅") || trimmed.contains("开通订阅畅享"))
    && !trimmed.contains("无需开通订阅")
}

fn collect_direct_turn_messages<'a>(
  messages: &'a [crate::storage::GroupChatMessage],
  user_msg_id: &str,
  assistant_msg_id: &str,
) -> Vec<&'a crate::storage::GroupChatMessage> {
  let Some(start_idx) = messages.iter().position(|m| m.id == assistant_msg_id) else {
    return Vec::new();
  };
  let assistant_remote_id = messages[start_idx].remote_id.as_deref();
  let user_remote_id = if user_msg_id.is_empty() {
    None
  } else {
    messages
      .iter()
      .find(|m| m.id == user_msg_id)
      .and_then(|m| m.remote_id.as_deref())
  };
  let belongs_to_this_turn = |rid: &str| -> bool {
    rid == assistant_msg_id
      || (!user_msg_id.is_empty() && rid == user_msg_id)
      || assistant_remote_id.is_some_and(|arid| rid == arid)
      || user_remote_id.is_some_and(|urid| rid == urid)
  };
  let mut out = Vec::new();
  let mut saw_next_user = false;
  for m in &messages[start_idx..] {
    if m.role == "user" {
      saw_next_user = true;
      continue;
    }
    if !saw_next_user {
      if let Some(ref rt) = m.reply_to_id {
        if !rt.trim().is_empty() && !belongs_to_this_turn(rt.trim()) {
          continue;
        }
      }
      out.push(m);
    } else if let Some(ref rt) = m.reply_to_id {
      if !rt.trim().is_empty() && belongs_to_this_turn(rt.trim()) {
        out.push(m);
      }
    }
  }
  out
}

fn merge_turn_media_attachments(
  turn_msgs: &[&crate::storage::GroupChatMessage],
) -> Vec<crate::storage::GroupMediaAttachment> {
  let mut out: Vec<crate::storage::GroupMediaAttachment> = Vec::new();
  for msg in turn_msgs {
    for item in &msg.media {
      let item_key = SessionManager::cue_media_stable_key(item);
      let existing_pos = out.iter().position(|prev| {
        SessionManager::cue_media_stable_key(prev) == item_key
          || (item.local_path.is_some() && prev.local_path == item.local_path)
      });
      if let Some(pos) = existing_pos {
        if out[pos].local_path.is_none() && item.local_path.is_some() {
          out[pos] = item.clone();
        }
      } else {
        out.push(item.clone());
      }
    }
  }
  out
}

fn detect_image_magic_mime(bytes: &[u8]) -> Option<&'static str> {
  if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
    Some("image/png")
  } else if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
    Some("image/jpeg")
  } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
    Some("image/webp")
  } else if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
    Some("image/gif")
  } else if bytes.len() >= 2 && bytes.starts_with(b"BM") {
    Some("image/bmp")
  } else {
    None
  }
}

async fn load_local_attachments_for_mcp(
  args: &Value,
  image_only: bool,
) -> Result<Option<Vec<crate::protocol_client::DirectUploadAttachment>>, String> {
  let Some(arr) = args.get("attachment_paths").and_then(|v| v.as_array()) else {
    return Ok(None);
  };
  if arr.is_empty() {
    return Ok(None);
  }
  if arr.len() > 6 {
    return Err("单次最多附加 6 个文件".to_string());
  }
  let mut out = Vec::with_capacity(arr.len());
  let mut meta_total_bytes: u64 = 0;
  let mut actual_total_bytes: u64 = 0;
  for item in arr {
    let raw_path = item
      .as_str()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "attachment_paths 中包含空路径".to_string())?;
    let path = std::path::Path::new(raw_path);
    if is_network_or_unc_path(path) {
      return Err(format!("禁止读取网络共享/UNC 路径附件: {raw_path}"));
    }
    if !path.is_absolute() {
      return Err(format!("附件路径必须为本机绝对路径: {raw_path}"));
    }
    if path
      .components()
      .any(|c| matches!(c, std::path::Component::ParentDir))
    {
      return Err(format!("附件路径不允许包含目录跳转（..）: {raw_path}"));
    }
    let canon = tokio::fs::canonicalize(path)
      .await
      .map_err(|e| format!("无法规范化附件路径「{raw_path}」: {e}"))?;
    if is_network_or_unc_path(&canon) {
      return Err(format!("禁止通过符号链接/挂载点读取网络共享路径附件: {raw_path}"));
    }
    let meta = tokio::fs::metadata(&canon)
      .await
      .map_err(|e| format!("读取附件元数据失败: {e}"))?;
    if !meta.is_file() {
      return Err(format!("附件文件不存在或不是普通文件: {raw_path}"));
    }
    if meta.len() > 50 * 1024 * 1024 {
      return Err(format!("附件超过 50MB 单文件上限: {raw_path}"));
    }
    meta_total_bytes = meta_total_bytes.saturating_add(meta.len());
    if meta_total_bytes > 60 * 1024 * 1024 {
      return Err("所有附件总大小超过 60MB 上限".to_string());
    }
    let bytes = tokio::fs::read(&canon)
      .await
      .map_err(|e| format!("读取附件失败: {e}"))?;
    let actual_len = bytes.len() as u64;
    if actual_len > 50 * 1024 * 1024 {
      return Err(format!("附件实际读取体积超过 50MB 单文件上限: {raw_path}"));
    }
    actual_total_bytes = actual_total_bytes.saturating_add(actual_len);
    if actual_total_bytes > 60 * 1024 * 1024 {
      return Err("所有附件实际读取总大小超过 60MB 上限".to_string());
    }
    let name = canon
      .file_name()
      .and_then(|s| s.to_str())
      .unwrap_or("attachment")
      .to_string();
    let mime_type = if image_only {
      detect_image_magic_mime(&bytes)
        .ok_or_else(|| format!("视频参考图仅支持有效图片文件（PNG/JPEG/WebP/GIF/BMP），文件「{name}」内容校验未通过"))?
        .to_string()
    } else {
      detect_image_magic_mime(&bytes)
        .map(ToString::to_string)
        .unwrap_or_else(|| SessionManager::mime_from_cache_filename(&name).to_string())
    };
    let size = bytes.len();
    let data_base64 = tokio::task::spawn_blocking(move || {
      base64::engine::general_purpose::STANDARD.encode(&bytes)
    })
    .await
    .map_err(|e| format!("附件编码失败: {e}"))?;
    out.push(crate::protocol_client::DirectUploadAttachment {
      name,
      mime_type,
      data_base64,
      size,
      local_path: None,
      extracted_text: None,
    });
  }
  Ok(Some(out))
}

fn is_reply_in_flight(status: GroupReplyStatus) -> bool {
  matches!(
    status,
    GroupReplyStatus::Queued
      | GroupReplyStatus::Sending
      | GroupReplyStatus::Streaming
      | GroupReplyStatus::Reconciling
  )
}

fn status_to_str(status: GroupReplyStatus) -> &'static str {
  match status {
    GroupReplyStatus::Queued => "queued",
    GroupReplyStatus::Sending => "sending",
    GroupReplyStatus::Streaming => "streaming",
    GroupReplyStatus::Reconciling => "reconciling",
    GroupReplyStatus::WaitingApproval => "waiting_approval",
    GroupReplyStatus::Done => "done",
    GroupReplyStatus::NeedsAuth => "needs_auth",
    GroupReplyStatus::Error => "error",
  }
}

fn media_items_to_mcp_json_with_dir(
  cache_dir: Option<&std::path::Path>,
  media: &[crate::storage::GroupMediaAttachment],
) -> (Vec<Value>, Vec<bool>) {
  let mut items = Vec::with_capacity(media.len());
  let mut local_ready_flags = Vec::with_capacity(media.len());
  for m in media {
    let local_abs = m.local_path.as_deref().and_then(|lp| {
      let clean_lp = lp.trim();
      if clean_lp.is_empty() {
        return None;
      }
      let p = cache_dir?.join(clean_lp);
      std::fs::metadata(&p)
        .ok()
        .filter(|md| md.is_file() && md.len() > 0)
        .map(|_| p.to_string_lossy().into_owned())
    });
    let local_ready = local_abs.is_some();
    local_ready_flags.push(local_ready);
    // P0 security redaction: NEVER return signed CDN query parameters or credentials via MCP
    let remote_source = crate::protocol_client::sanitize_url_for_mcp(&m.url);
    let cache_error = if !local_ready {
      Some("远端媒体尚未落盘或本地缓存失败，可调用 diehao_sync_task 重试")
    } else {
      None
    };
    let safe_name = m
      .name
      .as_deref()
      .map(crate::protocol_client::redact_sensitive_text);
    items.push(json!({
      "kind": m.kind,
      "name": safe_name,
      "mime_type": m.mime_type,
      "remote_source": remote_source,
      "local_path": local_abs,
      "local_ready": local_ready,
      "cache_error": cache_error,
      "size_bytes": m.size_bytes,
    }));
  }
  (items, local_ready_flags)
}

fn media_items_to_mcp_json(
  app: &AppHandle,
  media: &[crate::storage::GroupMediaAttachment],
) -> Vec<Value> {
  let cache_dir = app
    .path()
    .app_data_dir()
    .ok()
    .map(|d| d.join("media_cache"));
  media_items_to_mcp_json_with_dir(cache_dir.as_deref(), media).0
}

fn prune_mcp_task_map(map: &mut HashMap<String, LocalMcpTaskRecord>, max_entries: usize) {
  if map.len() <= max_entries {
    return;
  }
  // ONLY evict completed tasks so active (>100) incomplete / media tasks remain
  // queryable via diehao_get_task / diehao_sync_task.
  let mut completed_entries: Vec<(String, u64)> = map
    .iter()
    .filter(|(_, v)| v.completed)
    .map(|(k, v)| (k.clone(), v.created_at_ms))
    .collect();
  completed_entries.sort_by_key(|(_, ts)| *ts);
  let drop_n = map.len().saturating_sub(max_entries);
  for (k, _) in completed_entries.into_iter().take(drop_n) {
    map.remove(&k);
  }
  // Hard safety ceiling only if >2048 runaway non-media incomplete tasks accumulate;
  // NEVER evict active media tasks.
  const HARD_CEILING: usize = 2048;
  if map.len() > HARD_CEILING {
    let mut non_media_active: Vec<(String, u64)> = map
      .iter()
      .filter(|(_, v)| v.expected_media_kind.is_none())
      .map(|(k, v)| (k.clone(), v.created_at_ms))
      .collect();
    non_media_active.sort_by_key(|(_, ts)| *ts);
    let drop_hard = map.len().saturating_sub(HARD_CEILING);
    for (k, _) in non_media_active.into_iter().take(drop_hard) {
      map.remove(&k);
    }
  }
}

async fn store_mcp_task(tasks: &LocalMcpTaskMap, rec: LocalMcpTaskRecord) {
  let mut guard = tasks.lock().await;
  guard.insert(rec.task_id.clone(), rec);
  prune_mcp_task_map(&mut guard, 100);
}

async fn mark_mcp_task_completed(tasks: &LocalMcpTaskMap, task_id: &str, completed: bool) {
  let mut guard = tasks.lock().await;
  if let Some(rec) = guard.get_mut(task_id) {
    rec.completed = completed;
  }
}

async fn update_mcp_task_remote_thread_url(
  tasks: &LocalMcpTaskMap,
  task_id: &str,
  remote_thread_url: Option<String>,
) -> Option<String> {
  let mut guard = tasks.lock().await;
  if let Some(rec) = guard.get_mut(task_id) {
    if let Some(url) = remote_thread_url.filter(|s| !s.trim().is_empty()) {
      rec.remote_thread_url = Some(url);
    }
    return rec.remote_thread_url.clone();
  }
  remote_thread_url
}

async fn snapshot_task_result(
  app: &AppHandle,
  mgr: &SessionManager,
  rec: &LocalMcpTaskRecord,
) -> Value {
  if rec.kind == "direct" {
    let (all_msgs, binding) = mgr
      .get_direct_task_messages_and_binding(&rec.provider_id, &rec.account_uuid, &rec.assistant_msg_id)
      .await;
    let turn_msgs = collect_direct_turn_messages(&all_msgs, &rec.user_msg_id, &rec.assistant_msg_id);
    let cache_dir = app.path().app_data_dir().ok().map(|d| d.join("media_cache"));
    let exec_account = binding
      .as_ref()
      .and_then(|b| b.executed_account_uuid.as_ref())
      .filter(|u| u.as_str() != rec.account_uuid.as_str())
      .map(|u| {
        json!({
          "provider_id": binding.as_ref().and_then(|b| b.executed_provider_id.as_ref()).map(|p| p.as_str()).unwrap_or(&rec.provider_id),
          "account_uuid": u,
          "alias": binding.as_ref().and_then(|b| b.executed_account_alias.as_deref()),
        })
      });
    let remote_bound = rec.remote_thread_url.is_some()
      || binding
        .as_ref()
        .is_some_and(|b| b.remote_thread_url.is_some() || b.remote_conversation_id.is_some());
    let cancelled = binding.as_ref().is_some_and(|b| b.cancelled);
    let submission_unknown = binding.as_ref().is_some_and(|b| b.submission_unknown);
    if !turn_msgs.is_empty() {
      let any_in_flight = turn_msgs.iter().any(|m| is_reply_in_flight(m.status));
      let latest = *turn_msgs.last().unwrap();
      let effective_status = if any_in_flight {
        turn_msgs
          .iter()
          .rev()
          .find(|m| is_reply_in_flight(m.status))
          .map(|m| m.status)
          .unwrap_or(latest.status)
      } else {
        latest.status
      };
      let mut merged_parts: Vec<String> = Vec::new();
      for m in &turn_msgs {
        let t = m.content.trim();
        if !t.is_empty() && !merged_parts.iter().any(|p| p == t) {
          merged_parts.push(t.to_string());
        }
      }
      let merged_content = crate::protocol_client::redact_sensitive_text(&merged_parts.join("\n\n"));
      let merged_media = merge_turn_media_attachments(&turn_msgs);
      let (media_json, local_flags) =
        media_items_to_mcp_json_with_dir(cache_dir.as_deref(), &merged_media);
      let remote_media_ready = match rec.expected_media_kind.as_deref() {
        Some(expected) => merged_media.iter().any(|m| m.kind == expected),
        None => !merged_media.is_empty(),
      };
      let local_media_ready = match rec.expected_media_kind.as_deref() {
        Some(expected) => merged_media
          .iter()
          .zip(local_flags.iter())
          .any(|(m, ok)| m.kind == expected && *ok),
        None => local_flags.iter().any(|ok| *ok),
      };
      let media_ready = local_media_ready;
      let media_cache_failed = remote_media_ready && !local_media_ready;
      let state = compute_direct_task_state(
        any_in_flight,
        effective_status,
        rec.expected_media_kind.as_deref(),
        local_media_ready,
        media_cache_failed,
        cancelled,
        submission_unknown,
        &merged_content,
      );
      let effective_error = if merged_content.is_empty() && merged_media.is_empty() {
        latest.error.as_deref().map(crate::protocol_client::redact_sensitive_text)
      } else if matches!(effective_status, GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth) {
        latest.error.as_deref().map(crate::protocol_client::redact_sensitive_text)
      } else if media_cache_failed {
        Some("远端媒体已生成但本地缓存落盘失败，请调用 diehao_sync_task 重试缓存".to_string())
      } else {
        None
      };
      return json!({
        "task_id": rec.task_id,
        "kind": "direct",
        "done": state.done,
        "turn_done": state.turn_done,
        "phase": state.phase,
        "status": status_to_str(effective_status),
        "expected_media_kind": rec.expected_media_kind,
        "remote_media_ready": remote_media_ready,
        "local_media_ready": local_media_ready,
        "media_ready": media_ready,
        "media_cache_failed": media_cache_failed,
        "waiting_async_media": state.waiting_async_media,
        "remote_bound": remote_bound,
        "cancelled": cancelled,
        "followup_message_count": turn_msgs.len().saturating_sub(1),
        "account": {
          "provider_id": rec.provider_id,
          "account_uuid": rec.account_uuid,
          "alias": rec.account_alias,
        },
        "executed_account": exec_account,
        "content": merged_content,
        "media": media_json,
        "error": effective_error,
      });
    }
    return json!({
      "task_id": rec.task_id,
      "kind": "direct",
      "done": false,
      "turn_done": false,
      "phase": "pending",
      "status": "pending",
      "expected_media_kind": rec.expected_media_kind,
      "remote_media_ready": false,
      "local_media_ready": false,
      "media_ready": false,
      "media_cache_failed": false,
      "waiting_async_media": false,
      "remote_bound": remote_bound,
      "cancelled": cancelled,
      "followup_message_count": 0,
      "account": {
        "provider_id": rec.provider_id,
        "account_uuid": rec.account_uuid,
        "alias": rec.account_alias,
      },
      "executed_account": exec_account,
      "content": "",
      "media": [],
      "error": Value::Null,
    });
  }

  let snap = mgr.get_snapshot().await;
  let group_opt = snap.group_chats.iter().find(|g| g.id == rec.group_id);
  if let Some(g) = group_opt {
    let replies: Vec<&crate::storage::GroupChatMessage> = g
      .messages
      .iter()
      .filter(|m| {
        m.role != "user"
          && (m.reply_to_id.as_deref() == Some(rec.user_msg_id.as_str())
            || m
              .task
              .as_ref()
              .is_some_and(|t| t.user_msg_id == rec.user_msg_id))
      })
      .collect();
    let any_running = replies.is_empty() || replies.iter().any(|m| is_reply_in_flight(m.status));
    let items: Vec<Value> = replies
      .iter()
      .map(|m| {
        json!({
          "message_id": m.id,
          "sender_name": m.sender_name,
          "provider_id": m.sender.as_ref().map(|s| s.provider_id.as_str()),
          "account_uuid": m.sender.as_ref().map(|s| s.uuid.as_str()),
          "status": status_to_str(m.status),
          "content": crate::protocol_client::redact_sensitive_text(&m.content),
          "media": media_items_to_mcp_json(app, &m.media),
          "error": m.error.as_deref().map(crate::protocol_client::redact_sensitive_text),
        })
      })
      .collect();
    return json!({
      "task_id": rec.task_id,
      "kind": "group",
      "group_id": g.id,
      "group_name": g.name,
      "done": !any_running,
      "replies": items,
    });
  }
  json!({
    "task_id": rec.task_id,
    "kind": "group",
    "done": true,
    "error": "未找到对应群聊",
  })
}

async fn execute_diehao_mcp_tool(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
) -> Result<Value, String> {
  execute_diehao_mcp_tool_with_exclude(app, mgr, tasks, tool_name, args, None).await
}

async fn execute_diehao_mcp_tool_with_exclude(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Result<Value, String> {
  match execute_diehao_mcp_tool_inner(app, mgr, tasks, tool_name, args, exclude_key).await {
    Ok(mut val) => {
      redact_mcp_json_value(&mut val);
      Ok(val)
    }
    Err(err) => Err(crate::protocol_client::redact_sensitive_text(&err)),
  }
}

async fn execute_diehao_mcp_tool_inner(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Result<Value, String> {
  match tool_name {
    "diehao_list_accounts" => {
      let snap = mgr.get_snapshot().await;
      let provider_filter = args
        .get("provider_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let only_online = parse_strict_bool_param(args, "only_online")?.unwrap_or(false);
      let mut items: Vec<Value> = snap
        .accounts
        .iter()
        .filter(|a| {
          exclude_key
            .map(|ex| !(ex.provider_id == a.provider_id && ex.uuid == a.uuid))
            .unwrap_or(true)
        })
        .filter(|a| {
          provider_filter
            .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
            .unwrap_or(true)
        })
        .filter(|a| !only_online || a.auth_state == AuthState::Authenticated)
        .map(|a| {
          let pname = snap
            .providers
            .iter()
            .find(|p| p.id == a.provider_id)
            .map(|p| p.name.as_str())
            .unwrap_or_else(|| a.provider_id.as_str());
          sanitize_account_for_mcp(a, pname)
        })
        .collect();
      let include_ext = provider_filter
        .map(|p| {
          p.eq_ignore_ascii_case("api")
            || p.eq_ignore_ascii_case("cli")
            || p.eq_ignore_ascii_case("external")
        })
        .unwrap_or(true);
      if include_ext {
        for ext in &snap.external_agents {
          let ext_key = ext.account_key();
          if crate::storage::is_local_brain_channel_key(&ext_key) {
            continue;
          }
          if exclude_key.is_some_and(|ex| *ex == ext_key) {
            continue;
          }
          let pid = ext_key.provider_id.as_str();
          if let Some(pf) = provider_filter {
            if !pf.eq_ignore_ascii_case("external") && !pid.eq_ignore_ascii_case(pf) {
              continue;
            }
          }
          let pname = if ext.kind == crate::storage::ExternalAgentKind::OpenaiApi {
            "API"
          } else {
            "CLI"
          };
          items.push(json!({
            "provider_id": pid,
            "provider_name": pname,
            "account_uuid": ext.id,
            "alias": ext.name,
            "auth_state": "logged_in",
            "quota_summary": "",
            "quota_percent": Value::Null,
            "quota_detail": Value::Null,
            "supports_direct_chat": true,
            "capabilities": vec!["text", "attachment"],
          }));
        }
      }
      Ok(json!({ "count": items.len(), "accounts": items }))
    }
    "diehao_ask_account" | "diehao_start_task" | "diehao_generate_video" => {
      let is_video_tool = tool_name == "diehao_generate_video";
      let prompt = args
        .get("prompt")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 prompt".to_string())?;
      let raw_gen_options = parse_generation_options_from_mcp_args(args, is_video_tool, None)?;
      let video_only = is_video_tool
        || raw_gen_options
          .as_ref()
          .is_some_and(crate::protocol_client::DirectGenerationOptions::is_video_task);
      let snap_before = mgr.get_snapshot().await;
      let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
      let alias_arg = args.get("alias").and_then(|v| v.as_str());
      let pid_arg = args.get("provider_id").and_then(|v| v.as_str());
      if uid_arg
        .map(str::trim)
        .is_some_and(|u| u == crate::storage::local_brain_channel_uuid())
      {
        return Err("不能递归调用内置大脑自身".to_string());
      }
      let (pid, target_uuid, target_alias) =
        if !video_only
          && resolve_external_target_account(&snap_before.external_agents, uid_arg, alias_arg, pid_arg).is_some()
        {
          let ext = resolve_external_target_account(
            &snap_before.external_agents,
            uid_arg,
            alias_arg,
            pid_arg,
          )
          .unwrap();
          let ek = ext.account_key();
          (ek.provider_id.as_str().to_string(), ext.id.clone(), ext.name.clone())
        } else {
          let acc =
            resolve_target_account(&snap_before.accounts, uid_arg, alias_arg, pid_arg, video_only)?;
          let ak = crate::storage::AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          };
          if crate::storage::is_local_brain_channel_key(&ak) {
            return Err("不能递归调用内置大脑自身".to_string());
          }
          (acc.provider_id.as_str().to_string(), acc.uuid.clone(), acc.alias.clone())
        };
      if exclude_key.is_some_and(|ex| ex.provider_id.as_str() == pid && ex.uuid == target_uuid) {
        return Err("不能递归调用当前正在执行内置大脑的账号".to_string());
      }
      let mut gen_options = parse_generation_options_from_mcp_args(args, is_video_tool, Some(&pid))?;
      let expected_media_kind = gen_options
        .as_ref()
        .and_then(crate::protocol_client::DirectGenerationOptions::expected_media_kind)
        .map(ToString::to_string);
      // Validate ALL wait / range / bool parameters BEFORE submitting externally so invalid args
      // NEVER trigger remote submission or consume quota!
      let wait_params = validate_mcp_direct_wait_params(
        tool_name,
        args,
        video_only,
        expected_media_kind.as_deref(),
      )?;
      if let Some(ref mut opts) = gen_options {
        opts.wait_for_media = Some(wait_params.wait_for_media);
      }
      // Always enforce image magic validation when `video_only` is true (including
      // diehao_ask_account/diehao_start_task with task_type="video").
      let attachments = load_local_attachments_for_mcp(args, video_only).await?;
      // P0-3 Cue session safety: acquire shared atomic reservation in SessionManager BEFORE
      // sending, covering concurrent HTTP MCP connections AND internal Brain Orchestration!
      let cue_reservation_id = if pid == "cue" {
        mgr
          .try_acquire_cue_media_reservation(&target_uuid, expected_media_kind.as_deref())
          .await?
      } else {
        None
      };
      let prev_ids: std::collections::HashSet<String> = snap_before
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id
            .as_ref()
            .map(|p| p.as_str())
            .unwrap_or("cue")
            == pid
            && c.account_uuid == target_uuid
        })
        .map(|c| c.messages.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();
      let snap_after = match Box::pin(mgr.send_direct_message_with_generation_options(
        app,
        &pid,
        &target_uuid,
        prompt,
        attachments,
        wait_params.include_history,
        gen_options,
      ))
      .await
      {
        Ok(s) => s,
        Err(e) => {
          if let Some(ref rid) = cue_reservation_id {
            mgr.release_cue_media_reservation(&target_uuid, rid).await;
          }
          return Err(e);
        }
      };
      let chat_after = snap_after.cue_direct_chats.iter().find(|c| {
        c.provider_id
          .as_ref()
          .map(|p| p.as_str())
          .unwrap_or("cue")
          == pid
          && c.account_uuid == target_uuid
      });
      let user_msg_id = chat_after
        .and_then(|c| {
          c.messages
            .iter()
            .rev()
            .find(|m| m.role == "user" && !prev_ids.contains(&m.id))
            .map(|m| m.id.clone())
        })
        .unwrap_or_default();
      let assistant_msg_id = match chat_after
        .and_then(|c| {
          c.messages
            .iter()
            .rev()
            .find(|m| m.role != "user" && !prev_ids.contains(&m.id))
            .or_else(|| c.messages.iter().rev().find(|m| m.role != "user"))
            .map(|m| m.id.clone())
        }) {
        Some(id) => id,
        None => {
          if let Some(ref rid) = cue_reservation_id {
            mgr.release_cue_media_reservation(&target_uuid, rid).await;
          }
          return Err("消息已提交但未找到回复消息记录".to_string());
        }
      };
      let initial_remote_thread = mgr
        .get_direct_task_binding(&assistant_msg_id)
        .and_then(|b| b.remote_thread_url);
      let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
      if let Some(ref rid) = cue_reservation_id {
        mgr
          .bind_cue_media_reservation(&target_uuid, rid, &assistant_msg_id, &task_id)
          .await;
      }
      let mut rec = LocalMcpTaskRecord {
        task_id: task_id.clone(),
        kind: "direct".to_string(),
        provider_id: pid,
        account_uuid: target_uuid,
        account_alias: target_alias,
        group_id: String::new(),
        user_msg_id,
        assistant_msg_id,
        expected_media_kind: expected_media_kind.clone(),
        prompt_hint: prompt.to_string(),
        remote_thread_url: initial_remote_thread,
        created_at_ms: now_epoch_ms(),
        completed: false,
      };
      store_mcp_task(tasks, rec.clone()).await;

      let requested_wait_secs = wait_params.requested_wait_secs;
      let is_async_return = tool_name == "diehao_start_task"
        || (is_video_tool && requested_wait_secs.unwrap_or(0) == 0);
      if is_async_return {
        return Ok(json!({
          "task_id": task_id,
          "status": "submitted",
          "phase": "submitting",
          "expected_media_kind": rec.expected_media_kind,
          "account": {
            "provider_id": rec.provider_id,
            "account_uuid": rec.account_uuid,
            "alias": rec.account_alias,
          },
          "next_step": "请调用 diehao_get_task(task_id, sync_remote=true) 或 diehao_sync_task 轮询进度并获取落盘后的本地文件绝对路径。"
        }));
      }

      let wait_secs = requested_wait_secs.unwrap_or(90).clamp(5, 600);
      let wait_for_media = wait_params.wait_for_media;
      let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
      let mut last_remote_sync = tokio::time::Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(tokio::time::Instant::now);
      let mut last_sync_err: Option<String> = None;
      loop {
        if let Some(bound_url) = mgr
          .get_direct_task_binding(&rec.assistant_msg_id)
          .and_then(|b| b.remote_thread_url)
        {
          rec.remote_thread_url =
            update_mcp_task_remote_thread_url(tasks, &rec.task_id, Some(bound_url)).await;
        }
        let mut cur = snapshot_task_result(app, mgr, &rec).await;
        let done = cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
        let turn_done = cur.get("turn_done").and_then(|v| v.as_bool()).unwrap_or(done);
        let local_media_ready = cur
          .get("local_media_ready")
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
        let waiting_async_media = cur
          .get("waiting_async_media")
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
        let phase = cur.get("phase").and_then(|v| v.as_str()).unwrap_or("");
        let is_terminal = matches!(
          phase,
          "completed" | "refused" | "auth_required" | "failed" | "cancelled" | "submission_unknown"
        );
        let ready_to_return = should_return_direct_wait_loop(
          phase,
          done,
          turn_done,
          wait_for_media,
          local_media_ready,
          waiting_async_media,
        );
        if ready_to_return || tokio::time::Instant::now() >= deadline {
          if is_terminal || done {
            mark_mcp_task_completed(tasks, &rec.task_id, true).await;
            mgr.mark_direct_task_inactive(&rec.assistant_msg_id);
            if rec.provider_id == "cue" {
              mgr
                .release_cue_media_reservation(&rec.account_uuid, &rec.assistant_msg_id)
                .await;
            }
          }
          if let (Some(err), Some(obj)) = (last_sync_err.as_ref(), cur.as_object_mut()) {
            obj.insert("sync_error".to_string(), json!(err));
          }
          return Ok(cur);
        }
        if wait_for_media
          && (waiting_async_media || phase == "downloading")
          && last_remote_sync.elapsed() >= Duration::from_secs(6)
        {
          last_remote_sync = tokio::time::Instant::now();
          if let Some(parsed_pid) = crate::providers::ProviderId::parse(&rec.provider_id) {
            match tokio::time::timeout_at(
              deadline,
              mgr.sync_direct_task_from_remote_with_binding(
                app,
                &parsed_pid,
                &rec.account_uuid,
                &rec.assistant_msg_id,
                Some(&rec.prompt_hint),
                rec.remote_thread_url.as_deref(),
              ),
            )
            .await
            {
              Ok(Ok(_)) => last_sync_err = None,
              Ok(Err(e)) => {
                last_sync_err = Some(crate::protocol_client::redact_sensitive_text(&e));
              }
              Err(_) => {
                last_sync_err = Some("远端补拉等待超过本次 wait_timeout_secs 上限".to_string());
              }
            }
          }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
          if let (Some(err), Some(obj)) = (last_sync_err.as_ref(), cur.as_object_mut()) {
            obj.insert("sync_error".to_string(), json!(err));
          }
          return Ok(cur);
        }
        let sleep_dur = (deadline - now).min(Duration::from_millis(500));
        tokio::time::sleep(sleep_dur).await;
      }
    }
    "diehao_get_task" => {
      let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 task_id".to_string())?;
      let sync_remote = parse_strict_bool_param(args, "sync_remote")?.unwrap_or(false);
      let mut rec = tasks
        .lock()
        .await
        .get(task_id)
        .cloned()
        .ok_or_else(|| format!("未找到任务「{task_id}」"))?;
      if rec.kind == "direct" {
        if let Some(bound_url) = mgr
          .get_direct_task_binding(&rec.assistant_msg_id)
          .and_then(|b| b.remote_thread_url)
        {
          rec.remote_thread_url =
            update_mcp_task_remote_thread_url(tasks, &rec.task_id, Some(bound_url)).await;
        }
      }
      let mut sync_error: Option<String> = None;
      if sync_remote && rec.kind == "direct" && supports_video_gen_provider(&rec.provider_id) {
        if let Some(parsed_pid) = crate::providers::ProviderId::parse(&rec.provider_id) {
          if let Err(err) = mgr
            .sync_direct_task_from_remote_with_binding(
              app,
              &parsed_pid,
              &rec.account_uuid,
              &rec.assistant_msg_id,
              Some(&rec.prompt_hint),
              rec.remote_thread_url.as_deref(),
            )
            .await
          {
            sync_error = Some(crate::protocol_client::redact_sensitive_text(&err));
          }
        }
      }
      let mut out = snapshot_task_result(app, mgr, &rec).await;
      if out.get("done").and_then(|v| v.as_bool()).unwrap_or(false) {
        mark_mcp_task_completed(tasks, &rec.task_id, true).await;
        if rec.kind == "direct" {
          mgr.mark_direct_task_inactive(&rec.assistant_msg_id);
          if rec.provider_id == "cue" {
            mgr
              .release_cue_media_reservation(&rec.account_uuid, &rec.assistant_msg_id)
              .await;
          }
        }
      }
      if let (Some(err), Some(obj)) = (sync_error, out.as_object_mut()) {
        obj.insert("sync_error".to_string(), json!(err));
      }
      Ok(out)
    }
    "diehao_sync_task" => {
      let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 task_id".to_string())?;
      let mut rec = tasks
        .lock()
        .await
        .get(task_id)
        .cloned()
        .ok_or_else(|| format!("未找到任务「{task_id}」"))?;
      if rec.kind == "direct" {
        if let Some(bound_url) = mgr
          .get_direct_task_binding(&rec.assistant_msg_id)
          .and_then(|b| b.remote_thread_url)
        {
          rec.remote_thread_url =
            update_mcp_task_remote_thread_url(tasks, &rec.task_id, Some(bound_url)).await;
        }
      }
      let (synced, sync_error) = if rec.kind == "direct" && supports_video_gen_provider(&rec.provider_id) {
        if let Some(parsed_pid) = crate::providers::ProviderId::parse(&rec.provider_id) {
          match mgr
            .sync_direct_task_from_remote_with_binding(
              app,
              &parsed_pid,
              &rec.account_uuid,
              &rec.assistant_msg_id,
              Some(&rec.prompt_hint),
              rec.remote_thread_url.as_deref(),
            )
            .await
          {
            Ok(changed) => (changed, None),
            Err(err) => (false, Some(crate::protocol_client::redact_sensitive_text(&err))),
          }
        } else {
          (false, None)
        }
      } else {
        (false, None)
      };
      let mut out = snapshot_task_result(app, mgr, &rec).await;
      if out.get("done").and_then(|v| v.as_bool()).unwrap_or(false) {
        mark_mcp_task_completed(tasks, &rec.task_id, true).await;
        if rec.kind == "direct" {
          mgr.mark_direct_task_inactive(&rec.assistant_msg_id);
          if rec.provider_id == "cue" {
            mgr
              .release_cue_media_reservation(&rec.account_uuid, &rec.assistant_msg_id)
              .await;
          }
        }
      }
      if let Some(obj) = out.as_object_mut() {
        obj.insert("synced".to_string(), json!(synced));
        if let Some(err) = sync_error {
          obj.insert("sync_error".to_string(), json!(err));
        }
      }
      Ok(out)
    }
    "diehao_list_groups" => {
      let snap = mgr.get_snapshot().await;
      let groups: Vec<Value> = snap
        .group_chats
        .iter()
        .map(|g| {
          let members: Vec<Value> = g
            .members
            .iter()
            .map(|mk| {
              let alias = snap
                .accounts
                .iter()
                .find(|a| a.provider_id == mk.provider_id && a.uuid == mk.uuid)
                .map(|a| a.alias.clone())
                .or_else(|| {
                  snap
                    .external_agents
                    .iter()
                    .find(|e| e.account_key() == *mk)
                    .map(|e| e.name.clone())
                })
                .unwrap_or_else(|| mk.uuid.clone());
              json!({
                "provider_id": mk.provider_id.as_str(),
                "account_uuid": mk.uuid,
                "alias": alias,
              })
            })
            .collect();
          json!({
            "group_id": g.id,
            "name": g.name,
            "member_count": members.len(),
            "members": members,
          })
        })
        .collect();
      Ok(json!({ "count": groups.len(), "groups": groups }))
    }
    "diehao_send_group" => {
      let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 content".to_string())?;
      let snap = mgr.get_snapshot().await;
      let gid_arg = args
        .get("group_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let gname_arg = args
        .get("group_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let group = if let Some(gid) = gid_arg {
        snap
          .group_chats
          .iter()
          .find(|g| g.id == gid)
          .ok_or_else(|| format!("未找到群聊 ID「{gid}」"))?
      } else if let Some(gname) = gname_arg {
        let lower = gname.to_lowercase();
        snap
          .group_chats
          .iter()
          .find(|g| g.name.to_lowercase() == lower)
          .or_else(|| snap.group_chats.iter().find(|g| g.name.to_lowercase().contains(&lower)))
          .ok_or_else(|| format!("未找到名称匹配「{gname}」的群聊"))?
      } else {
        return Err("请至少提供 group_id 或 group_name".to_string());
      };
      let group_id = group.id.clone();
      let group_name = group.name.clone();
      // Validate wait_timeout_secs BEFORE dispatching group message!
      let wait_secs = validate_mcp_group_wait_params(args)?;
      let attachments = load_local_attachments_for_mcp(args, false).await?;
      let (_snap_after, user_msg_id) = mgr
        .send_group_message_inner(
          app,
          group_id.clone(),
          content.to_string(),
          None,
          None,
          None,
          attachments,
          None,
          None,
          None,
        )
        .await?;
      let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
      let rec = LocalMcpTaskRecord {
        task_id: task_id.clone(),
        kind: "group".to_string(),
        provider_id: String::new(),
        account_uuid: String::new(),
        account_alias: String::new(),
        group_id: group_id.clone(),
        user_msg_id,
        assistant_msg_id: String::new(),
        expected_media_kind: None,
        prompt_hint: content.to_string(),
        remote_thread_url: None,
        created_at_ms: now_epoch_ms(),
        completed: false,
      };
      store_mcp_task(tasks, rec.clone()).await;

      if wait_secs == 0 {
        return Ok(json!({
          "task_id": task_id,
          "status": "submitted",
          "group_id": group_id,
          "group_name": group_name,
        }));
      }
      let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
      loop {
        let cur = snapshot_task_result(app, mgr, &rec).await;
        if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
          || tokio::time::Instant::now() >= deadline
        {
          if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false) {
            mark_mcp_task_completed(tasks, &rec.task_id, true).await;
          }
          return Ok(cur);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
          return Ok(cur);
        }
        tokio::time::sleep((deadline - now).min(Duration::from_millis(500))).await;
      }
    }
    "diehao_list_notes" => {
      let snap = mgr.get_snapshot().await;
      let q = args
        .get("query")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
      let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .clamp(1, 100) as usize;
      let items: Vec<Value> = snap
        .notes
        .iter()
        .filter(|n| {
          if let Some(ref kw) = q {
            n.title.to_lowercase().contains(kw)
              || n.content.to_lowercase().contains(kw)
              || n.tags.iter().any(|t| t.to_lowercase().contains(kw))
          } else {
            true
          }
        })
        .take(limit)
        .map(|n| {
          json!({
            "id": n.id,
            "title": n.title,
            "content": n.content,
            "tags": n.tags,
            "pinned": n.pinned,
            "source_label": n.source_label,
            "updated_at_ms": n.updated_at_ms,
          })
        })
        .collect();
      Ok(json!({ "count": items.len(), "notes": items }))
    }
    "diehao_upsert_note" => {
      let id = args.get("id").and_then(|v| v.as_str());
      let title = args
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let tags = args
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
          arr
            .iter()
            .filter_map(|x| x.as_str().map(ToString::to_string))
            .collect()
        })
        .unwrap_or_default();
      let pinned = args.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
      let snap = mgr
        .upsert_note(app, id, &title, &content, tags, pinned, Some("本地 MCP"))
        .await?;
      let latest = snap.notes.first().map(|n| {
        json!({
          "id": n.id,
          "title": n.title,
          "updated_at_ms": n.updated_at_ms,
        })
      });
      Ok(json!({ "ok": true, "note": latest }))
    }
    "diehao_studio_list_projects"
    | "diehao_studio_create_workflow"
    | "diehao_studio_run_workflow"
    | "diehao_studio_get_status" => {
      crate::extensions::execute_studio_mcp_tool(app, mgr, tool_name, args).await
    }
    other => Err(format!("未知的叠号 MCP 工具: {other}")),
  }
}

fn resolve_external_target_account<'a>(
  externals: &'a [crate::storage::ExternalAgentRecord],
  account_uuid: Option<&str>,
  alias: Option<&str>,
  provider_id: Option<&str>,
) -> Option<&'a crate::storage::ExternalAgentRecord> {
  let pf = provider_id.map(str::trim).filter(|s| !s.is_empty());
  let matches_pf = |ext: &crate::storage::ExternalAgentRecord| -> bool {
    match pf {
      None => true,
      Some(p) => {
        p.eq_ignore_ascii_case("external")
          || ext.account_key().provider_id.as_str().eq_ignore_ascii_case(p)
      }
    }
  };
  let eligible = |ext: &&crate::storage::ExternalAgentRecord| -> bool {
    !crate::storage::is_local_brain_channel_key(&ext.account_key()) && matches_pf(ext)
  };
  if let Some(uid) = account_uuid.map(str::trim).filter(|s| !s.is_empty()) {
    return externals
      .iter()
      .filter(eligible)
      .find(|e| e.id == uid);
  }
  if let Some(name) = alias.map(str::trim).filter(|s| !s.is_empty()) {
    let lower = name.to_lowercase();
    return externals
      .iter()
      .filter(eligible)
      .find(|e| e.name.to_lowercase() == lower)
      .or_else(|| {
        externals
          .iter()
          .filter(eligible)
          .find(|e| e.name.to_lowercase().contains(&lower))
      });
  }
  if let Some(p) = pf {
    if p.eq_ignore_ascii_case("api")
      || p.eq_ignore_ascii_case("cli")
      || p.eq_ignore_ascii_case("external")
    {
      return externals.iter().filter(eligible).next();
    }
  }
  None
}

fn shared_brain_task_map() -> &'static LocalMcpTaskMap {
  static MAP: std::sync::OnceLock<LocalMcpTaskMap> = std::sync::OnceLock::new();
  MAP.get_or_init(|| Arc::new(tokio::sync::Mutex::new(HashMap::new())))
}

pub fn is_brain_orchestration_tool(name: &str) -> bool {
  matches!(
    name,
    "diehao_list_accounts"
      | "diehao_ask_account"
      | "diehao_start_task"
      | "diehao_generate_video"
      | "diehao_get_task"
      | "diehao_sync_task"
      | "diehao_list_groups"
      | "diehao_send_group"
  )
}

pub fn brain_orchestration_tool_schemas() -> Vec<Value> {
  diehao_tools_to_mcp_list()
    .into_iter()
    .filter_map(|item| {
      let name = item.get("name")?.as_str()?;
      if !is_brain_orchestration_tool(name) {
        return None;
      }
      let description = item
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
      let params = sanitize_mcp_input_schema(
        item.get("inputSchema").cloned().unwrap_or(Value::Null),
      );
      Some(json!({
        "type": "function",
        "function": {
          "name": name,
          "description": description,
          "parameters": params,
        }
      }))
    })
    .collect()
}

pub fn summarize_brain_orchestration_tool(name: &str, args: &Value) -> String {
  let clip = |s: &str, n: usize| -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > n {
      format!("{}…", flat.chars().take(n).collect::<String>())
    } else {
      flat
    }
  };
  let target_hint = || {
    args
      .get("alias")
      .and_then(|v| v.as_str())
      .filter(|s| !s.trim().is_empty())
      .or_else(|| {
        args
          .get("provider_id")
          .and_then(|v| v.as_str())
          .filter(|s| !s.trim().is_empty())
      })
      .or_else(|| {
        args
          .get("account_uuid")
          .and_then(|v| v.as_str())
          .filter(|s| !s.trim().is_empty())
      })
      .unwrap_or("自动优选账号")
  };
  match name {
    "diehao_list_accounts" => "查看可用 AI 账号列表".to_string(),
    "diehao_ask_account" => {
      let p = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
      format!("调用「{}」：{}", target_hint(), clip(p, 40))
    }
    "diehao_start_task" => {
      let p = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
      format!("异步派发给「{}」：{}", target_hint(), clip(p, 40))
    }
    "diehao_generate_video" => {
      let p = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
      format!("生成视频（{}）：{}", target_hint(), clip(p, 40))
    }
    "diehao_get_task" => {
      let tid = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
      format!("查询任务进度：{}", clip(tid, 24))
    }
    "diehao_sync_task" => {
      let tid = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
      format!("同步远端任务成片：{}", clip(tid, 24))
    }
    "diehao_list_groups" => "查看群聊列表".to_string(),
    "diehao_send_group" => {
      let g = args
        .get("group_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| args.get("group_id").and_then(|v| v.as_str()))
        .unwrap_or("群聊");
      let c = args.get("content").and_then(|v| v.as_str()).unwrap_or("");
      format!("向群聊「{}」发送：{}", clip(g, 20), clip(c, 36))
    }
    _ => format!("调度工具：{name}"),
  }
}

pub async fn execute_brain_orchestration_tool(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tool_name: &str,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Result<String, String> {
  if !is_brain_orchestration_tool(tool_name) {
    return Err(format!("不允许的内置大脑调度工具: {tool_name}"));
  }
  let val = execute_diehao_mcp_tool_with_exclude(
    app,
    mgr,
    shared_brain_task_map(),
    tool_name,
    args,
    exclude_key,
  )
  .await?;
  let text = serde_json::to_string(&val).unwrap_or_else(|_| val.to_string());
  if text.chars().count() > 24_000 {
    let clipped: String = text.chars().take(24_000).collect();
    Ok(format!("{clipped}\n...(内容过长已截断)"))
  } else {
    Ok(text)
  }
}

fn push_brain_dispatch_value(val: &Value, out: &mut Vec<(String, Value)>) {
  if out.len() >= 4 {
    return;
  }
  let Some(obj) = val.as_object() else {
    return;
  };
  let name = obj
    .get("tool")
    .or_else(|| obj.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("");
  if !is_brain_orchestration_tool(name) {
    return;
  }
  let args = obj
    .get("args")
    .or_else(|| obj.get("arguments"))
    .cloned()
    .filter(|v| v.is_object())
    .unwrap_or_else(|| json!({}));
  out.push((name.to_string(), args));
}

pub fn parse_brain_dispatch_blocks(text: &str) -> Vec<(String, Value)> {
  let mut out = Vec::new();
  let mut in_block = false;
  let mut buf = String::new();
  for line in text.lines() {
    let trimmed = line.trim();
    if !in_block {
      if let Some(rest) = trimmed.strip_prefix("```") {
        if rest.trim().eq_ignore_ascii_case("brain_dispatch") {
          in_block = true;
          buf.clear();
        }
      }
      continue;
    }
    if trimmed.starts_with("```") {
      in_block = false;
      if let Ok(parsed) = serde_json::from_str::<Value>(buf.trim()) {
        if let Some(arr) = parsed.as_array() {
          for item in arr {
            push_brain_dispatch_value(item, &mut out);
            if out.len() >= 4 {
              return out;
            }
          }
        } else {
          push_brain_dispatch_value(&parsed, &mut out);
        }
      }
      buf.clear();
      if out.len() >= 4 {
        return out;
      }
      continue;
    }
    buf.push_str(line);
    buf.push('\n');
  }
  out
}

pub fn strip_brain_dispatch_blocks_for_display(text: &str) -> String {
  let mut kept: Vec<&str> = Vec::new();
  let mut in_block = false;
  for line in text.lines() {
    let trimmed = line.trim();
    if !in_block {
      if let Some(rest) = trimmed.strip_prefix("```") {
        if rest.trim().eq_ignore_ascii_case("brain_dispatch") {
          in_block = true;
          continue;
        }
      }
      kept.push(line);
    } else if trimmed.starts_with("```") {
      in_block = false;
    }
  }
  let joined = kept.join("\n");
  let mut collapsed = String::with_capacity(joined.len());
  let mut blank_run = 0u32;
  for line in joined.lines() {
    if line.trim().is_empty() {
      blank_run += 1;
      if blank_run <= 1 {
        collapsed.push('\n');
      }
    } else {
      blank_run = 0;
      collapsed.push_str(line);
      collapsed.push('\n');
    }
  }
  collapsed.trim().to_string()
}

pub struct LocalMcpServerRuntime {
  config: StdMutex<LocalMcpServerConfig>,
  running: AtomicBool,
  last_error: StdMutex<Option<String>>,
  server_stop: StdMutex<Option<oneshot::Sender<()>>>,
  server_handle: tokio::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
  lifecycle_lock: tokio::sync::Mutex<()>,
  mcp_tasks: LocalMcpTaskMap,
}

impl LocalMcpServerRuntime {
  pub fn new(mut initial_cfg: LocalMcpServerConfig) -> Arc<Self> {
    if initial_cfg.port < 1024 {
      initial_cfg.port = default_local_mcp_port();
    }
    if initial_cfg.token.trim().is_empty() {
      initial_cfg.token = generate_bridge_token();
    }
    Arc::new(Self {
      config: StdMutex::new(initial_cfg),
      running: AtomicBool::new(false),
      last_error: StdMutex::new(None),
      server_stop: StdMutex::new(None),
      server_handle: tokio::sync::Mutex::new(None),
      lifecycle_lock: tokio::sync::Mutex::new(()),
      mcp_tasks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    })
  }

  pub fn status(&self) -> LocalMcpStatus {
    let cfg = self.config.lock().map(|g| g.clone()).unwrap_or_default();
    let port = if cfg.port >= 1024 { cfg.port } else { default_local_mcp_port() };
    let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
    LocalMcpStatus {
      supported: true,
      enabled: cfg.enabled,
      running: self.running.load(Ordering::SeqCst),
      port,
      token: cfg.token,
      endpoint: format!("http://127.0.0.1:{port}/mcp"),
      last_error,
    }
  }

  pub fn stop(&self) {
    if let Ok(mut stop_guard) = self.server_stop.lock() {
      if let Some(tx) = stop_guard.take() {
        let _ = tx.send(());
      }
    }
    self.running.store(false, Ordering::SeqCst);
  }

  pub async fn sync_with_config(
    self: &Arc<Self>,
    app: tauri::AppHandle,
    mgr: Arc<SessionManager>,
    mut next_cfg: LocalMcpServerConfig,
  ) {
    let _guard = self.lifecycle_lock.lock().await;
    self.stop();
    if let Some(prev) = self.server_handle.lock().await.take() {
      let _ = tokio::time::timeout(Duration::from_millis(600), prev).await;
    }
    if next_cfg.port < 1024 {
      next_cfg.port = default_local_mcp_port();
    }
    if next_cfg.token.trim().is_empty() {
      next_cfg.token = generate_bridge_token();
    }
    if let Ok(mut g) = self.config.lock() {
      *g = next_cfg.clone();
    }
    if let Ok(mut err_g) = self.last_error.lock() {
      *err_g = None;
    }
    if !next_cfg.enabled {
      return;
    }
    let bind_addr = format!("127.0.0.1:{}", next_cfg.port);
    let listener = match TcpListener::bind(&bind_addr).await {
      Ok(l) => l,
      Err(err) => {
        if let Ok(mut err_g) = self.last_error.lock() {
          *err_g = Some(format!("绑定本地 MCP 端口 {bind_addr} 失败: {err}"));
        }
        return;
      }
    };

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    if let Ok(mut sg) = self.server_stop.lock() {
      *sg = Some(stop_tx);
    }
    self.running.store(true, Ordering::SeqCst);
    let rt = Arc::clone(self);
    let expected_token = next_cfg.token.clone();
    let tasks_ref = Arc::clone(&self.mcp_tasks);
    let handle = tauri::async_runtime::spawn(async move {
      loop {
        tokio::select! {
          _ = &mut stop_rx => break,
          accepted = listener.accept() => {
            match accepted {
              Ok((stream, _)) => {
                let app_conn = app.clone();
                let mgr_conn = Arc::clone(&mgr);
                let tok = expected_token.clone();
                let tasks_conn = Arc::clone(&tasks_ref);
                tauri::async_runtime::spawn(async move {
                  let _ = handle_local_mcp_http(stream, app_conn, mgr_conn, &tok, tasks_conn).await;
                });
              }
              Err(err) => {
                if let Ok(mut err_g) = rt.last_error.lock() {
                  *err_g = Some(format!("MCP 服务接收连接失败: {err}"));
                }
                break;
              }
            }
          }
        }
      }
      rt.running.store(false, Ordering::SeqCst);
    });
    *self.server_handle.lock().await = Some(handle);
  }
}

async fn write_http_response(
  stream: &mut TcpStream,
  status: &str,
  body: &str,
) -> Result<(), std::io::Error> {
  let bytes = body.as_bytes();
  let header = format!(
    "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    bytes.len()
  );
  stream.write_all(header.as_bytes()).await?;
  stream.write_all(bytes).await?;
  stream.flush().await
}

async fn read_http_request(stream: &mut TcpStream) -> Result<(String, HashMap<String, String>, Vec<u8>), String> {
  let mut buf = Vec::with_capacity(4096);
  let mut tmp = [0u8; 2048];
  let header_end = loop {
    if buf.len() > 262_144 {
      return Err("HTTP 请求头过大".to_string());
    }
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "读取 HTTP 请求超时".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("连接已关闭".to_string());
    }
    buf.extend_from_slice(&tmp[..n]);
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
  };

  let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
  let mut lines = head_str.lines();
  let req_line = lines.next().unwrap_or("").to_string();
  let mut headers = HashMap::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
  }
  let is_chunked = headers
    .get("transfer-encoding")
    .map(|v| {
      v.split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    })
    .unwrap_or(false);

  if is_chunked {
    let mut raw = buf[header_end + 4..].to_vec();
    let mut decoded = Vec::new();
    let mut pos = 0usize;
    loop {
      while raw[pos..].windows(2).position(|w| w == b"\r\n").is_none() {
        if raw.len() > 2 * 1024 * 1024 + 65_536 {
          return Err("请求体过大".to_string());
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
          .await
          .map_err(|_| "读取 HTTP 请求体超时".to_string())?
          .map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("分块请求体未完整结束".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      let line_rel = raw[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
      let size_line = String::from_utf8_lossy(&raw[pos..pos + line_rel]);
      let size_hex = size_line.split(';').next().unwrap_or("").trim();
      let chunk_len = usize::from_str_radix(size_hex, 16)
        .map_err(|_| "无效的 chunked 长度".to_string())?;
      pos += line_rel + 2;
      if chunk_len == 0 {
        break;
      }
      if decoded.len().saturating_add(chunk_len) > 2 * 1024 * 1024 {
        return Err("请求体过大".to_string());
      }
      while raw.len() < pos + chunk_len + 2 {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
          .await
          .map_err(|_| "读取 HTTP 请求体超时".to_string())?
          .map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("分块请求体被提前关闭".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      decoded.extend_from_slice(&raw[pos..pos + chunk_len]);
      pos += chunk_len + 2;
    }
    return Ok((req_line, headers, decoded));
  }

  let content_len: usize = headers
    .get("content-length")
    .and_then(|v| v.parse().ok())
    .unwrap_or(0);
  if content_len > 2 * 1024 * 1024 {
    return Err("请求体过大".to_string());
  }
  let mut body = buf[header_end + 4..].to_vec();
  while body.len() < content_len {
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "读取 HTTP 请求体超时".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
  }
  body.truncate(content_len);
  Ok((req_line, headers, body))
}

async fn handle_local_mcp_http(
  mut stream: TcpStream,
  app: tauri::AppHandle,
  mgr: Arc<SessionManager>,
  expected_token: &str,
  tasks: LocalMcpTaskMap,
) -> Result<(), String> {
  let (req_line, headers, body) = read_http_request(&mut stream).await?;
  let auth_header = headers.get("authorization").map(String::as_str).unwrap_or("");
  let presented_token = auth_header
    .strip_prefix("Bearer ")
    .or_else(|| auth_header.strip_prefix("bearer "))
    .map(str::trim)
    .unwrap_or("");
  if expected_token.is_empty() || !constant_time_eq(presented_token, expected_token) {
    let _ = write_http_response(&mut stream, "401 Unauthorized", r#"{"error":"unauthorized"}"#).await;
    return Ok(());
  }
  if req_line.starts_with("GET ") {
    let _ = write_http_response(
      &mut stream,
      "200 OK",
      &json!({ "ok": true, "server": "diehao-desktop", "protocol": "mcp-jsonrpc-2.0" }).to_string(),
    )
    .await;
    return Ok(());
  }
  let req: Value = match serde_json::from_slice(&body) {
    Ok(v) => v,
    Err(err) => {
      let _ = write_http_response(
        &mut stream,
        "400 Bad Request",
        &json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": err.to_string() } }).to_string(),
      )
      .await;
      return Ok(());
    }
  };

  let id = req.get("id").cloned().unwrap_or(Value::Null);
  let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
  let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

  if method == "notifications/initialized" || id.is_null() {
    let _ = write_http_response(&mut stream, "202 Accepted", "{}").await;
    return Ok(());
  }

  let reply = match method {
    "initialize" => json!({
      "jsonrpc": "2.0",
      "id": id,
      "result": {
        "protocolVersion": "2024-11-05",
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "diehao-desktop", "version": env!("CARGO_PKG_VERSION") }
      }
    }),
    "tools/list" => {
      let mut all_tools = diehao_tools_to_mcp_list();
      all_tools.extend(desktop_tools_to_mcp_list());
      json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "tools": all_tools }
      })
    }
    "tools/call" => {
      let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
      let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
      if tool_name.starts_with("diehao_") {
        match execute_diehao_mcp_tool(&app, &mgr, &tasks, tool_name, &tool_args).await {
          Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()) }],
              "isError": false
            }
          }),
          Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": crate::protocol_client::redact_sensitive_text(&err) }],
              "isError": true
            }
          }),
        }
      } else {
        let cu_settings = mgr.get_computer_use_settings().await;
        if !cu_settings.enabled {
          json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": "叠号中尚未开启「允许 AI 助手控制当前电脑」开关。" }],
              "isError": true
            }
          })
        } else if let Some(policy_err) = match (classify_tool_risk(tool_name, &tool_args), cu_settings.approval_mode) {
          (DesktopToolRisk::ReadOnly, _) => None,
          (_, ComputerUseApprovalMode::AlwaysAsk) => Some("本地 MCP 通道处于「每次询问」安全模式，仅允许只读工具，请在叠号设置中调整权限策略后再调用。"),
          (DesktopToolRisk::HighRisk, ComputerUseApprovalMode::AutoGuiAskShell) => Some("本地 MCP 通道当前仅允许只读与常规桌面操作，高危操作（Shell/写文件）需要开启「完全自动」模式。"),
          _ => None,
        } {
          json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": policy_err }],
              "isError": true
            }
          })
        } else {
          match crate::desktop_tools::execute_desktop_tool_with_caller(
            tool_name,
            &tool_args,
            &cu_settings,
            Some("本地 MCP"),
          )
          .await
          {
            Ok(out) => {
              let mut contents = vec![json!({ "type": "text", "text": out.text })];
              if let Some(b64) = out.screenshot_jpeg_b64 {
                contents.push(json!({
                  "type": "image",
                  "data": b64,
                  "mimeType": "image/jpeg"
                }));
              }
              json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "content": contents, "isError": false }
              })
            }
            Err(err) => json!({
              "jsonrpc": "2.0",
              "id": id,
              "result": {
                "content": [{ "type": "text", "text": err }],
                "isError": true
              }
            }),
          }
        }
      }
    }
    other => json!({
      "jsonrpc": "2.0",
      "id": id,
      "error": { "code": -32601, "message": format!("Method not found: {other}") }
    }),
  };

  let _ = write_http_response(&mut stream, "200 OK", &reply.to_string()).await;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn mcp_tool_namespacing_sanitizes_and_deduplicates() {
    let mut used = HashMap::new();
    let cfg = McpServerConfig {
      id: "playwright.local".to_string(),
      name: "Playwright".to_string(),
      enabled: true,
      transport: McpTransportKind::Stdio,
      command: "npx".to_string(),
      args: vec![],
      url: String::new(),
      bearer_token: String::new(),
    };
    let n1 = build_namespaced_tool_name(&cfg.id, "browser:navigate", &mut used);
    assert_eq!(n1, "mcp__playwright_local__browser_navigate");
    used.insert(
      n1.clone(),
      DiscoveredMcpBinding {
        server: cfg.clone(),
        remote_name: "browser:navigate".to_string(),
      },
    );
    let n2 = build_namespaced_tool_name(&cfg.id, "browser:navigate", &mut used);
    assert_eq!(n2, "mcp__playwright_local__browser_navigate_2");
  }

  #[test]
  fn parse_sse_or_json_rpc_handles_both_formats() {
    let direct = parse_sse_or_json_rpc(r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#, 2)
      .expect("direct json should parse");
    assert_eq!(direct["result"]["ok"], true);

    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"ping\"}]}}\n\n";
    let parsed_sse = parse_sse_or_json_rpc(sse, 2).expect("sse json should parse");
    assert_eq!(parsed_sse["result"]["tools"][0]["name"], "ping");
  }

  #[test]
  fn desktop_tools_convert_to_mcp_schema_cleanly() {
    let list = desktop_tools_to_mcp_list();
    assert!(list.iter().any(|t| t["name"] == "desktop_browser"));
    assert!(list.iter().any(|t| t["inputSchema"]["type"] == "object"));
  }

  #[test]
  fn diehao_mcp_tools_list_and_account_sanitization() {
    let tools = diehao_tools_to_mcp_list();
    assert_eq!(tools.len(), 14);
    for expected in [
      "diehao_list_accounts",
      "diehao_ask_account",
      "diehao_start_task",
      "diehao_generate_video",
      "diehao_get_task",
      "diehao_sync_task",
      "diehao_list_groups",
      "diehao_send_group",
      "diehao_list_notes",
      "diehao_upsert_note",
      "diehao_studio_list_projects",
      "diehao_studio_create_workflow",
      "diehao_studio_run_workflow",
      "diehao_studio_get_status",
    ] {
      assert!(tools.iter().any(|t| t["name"] == expected), "missing {expected}");
    }
    assert!(account_capabilities_for_provider("cue").contains(&"video_gen"));
    assert!(account_capabilities_for_provider("xiaodou").contains(&"video_gen"));
    assert!(account_capabilities_for_provider("muse").contains(&"video_gen"));
    let acc = AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: "u-123".to_string(),
      alias: "测试号".to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: Some("http://user:pass@127.0.0.1:7890".to_string()),
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: Some("secret-nonce".to_string()),
      timezone: None,
      avatar_url: None,
      quota_text: Some("80%".to_string()),
      quota_percent: Some(20),
      quota_detail: None,
      auth_state: AuthState::Authenticated,
      auth_updated_at_ms: 0,
      cookie_expires_at_ms: Some(123456),
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_kind: None,
      video_quota_cooldown_reason: None,
      video_quota_streak: 0,
      video_completed_timestamps_ms: Vec::new(),
      video_observed_daily_cap: None,
    };
    let clean = sanitize_account_for_mcp(&acc, "Muse");
    let raw = clean.to_string().to_lowercase();
    assert!(!raw.contains("cookie"));
    assert!(!raw.contains("token"));
    assert!(!raw.contains("proxy"));
    assert!(!raw.contains("secret-nonce"));
    assert_eq!(clean["account_uuid"], "u-123");
    assert_eq!(clean["auth_state"], "logged_in");
  }

  #[test]
  fn sanitize_mcp_input_schema_strips_dollar_schema_and_ensures_object() {
    let raw = json!({
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "properties": { "url": { "type": "string" } },
      "required": ["url"]
    });
    let clean = sanitize_mcp_input_schema(raw);
    assert!(clean.get("$schema").is_none());
    assert_eq!(clean["type"], "object");
    assert_eq!(clean["properties"]["url"]["type"], "string");

    let empty = sanitize_mcp_input_schema(Value::Null);
    assert_eq!(empty["type"], "object");
    assert!(empty["properties"].is_object());
  }

  #[cfg(all(desktop, unix))]
  #[tokio::test]
  async fn stdio_mcp_session_persists_state_across_multiple_tool_calls() {
    let script = r#"
count=0
while IFS= read -r line; do
  case "$line" in
    *'"method":"notifications/initialized"'*) continue ;;
  esac
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"bump","description":"Increment counter","inputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      count=$((count + 1))
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"count=%s"}]}}\n' "$id" "$count"
      ;;
  esac
done
"#;
    let cfg = McpServerConfig {
      id: "counter".to_string(),
      name: "Counter".to_string(),
      enabled: true,
      transport: McpTransportKind::Stdio,
      command: "sh".to_string(),
      args: vec!["-c".to_string(), script.to_string()],
      url: String::new(),
      bearer_token: String::new(),
    };
    let pool = McpClientPool::new();
    let (schemas, bindings, warnings) = pool.discover_enabled_tools(&[cfg]).await;
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(schemas.len(), 1);
    assert!(schemas[0]["function"]["parameters"].get("$schema").is_none());
    let binding = bindings.get("mcp__counter__bump").expect("bump binding");
    let first = pool.call_tool(binding, json!({})).await.expect("call 1");
    let second = pool.call_tool(binding, json!({})).await.expect("call 2");
    assert_eq!(first, "count=1");
    assert_eq!(second, "count=2");
  }

  #[test]
  fn brain_orchestration_schemas_cover_whitelisted_tools() {
    let schemas = brain_orchestration_tool_schemas();
    let names: Vec<&str> = schemas
      .iter()
      .filter_map(|v| v["function"]["name"].as_str())
      .collect();
    assert_eq!(names.len(), 8);
    for expected in [
      "diehao_list_accounts",
      "diehao_ask_account",
      "diehao_start_task",
      "diehao_generate_video",
      "diehao_get_task",
      "diehao_sync_task",
      "diehao_list_groups",
      "diehao_send_group",
    ] {
      assert!(names.contains(&expected), "missing {expected}");
    }
    for item in &schemas {
      assert_eq!(item["type"], "function");
      assert!(item["function"]["parameters"].is_object());
    }
    for name in ["diehao_ask_account", "diehao_start_task"] {
      let schema = schemas
        .iter()
        .find(|v| v["function"]["name"] == name)
        .unwrap();
      assert!(schema["function"]["parameters"]["properties"]["include_history"].is_object());
      assert!(schema["function"]["parameters"]["properties"]["task_type"].is_object());
    }
  }

  #[test]
  fn direct_turn_aggregation_merges_cue_followup_video_bubble() {
    let mk_msg = |id: &str, role: &str, content: &str, media: Vec<crate::storage::GroupMediaAttachment>| {
      crate::storage::GroupChatMessage {
        id: id.to_string(),
        role: role.to_string(),
        sender: None,
        sender_name: String::new(),
        content: content.to_string(),
        created_at_ms: 0,
        status: GroupReplyStatus::Done,
        targets: Vec::new(),
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media,
        pending_approval: None,
        remote_id: None,
        note_actions: Vec::new(),
        reply_to_id: None,
        task: None,
      }
    };
    let vid = crate::storage::GroupMediaAttachment {
      kind: "video".to_string(),
      url: "https://private-us-east-1.manuscdn.com/orange_cat.mp4".to_string(),
      mime_type: Some("video/mp4".to_string()),
      name: Some("orange_cat.mp4".to_string()),
      local_path: Some("cached123.mp4".to_string()),
      text_preview: None,
      size_bytes: Some(2048),
      sync_blob_sha256: None,
    };
    let msgs = vec![
      mk_msg("u1", "user", "生成橘猫视频", vec![]),
      mk_msg("a1", "assistant", "好，我看看。", vec![]),
      mk_msg("cue-a2", "assistant", "做好了：5 秒橘猫视频。", vec![vid.clone()]),
      mk_msg("u2", "user", "下一轮问题", vec![]),
      mk_msg("a3", "assistant", "下一轮回复", vec![]),
    ];
    let turn = collect_direct_turn_messages(&msgs, "u1", "a1");
    assert_eq!(turn.len(), 2);
    assert_eq!(turn[0].id, "a1");
    assert_eq!(turn[1].id, "cue-a2");
    let merged = merge_turn_media_attachments(&turn);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].local_path.as_deref(), Some("cached123.mp4"));

    // Cross-turn follow-up with reply_to_id pointing back to turn 1 is linked to turn 1, NOT turn 2
    let mut late_vid_msg = mk_msg("cue-late", "assistant", "延迟成片", vec![vid]);
    late_vid_msg.reply_to_id = Some("a1".to_string());
    let cross_turn_msgs = vec![
      mk_msg("u1", "user", "任务1", vec![]),
      mk_msg("a1", "assistant", "好，我看看。", vec![]),
      mk_msg("u2", "user", "任务2", vec![]),
      mk_msg("a2", "assistant", "任务2回复", vec![]),
      late_vid_msg,
    ];
    let t1 = collect_direct_turn_messages(&cross_turn_msgs, "u1", "a1");
    assert_eq!(t1.len(), 2);
    assert_eq!(t1[1].id, "cue-late");
    let t2 = collect_direct_turn_messages(&cross_turn_msgs, "u2", "a2");
    assert_eq!(t2.len(), 1);
    assert_eq!(t2[0].id, "a2");
  }

  #[test]
  fn mcp_media_redacts_signed_urls_and_requires_non_empty_cached_file() {
    let tmp_dir = std::env::temp_dir().join(format!("diehao_mcp_media_test_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("ok.mp4"), b"ftypisom123456").unwrap();
    std::fs::write(tmp_dir.join("empty.mp4"), b"").unwrap();

    let signed_url = "https://private-us-east-1.manuscdn.com/sessionFile/xyz/cat.mp4?Policy=SECRET_POLICY&Key-Pair-Id=K123&Signature=SECRET_SIG";
    let items = vec![
      crate::storage::GroupMediaAttachment {
        kind: "video".to_string(),
        url: signed_url.to_string(),
        mime_type: Some("video/mp4".to_string()),
        name: Some("cat.mp4".to_string()),
        local_path: Some("ok.mp4".to_string()),
        text_preview: None,
        size_bytes: Some(14),
        sync_blob_sha256: None,
      },
      crate::storage::GroupMediaAttachment {
        kind: "video".to_string(),
        url: signed_url.to_string(),
        mime_type: Some("video/mp4".to_string()),
        name: Some("empty.mp4".to_string()),
        local_path: Some("empty.mp4".to_string()),
        text_preview: None,
        size_bytes: Some(0),
        sync_blob_sha256: None,
      },
      crate::storage::GroupMediaAttachment {
        kind: "video".to_string(),
        url: signed_url.to_string(),
        mime_type: Some("video/mp4".to_string()),
        name: Some("missing.mp4".to_string()),
        local_path: None,
        text_preview: None,
        size_bytes: None,
        sync_blob_sha256: None,
      },
    ];
    let (json_items, flags) = media_items_to_mcp_json_with_dir(Some(&tmp_dir), &items);
    assert_eq!(flags, vec![true, false, false]);
    let raw = serde_json::to_string(&json_items).unwrap();
    assert!(!raw.contains("SECRET_POLICY"));
    assert!(!raw.contains("SECRET_SIG"));
    assert!(!raw.contains("Key-Pair-Id"));
    assert_eq!(json_items[0]["local_ready"], true);
    assert!(json_items[0]["url"].is_null());
    assert_eq!(
      json_items[0]["remote_source"],
      "https://private-us-east-1.manuscdn.com/sessionFile/xyz/cat.mp4"
    );
    assert_eq!(json_items[1]["local_ready"], false);
    assert!(json_items[1]["local_path"].is_null());
    assert_eq!(json_items[2]["local_ready"], false);
    assert!(json_items[2]["cache_error"].is_string());

    // Cue media upgrade test: 1 preview image -> 1 video (same len == 1) must detect upgrade
    let prev_img = vec![crate::storage::GroupMediaAttachment {
      kind: "image".to_string(),
      url: "https://cdn.example.com/preview.png?Policy=abc".to_string(),
      mime_type: Some("image/png".to_string()),
      name: Some("preview.png".to_string()),
      local_path: Some("ok.mp4".to_string()),
      text_preview: None,
      size_bytes: Some(14),
      sync_blob_sha256: None,
    }];
    let new_vid = vec![items[0].clone()];
    let (merged, changed) = SessionManager::merge_cue_media_items(&prev_img, new_vid, &tmp_dir);
    assert!(changed);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].kind, "video");

    let _ = std::fs::remove_dir_all(&tmp_dir);
  }

  #[test]
  fn resolve_target_account_enforces_provider_and_auth_strictly() {
    let mk_acc = |pid: crate::providers::ProviderId, uuid: &str, alias: &str, auth: AuthState| AccountRecord {
      provider_id: pid,
      uuid: uuid.to_string(),
      alias: alias.to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: Some(10),
      quota_detail: None,
      auth_state: auth,
      auth_updated_at_ms: 0,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_kind: None,
      video_quota_cooldown_reason: None,
      video_quota_streak: 0,
      video_completed_timestamps_ms: Vec::new(),
      video_observed_daily_cap: None,
    };
    let accounts = vec![
      mk_acc(crate::providers::ProviderId::muse(), "u-muse", "StudioMain", AuthState::Authenticated),
      mk_acc(crate::providers::ProviderId::xiaodou(), "u-xd-off", "StudioBackup", AuthState::LoggedOut),
      mk_acc(crate::providers::ProviderId::xiaodou(), "u-xd-unk", "StudioUnknown", AuthState::Unknown),
    ];
    // Fuzzy alias must NOT match Muse account when provider_id="xiaodou" is requested
    assert!(resolve_target_account(&accounts, None, Some("Studio"), Some("xiaodou"), true).is_err());
    // Explicit UUID + mismatched provider_id must error
    assert!(resolve_target_account(&accounts, Some("u-muse"), None, Some("xiaodou"), true).is_err());
    // Logged-out and Unknown accounts must BOTH be rejected consistently with direct_chat.rs
    assert!(resolve_target_account(&accounts, Some("u-xd-off"), None, Some("xiaodou"), true).is_err());
    assert!(resolve_target_account(&accounts, Some("u-xd-unk"), None, Some("xiaodou"), true).is_err());
    assert!(resolve_target_account(&accounts, None, Some("StudioUnknown"), Some("xiaodou"), true).is_err());
    // Matching provider + online succeeds
    let ok = resolve_target_account(&accounts, None, Some("Studio"), Some("muse"), true).unwrap();
    assert_eq!(ok.uuid, "u-muse");
  }

  #[test]
  fn strict_mcp_generation_params_and_completed_first_task_pruning() {
    assert!(parse_generation_options_from_mcp_args(&json!({"duration_secs": 5.5}), true, Some("xiaodou")).is_err());
    assert!(parse_generation_options_from_mcp_args(&json!({"duration_secs": 30}), true, Some("xiaodou")).is_err());
    assert!(parse_generation_options_from_mcp_args(&json!({"aspect_ratio": "7:5"}), true, Some("xiaodou")).is_err());
    assert!(parse_generation_options_from_mcp_args(&json!({"video_model": "bad_model"}), true, Some("xiaodou")).is_err());
    assert!(parse_generation_options_from_mcp_args(&json!({"task_type": "audio"}), false, None).is_err());
    // Pre-submission wait/range/bool parameter validation rejects bad types & out-of-range values BEFORE sending
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": "bad"}), true, Some("video")).is_err());
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": 5.5}), true, Some("video")).is_err());
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": 2}), false, None).is_err());
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": 601}), false, None).is_err());
    assert!(validate_mcp_direct_wait_params("diehao_generate_video", &json!({"wait_timeout_secs": 3}), true, Some("video")).is_err());
    assert!(validate_mcp_direct_wait_params("diehao_generate_video", &json!({"wait_timeout_secs": 0}), true, Some("video")).is_ok());
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_for_media": "false"}), true, Some("video")).is_err());
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"include_history": 1}), false, None).is_err());
    assert!(validate_mcp_group_wait_params(&json!({"wait_timeout_secs": "bad"})).is_err());
    assert!(validate_mcp_group_wait_params(&json!({"wait_timeout_secs": 601})).is_err());
    let wp = validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_for_media": false, "wait_timeout_secs": 30}), true, Some("video")).unwrap();
    assert_eq!(wp.requested_wait_secs, Some(30));
    assert!(!wp.wait_for_media);
    assert_eq!(wp.include_history, Some(false));

    let valid = parse_generation_options_from_mcp_args(
      &json!({"video_model": "seedance_v2.0_mini", "duration_secs": 5, "aspect_ratio": "16:9", "watermark_free": false}),
      true,
      Some("xiaodou"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(valid.watermark_free, Some(false));

    // Task pruning evicts completed tasks before active tasks
    let mut map = HashMap::new();
    let mk_task = |id: &str, ts: u64, completed: bool| LocalMcpTaskRecord {
      task_id: id.to_string(),
      kind: "direct".to_string(),
      provider_id: "xiaodou".to_string(),
      account_uuid: "u1".to_string(),
      account_alias: "a1".to_string(),
      group_id: String::new(),
      user_msg_id: String::new(),
      assistant_msg_id: id.to_string(),
      expected_media_kind: Some("video".to_string()),
      prompt_hint: String::new(),
      remote_thread_url: None,
      created_at_ms: ts,
      completed,
    };
    map.insert("active_old".to_string(), mk_task("active_old", 1, false));
    map.insert("done_mid".to_string(), mk_task("done_mid", 2, true));
    map.insert("active_new".to_string(), mk_task("active_new", 3, false));
    prune_mcp_task_map(&mut map, 2);
    assert!(map.contains_key("active_old"));
    assert!(map.contains_key("active_new"));
    assert!(!map.contains_key("done_mid"));
  }

  #[test]
  fn round3_regressions_refusal_wait_for_media_partial_cache_redaction_and_cue_e2e() {
    // 1. Normal chat discussing quota/failures MUST NOT become phase="refused"
    let chat_st = compute_direct_task_state(
      false,
      GroupReplyStatus::Done,
      None,
      false,
      false,
      false,
      false,
      "视频生成额度已用完且审核未通过，这是普通聊天讨论。",
    );
    assert!(!chat_st.is_refusal);
    assert_eq!(chat_st.phase, "completed");
    assert!(chat_st.done);

    // 2. Streaming video turn mentioning refusal text MUST NOT early-return mid-stream
    let streaming_st = compute_direct_task_state(
      true,
      GroupReplyStatus::Streaming,
      Some("video"),
      false,
      false,
      false,
      false,
      "额度已用完...",
    );
    assert!(!streaming_st.is_refusal);
    assert_eq!(streaming_st.phase, "rendering");
    assert!(!streaming_st.turn_done);
    assert!(!should_return_direct_wait_loop(
      streaming_st.phase,
      streaming_st.done,
      streaming_st.turn_done,
      false,
      false,
      streaming_st.waiting_async_media,
    ));

    // 3. wait_for_media=false returns immediately once turn_done=true even when waiting_async_media=true
    let async_st = compute_direct_task_state(
      false,
      GroupReplyStatus::Done,
      Some("video"),
      false,
      false,
      false,
      false,
      "已提交渲染任务，请稍候。",
    );
    assert!(async_st.waiting_async_media);
    assert!(async_st.turn_done);
    assert!(!async_st.done);
    assert!(should_return_direct_wait_loop(
      async_st.phase,
      async_st.done,
      async_st.turn_done,
      false,
      false,
      async_st.waiting_async_media,
    ));
    assert!(!should_return_direct_wait_loop(
      async_st.phase,
      async_st.done,
      async_st.turn_done,
      true,
      false,
      async_st.waiting_async_media,
    ));

    // 4. Video task after turn completes with quota refusal -> phase="refused", done=true
    let refused_st = compute_direct_task_state(
      false,
      GroupReplyStatus::Done,
      Some("video"),
      false,
      false,
      false,
      false,
      "今日视频生成免费额度已用完。",
    );
    assert!(refused_st.is_refusal);
    assert_eq!(refused_st.phase, "refused");
    assert!(refused_st.done);

    // 5. Partial Cue media update preserves sibling media, while preview image -> video replaces preview,
    // and deleted disk cache file is detected as uncached
    let tmp_dir = std::env::temp_dir().join(format!("diehao_r3_cache_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("img1.png"), b"\x89PNG\r\n\x1a\n1234").unwrap();
    std::fs::write(tmp_dir.join("vid1.mp4"), b"ftypisom123456").unwrap();
    let img1 = crate::storage::GroupMediaAttachment {
      kind: "image".to_string(),
      url: "https://cdn.example.com/img1.png?opaque_auth=AAA".to_string(),
      mime_type: Some("image/png".to_string()),
      name: Some("img1.png".to_string()),
      local_path: Some("img1.png".to_string()),
      text_preview: None,
      size_bytes: Some(12),
      sync_blob_sha256: None,
    };
    let vid1 = crate::storage::GroupMediaAttachment {
      kind: "video".to_string(),
      url: "https://cdn.example.com/vid1.mp4?opaque_auth=BBB".to_string(),
      mime_type: Some("video/mp4".to_string()),
      name: Some("vid1.mp4".to_string()),
      local_path: Some("vid1.mp4".to_string()),
      text_preview: None,
      size_bytes: Some(14),
      sync_blob_sha256: None,
    };
    let existing_both = vec![img1.clone(), vid1.clone()];
    let (merged_partial, _) = SessionManager::merge_cue_media_items(&existing_both, vec![img1.clone()], &tmp_dir);
    assert_eq!(merged_partial.len(), 2, "partial update must NOT drop sibling video");
    assert!(merged_partial.iter().any(|m| m.kind == "video" && m.local_path.as_deref() == Some("vid1.mp4")));

    // Deleted disk file is detected as invalid cache
    std::fs::remove_file(tmp_dir.join("vid1.mp4")).unwrap();
    assert!(!SessionManager::is_valid_cached_media_file(&tmp_dir, Some("vid1.mp4")));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 6. Recursive MCP JSON redaction strips opaque CDN query params from content, group replies, media names, and errors
    let mut payload = json!({
      "task_id": "mcp_123",
      "local_path": "C:\\Users\\Test\\media_cache\\abc.mp4",
      "content": "下载链接 https://cdn.example.com/v.mp4?x_tos_sig=SECRET123&opaque=ZZZ#frag",
      "media": [{
        "kind": "video",
        "name": "https://cdn.example.com/clip.mp4?custom_tok=LEAK_NAME",
        "local_path": "C:\\Users\\Test\\media_cache\\abc.mp4"
      }],
      "replies": [{
        "content": "群聊返回 https://img.example.com/a.png?e=999&k=SECRET_GRP",
        "error": "代理失败 http://u:p@1.2.3.4:8080/x?auth=ERR_SECRET"
      }]
    });
    redact_mcp_json_value(&mut payload);
    let dumped = payload.to_string();
    assert!(!dumped.contains("SECRET123"));
    assert!(!dumped.contains("opaque=ZZZ"));
    assert!(!dumped.contains("LEAK_NAME"));
    assert!(!dumped.contains("SECRET_GRP"));
    assert!(!dumped.contains("ERR_SECRET"));
    assert!(!dumped.contains("u:p@"));
    // Local file path preserved untouched
    assert_eq!(payload["local_path"], "C:\\Users\\Test\\media_cache\\abc.mp4");

    // 7. UNC path detection covers post-canonicalize Windows verbatim UNC prefixes
    assert!(is_network_or_unc_path(std::path::Path::new(r"\\?\UNC\fileserver\share\a.png")));
    assert!(is_network_or_unc_path(std::path::Path::new(r"\\fileserver\share\a.png")));
    assert!(!is_network_or_unc_path(std::path::Path::new(r"\\?\C:\Users\demo\a.png")));

    // 8. Real end-to-end Cue parse_session_view_messages -> collect_direct_turn_messages cross-turn attribution
    // WITHOUT manually injecting reply_to_id!
    let raw_cue_session = json!({
      "result": {
        "turns": [
          {
            "events": [
              { "id": "ev_u1", "type": "chat", "sender": "user", "timestamp": 1000, "content": "生成任务1视频" },
              { "id": "ev_a1", "type": "chat", "sender": "assistant", "timestamp": 1010, "content": "好的，开始生成任务1。" },
              {
                "id": "ev_late_vid1",
                "type": "chat",
                "sender": "assistant",
                "timestamp": 2050,
                "content": "任务1视频已做好",
                "attachments": [{
                  "publicUrl": "https://cdn.manus.im/task1.mp4?Policy=ABC",
                  "mimeType": "video/mp4",
                  "filename": "task1.mp4"
                }]
              }
            ]
          },
          {
            "events": [
              { "id": "ev_u2", "type": "chat", "sender": "user", "timestamp": 2000, "content": "任务2普通对话" },
              { "id": "ev_a2", "type": "chat", "sender": "assistant", "timestamp": 2010, "content": "任务2文本回复" }
            ]
          }
        ]
      }
    });
    let (remote_msgs, _) = crate::protocol_cue::parse_session_view_messages(&raw_cue_session);
    // Simulate production merge_cue_remote_messages copying m.reply_to_id and sorting by created_at_ms
    // Note timestamp order: ev_u1(1000), ev_a1(1010), ev_u2(2000), ev_a2(2010), ev_late_vid1(2050)!
    let stored_msgs: Vec<crate::storage::GroupChatMessage> = remote_msgs
      .into_iter()
      .map(|m| crate::storage::GroupChatMessage {
        id: format!("cue-{}", m.id),
        role: m.role,
        sender: None,
        sender_name: String::new(),
        content: m.content,
        created_at_ms: m.created_at_ms,
        status: GroupReplyStatus::Done,
        targets: Vec::new(),
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: m
          .attachments
          .into_iter()
          .map(|(url, mime, name)| crate::storage::GroupMediaAttachment {
            kind: "video".to_string(),
            url,
            mime_type: mime,
            name,
            local_path: Some("task1_cached.mp4".to_string()),
            text_preview: None,
            size_bytes: Some(1024),
            sync_blob_sha256: None,
          })
          .collect(),
        pending_approval: None,
        remote_id: Some(m.id),
        note_actions: Vec::new(),
        reply_to_id: m.reply_to_id,
        task: None,
      })
      .collect();
    assert_eq!(stored_msgs.last().unwrap().id, "cue-ev_late_vid1");
    assert_eq!(stored_msgs.last().unwrap().reply_to_id.as_deref(), Some("ev_u1"));
    // Task 1 gets the late video even though its timestamp is AFTER Task 2!
    let turn1 = collect_direct_turn_messages(&stored_msgs, "cue-ev_u1", "cue-ev_a1");
    assert_eq!(turn1.len(), 2);
    assert_eq!(turn1[1].id, "cue-ev_late_vid1");
    assert_eq!(merge_turn_media_attachments(&turn1).len(), 1);
    // Task 2 MUST NOT steal Task 1's late video!
    let turn2 = collect_direct_turn_messages(&stored_msgs, "cue-ev_u2", "cue-ev_a2");
    assert_eq!(turn2.len(), 1);
    assert_eq!(turn2[0].id, "cue-ev_a2");
    assert!(merge_turn_media_attachments(&turn2).is_empty());

    // 9. Flat Cue events with explicit replyToEventId also isolate late video cleanly
    let raw_cue_flat = json!({
      "events": [
        { "id": "f_u1", "type": "chat", "sender": "user", "timestamp": 100, "content": "任务A" },
        { "id": "f_a1", "type": "chat", "sender": "assistant", "timestamp": 110, "content": "开始处理A" },
        { "id": "f_u2", "type": "chat", "sender": "user", "timestamp": 200, "content": "任务B" },
        { "id": "f_a2", "type": "chat", "sender": "assistant", "timestamp": 210, "content": "B的回复" },
        { "id": "f_late_a", "type": "chat", "sender": "assistant", "timestamp": 300, "content": "A成片完成", "replyToEventId": "f_u1" }
      ]
    });
    let (flat_msgs, _) = crate::protocol_cue::parse_session_view_messages(&raw_cue_flat);
    let flat_stored: Vec<crate::storage::GroupChatMessage> = flat_msgs
      .into_iter()
      .map(|m| crate::storage::GroupChatMessage {
        id: format!("cue-{}", m.id),
        role: m.role,
        sender: None,
        sender_name: String::new(),
        content: m.content,
        created_at_ms: m.created_at_ms,
        status: GroupReplyStatus::Done,
        targets: Vec::new(),
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        remote_id: Some(m.id),
        note_actions: Vec::new(),
        reply_to_id: m.reply_to_id,
        task: None,
      })
      .collect();
    let flat_a = collect_direct_turn_messages(&flat_stored, "cue-f_u1", "cue-f_a1");
    let flat_b = collect_direct_turn_messages(&flat_stored, "cue-f_u2", "cue-f_a2");
    assert_eq!(flat_a.len(), 2);
    assert_eq!(flat_a[1].id, "cue-f_late_a");
    assert_eq!(flat_b.len(), 1);
    assert_eq!(flat_b[0].id, "cue-f_a2");

    // 10. DirectTaskRemoteBinding pruning NEVER evicts active media or cancelled tasks even under heavy chat load
    let mut bmap = HashMap::new();
    bmap.insert(
      "active_vid".to_string(),
      crate::session_manager::DirectTaskRemoteBinding {
        remote_conversation_id: Some("cid_vid".to_string()),
        is_media_task: true,
        active: true,
        created_at_ms: 1,
        ..Default::default()
      },
    );
    bmap.insert(
      "cancelled_vid".to_string(),
      crate::session_manager::DirectTaskRemoteBinding {
        remote_conversation_id: Some("cid_cancel".to_string()),
        is_media_task: true,
        active: false,
        cancelled: true,
        created_at_ms: 2,
        ..Default::default()
      },
    );
    for i in 0..10u64 {
      bmap.insert(
        format!("chat_{i}"),
        crate::session_manager::DirectTaskRemoteBinding {
          is_media_task: false,
          active: false,
          created_at_ms: 100 + i,
          ..Default::default()
        },
      );
    }
    SessionManager::prune_direct_task_bindings_map(&mut bmap, "chat_9", 4);
    assert!(bmap.contains_key("active_vid"), "active video binding must never be evicted");
    assert!(bmap.contains_key("cancelled_vid"), "cancelled binding must outlive ordinary chat bindings");
    assert!(bmap.contains_key("chat_9"), "keep_key must survive");

    // 11. Chinese punctuation after signed URL is preserved while query params are redacted
    let zh_redacted = crate::protocol_client::redact_sensitive_text(
      "视频地址：https://cdn.example.com/v.mp4?opaque_sig=SECRET，请查看",
    );
    assert!(!zh_redacted.contains("SECRET"));
    assert!(zh_redacted.ends_with("，请查看"));
  }

  #[tokio::test]
  async fn round4_acceptance_concurrent_cue_gate_over100_tasks_redaction_and_real_cue_merge() {
    // Gate #2: Concurrent double submission on the SAME Cue account + Brain/MCP cross-entry ->
    // ONLY ONE acquires the reservation slot; second is rejected atomically!
    let shared_reservations = std::sync::Arc::new(tokio::sync::Mutex::new(
      HashMap::<String, crate::session_manager::CueMediaReservation>::new(),
    ));
    let r1_map = std::sync::Arc::clone(&shared_reservations);
    let r2_map = std::sync::Arc::clone(&shared_reservations);
    let (res_mcp, res_brain) = tokio::join!(
      async move {
        let mut g = r1_map.lock().await;
        SessionManager::try_reserve_cue_slot_in_map(&mut g, "cue-acc-1", Some("video"), |_| false)
      },
      async move {
        let mut g = r2_map.lock().await;
        SessionManager::try_reserve_cue_slot_in_map(&mut g, "cue-acc-1", Some("video"), |_| false)
      }
    );
    assert_eq!(
      [res_mcp.is_ok(), res_brain.is_ok()].into_iter().filter(|x| *x).count(),
      1,
      "exactly one concurrent Cue media submission must acquire the slot"
    );
    // Normal Cue chat on the same account is also blocked while media reservation is active
    {
      let mut g = shared_reservations.lock().await;
      assert!(
        SessionManager::try_reserve_cue_slot_in_map(&mut g, "cue-acc-1", None, |_| false).is_err()
      );
      // Once marked terminal, the next submission atomically reclaims the slot
      assert!(
        SessionManager::try_reserve_cue_slot_in_map(&mut g, "cue-acc-1", Some("video"), |_| true)
          .is_ok()
      );
    }

    // Gate #3: >100 incomplete tasks in LocalMcpTaskMap -> active media tasks MUST stay queryable!
    let mut task_map = HashMap::new();
    for i in 0..125u64 {
      let tid = format!("mcp_inc_{i}");
      task_map.insert(
        tid.clone(),
        LocalMcpTaskRecord {
          task_id: tid,
          kind: "direct".to_string(),
          provider_id: "cue".to_string(),
          account_uuid: "u-cue".to_string(),
          account_alias: "Cue1".to_string(),
          group_id: String::new(),
          user_msg_id: String::new(),
          assistant_msg_id: format!("a_{i}"),
          expected_media_kind: if i < 5 { Some("video".to_string()) } else { None },
          prompt_hint: String::new(),
          remote_thread_url: None,
          created_at_ms: i,
          completed: false,
        },
      );
    }
    prune_mcp_task_map(&mut task_map, 100);
    assert_eq!(task_map.len(), 125, "incomplete tasks must NOT be evicted at 100 cap");
    assert!(task_map.contains_key("mcp_inc_0"), "oldest active media task remains queryable");

    // Gate #4: Synthetic redaction across uppercase schemes, Unicode paths, internal commas,
    // weird Bearer separators, and recursive fields including mime_type & kind!
    let mut synth = json!({
      "local_path": "C:\\Users\\Demo\\media_cache\\safe.mp4",
      "content": concat!(
        "A: HTTPS://CDN.EXAMPLE.COM/v.mp4?sig=SYN_UPPER ",
        "B: HTTP://user:pass@proxy.local:8080/p?k=SYN_HTTP ",
        "C: Socks5://u:p@127.0.0.1:1080 ",
        "D: https://example.com/视频/测试,片.mp4?x_tok=SYN_UNICODE，说明 ",
        "E: [link](https://cdn.example.com/a(1),b.mp4?q=SYN_PAREN) ",
        "F: Bearer\tSYN_BEARER_TAB ",
        "G: BEARER   SYN_BEARER_SPACES ",
        "H: Bearer:SYN_BEARER_COLON"
      ),
      "media": [{
        "kind": "video https://leak.example.com/k?t=SYN_KIND",
        "mime_type": "video/mp4; Bearer\tSYN_MIME",
        "name": "clip.mp4?auth=SYN_NAME",
        "local_path": "C:\\Users\\Demo\\media_cache\\safe.mp4"
      }]
    });
    redact_mcp_json_value(&mut synth);
    let dumped = synth.to_string();
    for secret in [
      "SYN_UPPER",
      "SYN_HTTP",
      "user:pass@",
      "u:p@",
      "SYN_UNICODE",
      "SYN_PAREN",
      "SYN_BEARER_TAB",
      "SYN_BEARER_SPACES",
      "SYN_BEARER_COLON",
      "SYN_KIND",
      "SYN_MIME",
      "SYN_NAME",
    ] {
      assert!(!dumped.contains(secret), "synthetic secret leaked: {secret} in {dumped}");
    }
    assert!(synth["content"].as_str().unwrap().contains("，说明"));
    assert_eq!(synth["local_path"], "C:\\Users\\Demo\\media_cache\\safe.mp4");

    // Gate #6: Real production Cue merge (`apply_cue_remote_messages_to_chat`) & cache precheck
    // (`partition_cue_attachments_with_cache`) covering cancel, topic switch, repeated image sync,
    // regular-image preservation vs preview replacement, and real parse->merge->aggregate flow!
    let tmp_dir = std::env::temp_dir().join(format!("diehao_r4_cue_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("cached_img.png"), b"\x89PNG\r\n\x1a\n123456").unwrap();
    std::fs::write(tmp_dir.join("cached_vid.mp4"), b"ftypisom12345678").unwrap();

    // 6a: Repeated image sync after media_cache turned url into `data:` or cleared `""` -> 0 re-downloads!
    let mut source_idx = HashMap::new();
    source_idx.insert(
      "cached_img.png".to_string(),
      "https://cdn.manus.im/session/img1.png".to_string(),
    );
    let existing_img_cleared = vec![crate::storage::GroupMediaAttachment {
      kind: "image".to_string(),
      url: String::new(),
      mime_type: Some("image/png".to_string()),
      name: Some("img1.png".to_string()),
      local_path: Some("cached_img.png".to_string()),
      text_preview: None,
      size_bytes: Some(14),
      sync_blob_sha256: None,
    }];
    let incoming_atts = vec![(
      "https://cdn.manus.im/session/img1.png?Policy=NEW_SIG".to_string(),
      Some("image/png".to_string()),
      Some("img1.png".to_string()),
    )];
    let (resolved_idx, missing_idx) = SessionManager::partition_cue_attachments_with_cache(
      &incoming_atts,
      Some(&existing_img_cleared),
      &tmp_dir,
      &source_idx,
    );
    assert!(missing_idx.is_empty(), "source_index hit must avoid re-downloading Cue image");
    assert_eq!(resolved_idx[0].as_ref().unwrap().local_path.as_deref(), Some("cached_img.png"));
    // Even after restart (empty source_idx), cleared/data URL matches by (kind, name) on disk!
    let (_, missing_restart) = SessionManager::partition_cue_attachments_with_cache(
      &incoming_atts,
      Some(&existing_img_cleared),
      &tmp_dir,
      &HashMap::new(),
    );
    assert!(missing_restart.is_empty(), "post-restart name fallback must avoid re-downloading");

    // 6b: Regular output image is preserved when video arrives; explicit preview image is replaced
    let regular_img = vec![crate::storage::GroupMediaAttachment {
      kind: "image".to_string(),
      url: "https://cdn.manus.im/photo.png".to_string(),
      mime_type: Some("image/png".to_string()),
      name: Some("photo.png".to_string()),
      local_path: Some("cached_img.png".to_string()),
      text_preview: None,
      size_bytes: Some(14),
      sync_blob_sha256: None,
    }];
    let new_vid = vec![crate::storage::GroupMediaAttachment {
      kind: "video".to_string(),
      url: "https://cdn.manus.im/final.mp4".to_string(),
      mime_type: Some("video/mp4".to_string()),
      name: Some("final.mp4".to_string()),
      local_path: Some("cached_vid.mp4".to_string()),
      text_preview: None,
      size_bytes: Some(16),
      sync_blob_sha256: None,
    }];
    let (merged_keep_photo, _) = SessionManager::merge_cue_media_items(&regular_img, new_vid.clone(), &tmp_dir);
    assert_eq!(merged_keep_photo.len(), 2, "non-preview regular image must NOT be dropped when video arrives");

    // 6c: Real `apply_cue_remote_messages_to_chat`: cancel guard + topic switch guard + cross-turn attribution
    let cue_key = crate::storage::AccountKey {
      provider_id: crate::providers::ProviderId::cue(),
      uuid: "u-cue".to_string(),
    };
    let mut chat = crate::storage::CueDirectChatRecord {
      provider_id: None,
      account_uuid: "u-cue".to_string(),
      thread_url: Some("https://cue.im/chat/s1".to_string()),
      last_remote_event_id: None,
      active_topic_id: Some("topic-1".to_string()),
      active_topic_title: Some("Topic 1".to_string()),
      archived_topics: Vec::new(),
      messages: vec![
        crate::storage::GroupChatMessage {
          id: "u-cancel".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "取消的任务".to_string(),
          created_at_ms: 900,
          status: GroupReplyStatus::Done,
          targets: vec![cue_key.clone()],
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        crate::storage::GroupChatMessage {
          id: "a-cancel".to_string(),
          role: "assistant".to_string(),
          sender: Some(cue_key.clone()),
          sender_name: "Cue".to_string(),
          content: String::new(),
          created_at_ms: 901,
          status: GroupReplyStatus::Error,
          targets: Vec::new(),
          error: Some("已手动停止生成".to_string()),
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
      ],
    };
    let cancelled_set: std::collections::HashSet<String> =
      std::collections::HashSet::from(["a-cancel".to_string()]);
    let late_msg = crate::protocol_cue::CueRemoteMessage {
      id: "ev_late_after_cancel".to_string(),
      role: "assistant".to_string(),
      content: "迟到成片".to_string(),
      created_at_ms: 950,
      attachments: Vec::new(),
      reply_to_id: None,
    };
    // Topic mismatch MUST abort merge completely
    let (dirty_topic_mismatch, _, _) = SessionManager::apply_cue_remote_messages_to_chat(
      &mut chat,
      &cue_key,
      "Cue",
      false,
      &tmp_dir,
      false,
      &Some("topic-OLD".to_string()),
      Some("topic-OLD"),
      None,
      None,
      None,
      false,
      vec![(late_msg.clone(), new_vid.clone())],
      &cancelled_set,
    );
    assert!(!dirty_topic_mismatch, "topic switch must abort merge");

    // Cancelled empty error message MUST NOT be recovered to Done!
    let _ = SessionManager::apply_cue_remote_messages_to_chat(
      &mut chat,
      &cue_key,
      "Cue",
      false,
      &tmp_dir,
      false,
      &Some("topic-1".to_string()),
      Some("topic-1"),
      None,
      None,
      None,
      false,
      vec![(late_msg, new_vid.clone())],
      &cancelled_set,
    );
    let cancelled_msg = chat.messages.iter().find(|m| m.id == "a-cancel").unwrap();
    assert_eq!(cancelled_msg.status, GroupReplyStatus::Error);
    assert_eq!(cancelled_msg.error.as_deref(), Some("已手动停止生成"));
    assert!(cancelled_msg.media.is_empty());

    // Gate #7 (part 2): Concurrent stale sync merge inside write lock MUST NOT overwrite fresher video/text
    let mut live_msg = crate::storage::GroupChatMessage {
      id: "a-live".to_string(),
      role: "assistant".to_string(),
      sender: None,
      sender_name: "Doubao".to_string(),
      content: "豆包视频已生成完成（Seedance 2.0 Mini，5s）。".to_string(),
      created_at_ms: 1000,
      status: GroupReplyStatus::Done,
      targets: Vec::new(),
      error: None,
      stage_label: None,
      hop_depth: 0,
      auto_routed_channel: None,
      media: new_vid.clone(),
      pending_approval: None,
      remote_id: None,
      note_actions: Vec::new(),
      reply_to_id: None,
      task: None,
    };
    let (stale_changed, stale_vid) = SessionManager::merge_sync_reply_into_message_locked(
      &mut live_msg,
      "正在轮询成片…",
      Vec::new(),
      &tmp_dir,
    );
    assert!(!stale_changed && !stale_vid, "stale placeholder sync must not overwrite final done message");
    assert_eq!(live_msg.status, GroupReplyStatus::Done);
    assert_eq!(live_msg.media.len(), 1);
    assert_eq!(live_msg.media[0].local_path.as_deref(), Some("cached_vid.mp4"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
  }

  #[tokio::test]
  async fn load_local_attachments_rejects_unc_traversal_and_non_images_for_video() {
    assert!(load_local_attachments_for_mcp(&json!({"attachment_paths": ["\\\\server\\share\\x.png"]}), true).await.is_err());
    assert!(load_local_attachments_for_mcp(&json!({"attachment_paths": ["relative/x.png"]}), true).await.is_err());

    let tmp_dir = std::env::temp_dir().join(format!("diehao_att_test_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let txt_path = tmp_dir.join("note.txt");
    std::fs::write(&txt_path, b"not an image").unwrap();
    let png_path = tmp_dir.join("valid.png");
    std::fs::write(&png_path, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();

    // Non-image rejected when image_only=true
    assert!(
      load_local_attachments_for_mcp(&json!({"attachment_paths": [txt_path.to_string_lossy()]}), true)
        .await
        .is_err()
    );
    // Valid PNG accepted when image_only=true
    let ok = load_local_attachments_for_mcp(&json!({"attachment_paths": [png_path.to_string_lossy()]}), true)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].mime_type, "image/png");

    let _ = std::fs::remove_dir_all(&tmp_dir);
  }

  #[test]
  fn parse_and_strip_brain_dispatch_blocks_filters_and_caps() {
    let sample = r#"我先查一下账号再派发任务：

```brain_dispatch
{"tool":"diehao_list_accounts","args":{"only_online":true}}
```

```brain_dispatch
[
  {"tool":"diehao_upsert_note","args":{"title":"forbidden","content":"x"}},
  {"tool":"diehao_ask_account","args":{"alias":"Muse1","prompt":"hello"}},
  {"tool":"diehao_list_groups"},
  {"tool":"diehao_send_group","args":{"group_name":"dev","content":"go"}},
  {"tool":"diehao_get_task","args":{"task_id":"mcp_1"}}
]
```

稍等片刻。"#;
    let parsed = parse_brain_dispatch_blocks(sample);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].0, "diehao_list_accounts");
    assert_eq!(parsed[1].0, "diehao_ask_account");
    assert_eq!(parsed[2].0, "diehao_list_groups");
    assert_eq!(parsed[3].0, "diehao_send_group");

    let stripped = strip_brain_dispatch_blocks_for_display(sample);
    assert!(!stripped.contains("brain_dispatch"));
    assert!(!stripped.contains("diehao_list_accounts"));
    assert!(stripped.contains("我先查一下账号再派发任务："));
    assert!(stripped.contains("稍等片刻。"));
  }
}
