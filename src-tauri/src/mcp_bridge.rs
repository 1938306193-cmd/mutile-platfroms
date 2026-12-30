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
  created_at_ms: u64,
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
            "type": "number",
            "description": "可选，目标视频时长（秒），如 5 / 10 / 15。"
          },
          "aspect_ratio": {
            "type": "string",
            "description": "可选，画幅比例，如 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9。"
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
          "wait_timeout_secs": { "type": "number", "description": "可选，同步等待回复的超时秒数（默认 90，范围 5~600）。" }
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
            "type": "number",
            "description": "可选，目标视频时长（秒），如 5 / 10 / 15。"
          },
          "aspect_ratio": {
            "type": "string",
            "description": "可选，画幅比例，如 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9。"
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
            "type": "number",
            "description": "可选，视频时长（秒），豆包默认 5（支持 5/10），Cue/Muse 可指定 5~15。"
          },
          "aspect_ratio": {
            "type": "string",
            "description": "可选，画幅比例，如 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9。"
          },
          "watermark_free": {
            "type": "boolean",
            "description": "可选，豆包视频是否优先使用无水印接口下载（默认 true）。"
          },
          "wait_timeout_secs": {
            "type": "number",
            "description": "可选，等待成片落盘的超时秒数（默认 0 立即返回 task_id；传入 5~600 则持续同步等待直到视频落盘或超时）。"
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
  if let Some(uid) = account_uuid.map(str::trim).filter(|s| !s.is_empty()) {
    let acc = accounts
      .iter()
      .find(|a| a.uuid == uid)
      .ok_or_else(|| format!("未找到 UUID 为「{uid}」的账号"))?;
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
    let found = accounts
      .iter()
      .find(|a| {
        a.alias.to_lowercase() == lower
          && provider_id
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
            .unwrap_or(true)
      })
      .or_else(|| accounts.iter().find(|a| a.alias.to_lowercase().contains(&lower)))
      .ok_or_else(|| format!("未找到别名匹配「{name}」的账号"))?;
    if video_only && !supports_video_gen_provider(found.provider_id.as_str()) {
      return Err(format!(
        "账号「{}」所属平台「{}」暂不支持视频生成（支持 muse / cue / xiaodou）",
        found.alias,
        found.provider_id.as_str()
      ));
    }
    return Ok(found);
  }
  if let Some(pf) = provider_id.map(str::trim).filter(|s| !s.is_empty()) {
    if video_only && !supports_video_gen_provider(&pf.to_ascii_lowercase()) {
      return Err(format!(
        "平台「{pf}」暂不支持视频生成，请选择 muse / cue / xiaodou"
      ));
    }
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
      provider_id
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
        .unwrap_or(true)
    })
    .filter(|a| a.auth_state != AuthState::LoggedOut)
    .collect();
  if candidates.is_empty() {
    return Err(if video_only {
      "未找到可用的在线视频账号，请先在叠号中登录 Muse / Cue / 豆包账号".to_string()
    } else {
      "未找到可用的在线账号，请先在叠号中登录账号".to_string()
    });
  }
  candidates.sort_by_key(|a| {
    let online_rank = if a.auth_state == AuthState::Authenticated { 0u8 } else { 1u8 };
    let used_pct = a.quota_percent.unwrap_or(50);
    (online_rank, used_pct)
  });
  Ok(candidates[0])
}

fn parse_generation_options_from_mcp_args(
  args: &Value,
  force_video: bool,
) -> Option<crate::protocol_client::DirectGenerationOptions> {
  let task_type = if force_video {
    Some("video".to_string())
  } else {
    args
      .get("task_type")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string)
  };
  let video_model = args
    .get("video_model")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let duration_secs = args
    .get("duration_secs")
    .and_then(|v| v.as_u64())
    .map(|n| n.clamp(1, 600) as u32);
  let aspect_ratio = args
    .get("aspect_ratio")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let watermark_free = args.get("watermark_free").and_then(|v| v.as_bool());
  if task_type.is_none()
    && video_model.is_none()
    && duration_secs.is_none()
    && aspect_ratio.is_none()
    && watermark_free.is_none()
  {
    return None;
  }
  Some(crate::protocol_client::DirectGenerationOptions {
    task_type,
    video_model,
    duration_secs,
    aspect_ratio,
    watermark_free,
  })
}

fn is_terminal_media_refusal(text: &str) -> bool {
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return false;
  }
  [
    "不可用于创作",
    "升级正式订阅",
    "免费体验套餐",
    "订阅标准套餐专属能力",
    "今日视频生成免费次数",
    "次数已用完",
    "额度已用完",
    "免费额度已用完",
    "开通订阅",
    "畅享更多额度",
    "视频生成额度已用完",
    "视频生成失败",
    "内容未通过",
    "审核未通过",
    "回复“我同意”",
    "回复\"我同意\"",
    "需要你确认一次",
    "710022004",
    "710022002",
    "风控",
  ]
  .iter()
  .any(|kw| trimmed.contains(kw))
}

fn collect_direct_turn_messages<'a>(
  messages: &'a [crate::storage::GroupChatMessage],
  assistant_msg_id: &str,
) -> Vec<&'a crate::storage::GroupChatMessage> {
  let Some(start_idx) = messages.iter().position(|m| m.id == assistant_msg_id) else {
    return Vec::new();
  };
  let mut out = Vec::new();
  for m in &messages[start_idx..] {
    if m.role == "user" {
      break;
    }
    out.push(m);
  }
  out
}

fn merge_turn_media_attachments(
  turn_msgs: &[&crate::storage::GroupChatMessage],
) -> Vec<crate::storage::GroupMediaAttachment> {
  let mut out: Vec<crate::storage::GroupMediaAttachment> = Vec::new();
  for msg in turn_msgs {
    for item in &msg.media {
      let existing_pos = out.iter().position(|prev| {
        (!item.url.is_empty() && prev.url == item.url)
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

fn load_local_attachments_for_mcp(
  args: &Value,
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
  for item in arr {
    let raw_path = item
      .as_str()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "attachment_paths 中包含空路径".to_string())?;
    let path = std::path::Path::new(raw_path);
    if !path.is_file() {
      return Err(format!("附件文件不存在或不是普通文件: {raw_path}"));
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("读取附件元数据失败: {e}"))?;
    if meta.len() > 50 * 1024 * 1024 {
      return Err(format!("附件超过 50MB 上限: {raw_path}"));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("读取附件失败: {e}"))?;
    let name = path
      .file_name()
      .and_then(|s| s.to_str())
      .unwrap_or("attachment")
      .to_string();
    let mime_type = SessionManager::mime_from_cache_filename(&name).to_string();
    let data_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    out.push(crate::protocol_client::DirectUploadAttachment {
      name,
      mime_type,
      data_base64,
      size: bytes.len(),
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

fn media_items_to_mcp_json(
  app: &AppHandle,
  media: &[crate::storage::GroupMediaAttachment],
) -> Vec<Value> {
  let cache_dir = app
    .path()
    .app_data_dir()
    .ok()
    .map(|d| d.join("media_cache"));
  media
    .iter()
    .map(|m| {
      let local_abs = m.local_path.as_deref().and_then(|lp| {
        let p = cache_dir.as_ref()?.join(lp);
        p.exists().then(|| p.to_string_lossy().into_owned())
      });
      json!({
        "kind": m.kind,
        "name": m.name,
        "mime_type": m.mime_type,
        "url": m.url,
        "local_path": local_abs,
        "size_bytes": m.size_bytes,
      })
    })
    .collect()
}

async fn store_mcp_task(tasks: &LocalMcpTaskMap, rec: LocalMcpTaskRecord) {
  let mut guard = tasks.lock().await;
  guard.insert(rec.task_id.clone(), rec);
  if guard.len() > 100 {
    let mut entries: Vec<(String, u64)> = guard
      .iter()
      .map(|(k, v)| (k.clone(), v.created_at_ms))
      .collect();
    entries.sort_by_key(|(_, ts)| *ts);
    let drop_n = entries.len().saturating_sub(100);
    for (k, _) in entries.into_iter().take(drop_n) {
      guard.remove(&k);
    }
  }
}

async fn snapshot_task_result(
  app: &AppHandle,
  mgr: &SessionManager,
  rec: &LocalMcpTaskRecord,
) -> Value {
  let snap = mgr.get_snapshot().await;
  if rec.kind == "direct" {
    let chat_opt = snap.cue_direct_chats.iter().find(|c| {
      c.provider_id
        .as_ref()
        .map(|p| p.as_str())
        .unwrap_or("cue")
        == rec.provider_id
        && c.account_uuid == rec.account_uuid
    });
    let turn_msgs: Vec<&crate::storage::GroupChatMessage> = chat_opt
      .map(|c| {
        let active = collect_direct_turn_messages(&c.messages, &rec.assistant_msg_id);
        if !active.is_empty() {
          active
        } else {
          c.archived_topics
            .iter()
            .find_map(|t| {
              let found = collect_direct_turn_messages(&t.messages, &rec.assistant_msg_id);
              if found.is_empty() { None } else { Some(found) }
            })
            .unwrap_or_default()
        }
      })
      .unwrap_or_default();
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
      let done = !any_in_flight;
      let mut merged_parts: Vec<String> = Vec::new();
      for m in &turn_msgs {
        let t = m.content.trim();
        if !t.is_empty() && !merged_parts.iter().any(|p| p == t) {
          merged_parts.push(t.to_string());
        }
      }
      let merged_content = merged_parts.join("\n\n");
      let merged_media = merge_turn_media_attachments(&turn_msgs);
      let media_json = media_items_to_mcp_json(app, &merged_media);
      let media_ready = match rec.expected_media_kind.as_deref() {
        Some(expected) => merged_media.iter().any(|m| m.kind == expected),
        None => !merged_media.is_empty(),
      };
      let waiting_async_media = done
        && effective_status == GroupReplyStatus::Done
        && rec.expected_media_kind.is_some()
        && !media_ready
        && !is_terminal_media_refusal(&merged_content);
      let effective_error = if merged_content.is_empty() && merged_media.is_empty() {
        latest.error.clone()
      } else if latest.status == GroupReplyStatus::Error {
        latest.error.clone()
      } else {
        None
      };
      return json!({
        "task_id": rec.task_id,
        "kind": "direct",
        "done": done,
        "status": status_to_str(effective_status),
        "expected_media_kind": rec.expected_media_kind,
        "media_ready": media_ready,
        "waiting_async_media": waiting_async_media,
        "followup_message_count": turn_msgs.len().saturating_sub(1),
        "account": {
          "provider_id": rec.provider_id,
          "account_uuid": rec.account_uuid,
          "alias": rec.account_alias,
        },
        "content": merged_content,
        "media": media_json,
        "error": effective_error,
      });
    }
    return json!({
      "task_id": rec.task_id,
      "kind": "direct",
      "done": false,
      "status": "pending",
      "expected_media_kind": rec.expected_media_kind,
      "media_ready": false,
      "waiting_async_media": false,
      "followup_message_count": 0,
      "account": {
        "provider_id": rec.provider_id,
        "account_uuid": rec.account_uuid,
        "alias": rec.account_alias,
      },
      "content": "",
      "media": [],
      "error": Value::Null,
    });
  }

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
          "content": m.content,
          "media": media_items_to_mcp_json(app, &m.media),
          "error": m.error,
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
  match tool_name {
    "diehao_list_accounts" => {
      let snap = mgr.get_snapshot().await;
      let provider_filter = args
        .get("provider_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let only_online = args
        .get("only_online")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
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
        .filter(|a| !only_online || a.auth_state != AuthState::LoggedOut)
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
      let gen_options = parse_generation_options_from_mcp_args(args, is_video_tool);
      let video_only = is_video_tool
        || gen_options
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
      let attachments = load_local_attachments_for_mcp(args)?;
      let include_history = args
        .get("include_history")
        .and_then(|v| v.as_bool())
        .or(if is_video_tool { Some(false) } else { None });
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
      let expected_media_kind = gen_options
        .as_ref()
        .and_then(crate::protocol_client::DirectGenerationOptions::expected_media_kind)
        .map(ToString::to_string);
      let snap_after = Box::pin(mgr.send_direct_message_with_generation_options(
        app,
        &pid,
        &target_uuid,
        prompt,
        attachments,
        include_history,
        gen_options,
      ))
      .await?;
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
      let assistant_msg_id = chat_after
        .and_then(|c| {
          c.messages
            .iter()
            .rev()
            .find(|m| m.role != "user" && !prev_ids.contains(&m.id))
            .or_else(|| c.messages.iter().rev().find(|m| m.role != "user"))
            .map(|m| m.id.clone())
        })
        .ok_or_else(|| "消息已提交但未找到回复消息记录".to_string())?;
      let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
      let rec = LocalMcpTaskRecord {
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
        created_at_ms: now_epoch_ms(),
      };
      store_mcp_task(tasks, rec.clone()).await;

      let requested_wait_secs = args.get("wait_timeout_secs").and_then(|v| v.as_u64());
      let is_async_return = tool_name == "diehao_start_task"
        || (is_video_tool && requested_wait_secs.unwrap_or(0) == 0);
      if is_async_return {
        return Ok(json!({
          "task_id": task_id,
          "status": "submitted",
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
      let wait_for_media = args
        .get("wait_for_media")
        .and_then(|v| v.as_bool())
        .unwrap_or(is_video_tool || expected_media_kind.is_some());
      let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
      let mut last_remote_sync = tokio::time::Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(tokio::time::Instant::now);
      loop {
        let cur = snapshot_task_result(app, mgr, &rec).await;
        let done = cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
        let media_ready = cur.get("media_ready").and_then(|v| v.as_bool()).unwrap_or(false);
        let waiting_async_media = cur
          .get("waiting_async_media")
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
        let status_str = cur.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let is_error_state = matches!(status_str, "error" | "needs_auth" | "waiting_approval");
        let ready_to_return = if !done {
          false
        } else if !wait_for_media || media_ready || is_error_state || !waiting_async_media {
          true
        } else {
          false
        };
        if ready_to_return || tokio::time::Instant::now() >= deadline {
          return Ok(cur);
        }
        if done
          && wait_for_media
          && waiting_async_media
          && last_remote_sync.elapsed() >= Duration::from_secs(6)
        {
          last_remote_sync = tokio::time::Instant::now();
          if let Some(parsed_pid) = crate::providers::ProviderId::parse(&rec.provider_id) {
            let _ = mgr
              .sync_direct_task_from_remote(
                app,
                &parsed_pid,
                &rec.account_uuid,
                &rec.assistant_msg_id,
                Some(&rec.prompt_hint),
              )
              .await;
          }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
      }
    }
    "diehao_get_task" => {
      let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 task_id".to_string())?;
      let sync_remote = args
        .get("sync_remote")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let rec = tasks
        .lock()
        .await
        .get(task_id)
        .cloned()
        .ok_or_else(|| format!("未找到任务「{task_id}」"))?;
      if sync_remote && rec.kind == "direct" && supports_video_gen_provider(&rec.provider_id) {
        if let Some(parsed_pid) = crate::providers::ProviderId::parse(&rec.provider_id) {
          let _ = mgr
            .sync_direct_task_from_remote(
              app,
              &parsed_pid,
              &rec.account_uuid,
              &rec.assistant_msg_id,
              Some(&rec.prompt_hint),
            )
            .await;
        }
      }
      Ok(snapshot_task_result(app, mgr, &rec).await)
    }
    "diehao_sync_task" => {
      let task_id = args
        .get("task_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 task_id".to_string())?;
      let rec = tasks
        .lock()
        .await
        .get(task_id)
        .cloned()
        .ok_or_else(|| format!("未找到任务「{task_id}」"))?;
      let synced = if rec.kind == "direct" && supports_video_gen_provider(&rec.provider_id) {
        if let Some(parsed_pid) = crate::providers::ProviderId::parse(&rec.provider_id) {
          mgr
            .sync_direct_task_from_remote(
              app,
              &parsed_pid,
              &rec.account_uuid,
              &rec.assistant_msg_id,
              Some(&rec.prompt_hint),
            )
            .await?
        } else {
          false
        }
      } else {
        false
      };
      let mut out = snapshot_task_result(app, mgr, &rec).await;
      if let Some(obj) = out.as_object_mut() {
        obj.insert("synced".to_string(), json!(synced));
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
      let attachments = load_local_attachments_for_mcp(args)?;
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
        created_at_ms: now_epoch_ms(),
      };
      store_mcp_task(tasks, rec.clone()).await;

      let wait_secs = args
        .get("wait_timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(90)
        .min(600);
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
          return Ok(cur);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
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
              "content": [{ "type": "text", "text": err }],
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
    let turn = collect_direct_turn_messages(&msgs, "a1");
    assert_eq!(turn.len(), 2);
    assert_eq!(turn[0].id, "a1");
    assert_eq!(turn[1].id, "cue-a2");
    let merged = merge_turn_media_attachments(&turn);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].local_path.as_deref(), Some("cached123.mp4"));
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
