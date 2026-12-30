use crate::storage::GroupMediaAttachment;
use base64::Engine as _;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

static PROTOCOL_CLIENT_CACHE: OnceLock<Mutex<HashMap<(String, u64), reqwest::Client>>> = OnceLock::new();

pub type SubmissionCheckpoint<'a, Receipt> =
  &'a (dyn Fn(Receipt) -> futures_util::future::BoxFuture<'a, Result<(), String>> + Send + Sync);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectUploadAttachment {
  pub name: String,
  pub mime_type: String,
  #[serde(default)]
  pub data_base64: String,
  #[serde(default)]
  pub size: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub local_path: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub extracted_text: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectGenerationOptions {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub task_type: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub video_model: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub duration_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub aspect_ratio: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub watermark_free: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub wait_for_media: Option<bool>,
}

impl DirectGenerationOptions {
  pub fn is_video_task(&self) -> bool {
    self
      .task_type
      .as_deref()
      .map(str::trim)
      .is_some_and(|t| t.eq_ignore_ascii_case("video") || t.eq_ignore_ascii_case("video_gen"))
  }

  pub fn is_image_task(&self) -> bool {
    self
      .task_type
      .as_deref()
      .map(str::trim)
      .is_some_and(|t| t.eq_ignore_ascii_case("image") || t.eq_ignore_ascii_case("image_gen"))
  }

  pub fn validate_aspect_ratio(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
      return Ok(None);
    }
    let normalized = trimmed.replace('：', ":").replace('x', ":").replace('X', ":");
    match normalized.as_str() {
      "16:9" | "9:16" | "1:1" | "3:4" | "4:3" | "21:9" => Ok(Some(normalized)),
      _ => Err(format!(
        "不支持的画幅比例「{trimmed}」，仅支持 auto / 16:9 / 9:16 / 1:1 / 3:4 / 4:3 / 21:9"
      )),
    }
  }

  pub fn normalized_aspect_ratio(&self) -> Option<String> {
    let raw = self.aspect_ratio.as_deref()?;
    Self::validate_aspect_ratio(raw).ok().flatten()
  }

  pub fn expected_media_kind(&self) -> Option<&'static str> {
    if self.is_video_task() {
      Some("video")
    } else if self.is_image_task() {
      Some("image")
    } else {
      None
    }
  }

  fn contains_duration_hint(text: &str, secs: u32) -> bool {
    let lower = text.to_ascii_lowercase();
    let num = secs.to_string();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&num) {
      let start = search_from + rel;
      let end = start + num.len();
      let prev_ok = lower[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_digit());
      if prev_ok {
        let rest = lower[end..].trim_start_matches(' ');
        if rest.starts_with('秒') {
          return true;
        }
        if let Some(after_s) = rest.strip_prefix('s') {
          let next_ok = after_s
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphabetic());
          if next_ok {
            return true;
          }
        }
      }
      search_from = end;
    }
    false
  }

  pub fn format_prompt_for_natural_video_provider(&self, prompt: &str) -> String {
    let trimmed = prompt.trim();
    if !self.is_video_task()
      && !self.is_image_task()
      && self.duration_secs.is_none()
      && self.normalized_aspect_ratio().is_none()
    {
      return trimmed.to_string();
    }
    let mut hints = Vec::new();
    if let Some(secs) = self.duration_secs.filter(|s| *s > 0) {
      if !Self::contains_duration_hint(trimmed, secs) {
        hints.push(format!("时长 {secs} 秒"));
      }
    }
    if let Some(ratio) = self.normalized_aspect_ratio() {
      if !trimmed.contains(&ratio) {
        hints.push(format!("画幅比例 {ratio}"));
      }
    }
    if let Some(model) = self.video_model.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      if !trimmed.to_ascii_lowercase().contains(&model.to_ascii_lowercase()) {
        let label = if self.is_image_task() { "模型" } else { "视频模型" };
        hints.push(format!("{label} {model}"));
      }
    }
    let lower = trimmed.to_ascii_lowercase();
    let base = if self.is_video_task() {
      let has_video_verb = trimmed.contains("视频") || lower.contains("video");
      if !has_video_verb {
        format!("请生成一段视频：{trimmed}")
      } else {
        trimmed.to_string()
      }
    } else if self.is_image_task() {
      let has_image_verb = trimmed.contains("图片")
        || trimmed.contains("画一")
        || trimmed.contains("生成图")
        || trimmed.contains("生图")
        || lower.contains("image")
        || lower.contains("draw")
        || lower.contains("picture");
      if !has_image_verb {
        format!("请生成一张图片：{trimmed}")
      } else {
        trimmed.to_string()
      }
    } else {
      trimmed.to_string()
    };
    if hints.is_empty() {
      base
    } else {
      format!("{base}\n（参数要求：{}）", hints.join("，"))
    }
  }
}

#[derive(Debug)]
pub enum ProtocolOutcome<T> {
  Ok(T),
  NeedsAuth(String),
  NeedsApproval {
    partial_text: String,
    thread_url: Option<String>,
    approval: crate::storage::DirectApprovalRequest,
  },
  FallbackWebView(String),
}

#[derive(Debug, Clone)]
pub struct ProtocolReply {
  pub text: String,
  pub media: Vec<GroupMediaAttachment>,
  pub thread_url: Option<String>,
}

pub fn build_fresh_protocol_http_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  let is_dynamic = proxy_url.is_some_and(crate::proxy_bridge::is_dynamic_rotating_proxy);
  let connect_timeout_secs = timeout_secs.clamp(8, 18);
  let mut builder = crate::platform::new_reqwest_client_builder_with_alpn(true)
    .http1_only()
    .tcp_nodelay(true)
    .user_agent(CHROME_UA)
    .connect_timeout(Duration::from_secs(connect_timeout_secs))
    .timeout(Duration::from_secs(timeout_secs));
  if is_dynamic {
    builder = builder.pool_max_idle_per_host(0);
  } else {
    builder = builder
      .pool_idle_timeout(Duration::from_secs(10))
      .pool_max_idle_per_host(2)
      .tcp_keepalive(Duration::from_secs(30));
  }

  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)?;
    let proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造协议代理失败: {e}"))?;
    builder = builder.no_proxy().proxy(proxy);
  }

  builder
    .build()
    .map_err(|e| format!("初始化协议 HTTP 客户端失败: {e}"))
}

pub fn build_fresh_http1_protocol_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  let connect_timeout_secs = timeout_secs.clamp(8, 18);
  let mut builder = crate::platform::new_reqwest_client_builder_with_alpn(true)
    .user_agent(CHROME_UA)
    .http1_only()
    .tcp_nodelay(true)
    .pool_max_idle_per_host(0)
    .connect_timeout(Duration::from_secs(connect_timeout_secs))
    .timeout(Duration::from_secs(timeout_secs));
  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)?;
    let proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造协议代理失败: {e}"))?;
    builder = builder.no_proxy().proxy(proxy);
  }
  builder
    .build()
    .map_err(|e| format!("初始化 HTTP/1.1 协议客户端失败: {e}"))
}

pub fn is_pre_send_connect_or_tls_chain(chain: &str, is_connect: bool) -> bool {
  if is_connect {
    return true;
  }
  let low = chain.to_ascii_lowercase();
  [
    "tls",
    "ssl",
    "handshake",
    "proxy connect",
    "tunnel",
    "connection refused",
    "dns error",
    "certificate",
  ]
  .iter()
  .any(|kw| low.contains(kw))
}

pub fn is_pre_send_connect_or_tls_error(err: &reqwest::Error) -> bool {
  let chain = format_reqwest_error(err);
  is_pre_send_connect_or_tls_chain(&chain, err.is_connect())
}

pub fn is_retryable_transport_or_tls_chain(chain: &str, is_connect: bool, is_timeout: bool, _is_request: bool, is_body: bool) -> bool {
  if is_connect || is_timeout || is_body {
    return true;
  }
  let low = chain.to_ascii_lowercase();
  [
    "tls",
    "ssl",
    "handshake",
    "unexpected eof",
    "eof",
    "connection reset",
    "broken pipe",
    "http2",
    "goaway",
    "connection closed",
    "channel closed",
    "proxy connect",
    "tunnel",
    "connection refused",
    "dns error",
  ]
  .iter()
  .any(|kw| low.contains(kw))
}

pub fn is_retryable_transport_or_tls_error(err: &reqwest::Error) -> bool {
  let chain = format_reqwest_error(err);
  is_retryable_transport_or_tls_chain(
    &chain,
    err.is_connect(),
    err.is_timeout(),
    err.is_request(),
    err.is_body(),
  )
}

pub fn is_transient_pre_send_error_message(msg: &str) -> bool {
  let low = msg.to_ascii_lowercase();
  [
    "连接超时",
    "timed out",
    "timeout",
    "broken pipe",
    "connection reset",
    "unexpected eof",
    "代理隧道",
    "代理池",
    "proxy connect",
    "tunnel",
    "502 bad gateway",
    "503 service",
    "504 gateway",
    "http 502",
    "http 503",
    "http 504",
    "http 429",
    "tls",
    "handshake",
    "connection closed",
    "channel closed",
    "connection refused",
    "dns error",
  ]
  .iter()
  .any(|kw| low.contains(kw))
}

pub fn evict_protocol_http_client(proxy_url: Option<&url::Url>) {
  let Some(cache) = PROTOCOL_CLIENT_CACHE.get() else {
    return;
  };
  let Ok(mut guard) = cache.lock() else {
    return;
  };
  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream).ok();
    guard.retain(|(k, _), _| {
      k != upstream.as_str() && effective.as_ref().is_none_or(|e| k != e.as_str())
    });
  } else {
    guard.retain(|(k, _), _| !k.is_empty());
  }
}

pub fn evict_protocol_http_client_by_local_url(local_url: &str) {
  let Some(cache) = PROTOCOL_CLIENT_CACHE.get() else {
    return;
  };
  let Ok(mut guard) = cache.lock() else {
    return;
  };
  guard.retain(|(k, _), _| k != local_url);
}

#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
pub fn evict_all_protocol_http_clients() {
  let Some(cache) = PROTOCOL_CLIENT_CACHE.get() else {
    return;
  };
  if let Ok(mut guard) = cache.lock() {
    guard.clear();
  }
}

pub fn classify_transport_hint(chain: &str, is_timeout: bool, is_connect: bool) -> Option<&'static str> {
  let lower = chain.to_ascii_lowercase();
  if lower.contains("503") || lower.contains("tunnel") {
    Some("代理隧道不可用，请检查账号代理或系统代理节点")
  } else if lower.contains("407") {
    Some("代理认证失败 (HTTP 407)")
  } else if is_timeout || lower.contains("timed out") || lower.contains("timeout") {
    Some("连接超时")
  } else if is_connect {
    Some("网络连接失败，请检查代理或网络")
  } else {
    None
  }
}

pub fn sanitize_url_for_mcp(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.starts_with("data:") {
    return None;
  }
  let mut parsed = url::Url::parse(trimmed).ok()?;
  if !matches!(parsed.scheme(), "http" | "https") {
    return None;
  }
  let _ = parsed.set_username("");
  let _ = parsed.set_password(None);
  parsed.set_query(None);
  parsed.set_fragment(None);
  Some(parsed.to_string())
}

fn is_sensitive_param_key(key: &str) -> bool {
  let low = key.trim().to_ascii_lowercase();
  matches!(
    low.as_str(),
    "policy"
      | "signature"
      | "key-pair-id"
      | "x-amz-signature"
      | "x-amz-security-token"
      | "x-amz-credential"
      | "token"
      | "access_token"
      | "refresh_token"
      | "sessionid"
      | "sessionid_ss"
      | "sid_tt"
      | "sid_guard"
      | "passport_csrf_token"
      | "passport_csrf_token_default"
      | "mstoken"
      | "x-bogus"
      | "a_bogus"
      | "auth"
      | "sig"
      | "sign"
      | "key"
      | "apikey"
      | "api_key"
      | "secret"
      | "password"
      | "passwd"
      | "pwd"
      | "cookie"
      | "authorization"
  ) || low.contains("token")
    || low.contains("signature")
    || low.contains("secret")
    || low.contains("cookie")
    || low.contains("session")
    || low.contains("passwd")
    || low.contains("password")
}

fn find_next_url_scheme_offset(rest: &str) -> Option<usize> {
  let bytes = rest.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i].is_ascii_alphabetic() {
      let tail = &rest[i..];
      let matched = [
        "https://",
        "http://",
        "socks5h://",
        "socks5://",
        "wss://",
        "ws://",
      ]
      .iter()
      .any(|scheme| {
        tail.len() >= scheme.len()
          && tail.is_char_boundary(scheme.len())
          && tail[..scheme.len()].eq_ignore_ascii_case(scheme)
      });
      if matched {
        return Some(i);
      }
    }
    i += 1;
  }
  None
}

fn is_url_stop_char(c: char) -> bool {
  c.is_whitespace()
    || matches!(
      c,
      '"' | '\''
        | '`'
        | '<'
        | '>'
        | '['
        | ']'
        | '{'
        | '}'
        | '，'
        | '。'
        | '；'
        | '：'
        | '！'
        | '？'
        | '、'
        | '（'
        | '）'
        | '【'
        | '】'
        | '《'
        | '》'
        | '“'
        | '”'
        | '‘'
        | '’'
    )
}

fn scan_url_candidate_len(url_rest: &str) -> usize {
  let mut open_parens = 0usize;
  let mut raw_end = url_rest.len();
  for (idx, c) in url_rest.char_indices() {
    if is_url_stop_char(c) {
      raw_end = idx;
      break;
    }
    if c == '(' {
      open_parens = open_parens.saturating_add(1);
    } else if c == ')' {
      if open_parens == 0 {
        raw_end = idx;
        break;
      }
      open_parens -= 1;
    }
  }
  // Strip trailing sentence punctuation (e.g. `,`, `.`, `;`, `:`) while preserving
  // internal punctuation such as commas inside URL paths/queries (`a,b?k=v`).
  let mut end = raw_end;
  while end > 0 {
    let slice = &url_rest[..end];
    if let Some(last_ch) = slice.chars().next_back() {
      if matches!(last_ch, ',' | '.' | ';' | ':') {
        end -= last_ch.len_utf8();
        continue;
      }
    }
    break;
  }
  end
}

fn redact_malformed_url_candidate(candidate: &str) -> String {
  let without_frag = candidate.split('#').next().unwrap_or(candidate);
  let (base, had_q) = match without_frag.split_once('?') {
    Some((b, _)) => (b, true),
    None => (without_frag, false),
  };
  let masked_base = if let Some((scheme, rest_after)) = base.split_once("://") {
    let authority_end = rest_after.find('/').unwrap_or(rest_after.len());
    let authority = &rest_after[..authority_end];
    let path_part = &rest_after[authority_end..];
    if let Some((_, host_part)) = authority.rsplit_once('@') {
      format!("{scheme}://redacted@{host_part}{path_part}")
    } else {
      base.to_string()
    }
  } else {
    base.to_string()
  };
  if had_q {
    format!("{masked_base}?<redacted>")
  } else {
    masked_base
  }
}

fn redact_urls_in_text(input: &str, strip_all_query: bool) -> String {
  let mut out = String::with_capacity(input.len());
  let mut cursor = 0usize;
  let bytes = input.as_bytes();
  while cursor < bytes.len() {
    let rest = &input[cursor..];
    let Some(offset) = find_next_url_scheme_offset(rest) else {
      out.push_str(rest);
      break;
    };
    out.push_str(&rest[..offset]);
    let url_start = cursor + offset;
    let url_rest = &input[url_start..];
    let url_len = scan_url_candidate_len(url_rest);
    if url_len == 0 {
      if let Some(ch) = url_rest.chars().next() {
        out.push(ch);
        cursor = url_start + ch.len_utf8();
      } else {
        break;
      }
      continue;
    }
    let candidate = &url_rest[..url_len];
    if let Ok(mut parsed) = url::Url::parse(candidate) {
      let has_cred = !parsed.username().is_empty() || parsed.password().is_some();
      let has_query = parsed.query().is_some();
      if has_cred {
        let _ = parsed.set_username("redacted");
        let _ = parsed.set_password(None);
      }
      if strip_all_query {
        parsed.set_query(None);
        parsed.set_fragment(None);
        out.push_str(parsed.as_str());
        if has_query {
          out.push_str("?<redacted>");
        }
      } else {
        if has_query {
          let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| {
              if is_sensitive_param_key(&k) {
                (k.into_owned(), "<redacted>".to_string())
              } else {
                (k.into_owned(), v.into_owned())
              }
            })
            .collect();
          parsed.set_query(None);
          {
            let mut qp = parsed.query_pairs_mut();
            for (k, v) in pairs {
              qp.append_pair(&k, &v);
            }
          }
        }
        out.push_str(parsed.as_str());
      }
    } else if strip_all_query {
      out.push_str(&redact_malformed_url_candidate(candidate));
    } else {
      out.push_str(candidate);
    }
    cursor = url_start + url_len;
  }
  out
}

fn redact_bearer_tokens_in_text(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let mut scan = 0usize;
  let bytes = input.as_bytes();
  while scan < bytes.len() {
    let tail = &input[scan..];
    if tail.len() >= 6
      && tail.is_char_boundary(6)
      && tail[..6].eq_ignore_ascii_case("bearer")
    {
      let prev_ok = scan == 0
        || !input[..scan]
          .chars()
          .next_back()
          .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
      if prev_ok {
        let after_word = &tail[6..];
        let mut sep_len = 0usize;
        for (idx, c) in after_word.char_indices() {
          if c.is_whitespace() || matches!(c, ':' | '=') {
            sep_len = idx + c.len_utf8();
          } else {
            break;
          }
        }
        if sep_len > 0 {
          out.push_str(&tail[..6 + sep_len]);
          let tok_rest = &after_word[sep_len..];
          let tok_len = tok_rest
            .find(|c: char| {
              c.is_whitespace()
                || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}' | ']')
            })
            .unwrap_or(tok_rest.len());
          let tok = &tok_rest[..tok_len];
          if tok.is_empty() || tok == "<redacted>" {
            out.push_str(tok);
          } else {
            out.push_str("<redacted>");
          }
          scan += 6 + sep_len + tok_len;
          continue;
        }
      }
    }
    if let Some(ch) = tail.chars().next() {
      out.push(ch);
      scan += ch.len_utf8();
    } else {
      break;
    }
  }
  out
}

fn redact_kv_secrets_in_text(input: &str) -> String {
  let mut text = redact_bearer_tokens_in_text(input);

  // Redact common key=value / "key":"value" / Header: value secret patterns
  for pat in [
    "sessionid=",
    "sessionid_ss=",
    "sid_tt=",
    "sid_guard=",
    "passport_csrf_token=",
    "passport_csrf_token_default=",
    "mstoken=",
    "x-bogus=",
    "a_bogus=",
    "policy=",
    "signature=",
    "key-pair-id=",
    "access_token=",
    "refresh_token=",
    "x-amz-security-token=",
    "x-amz-signature=",
    "auth=",
    "sig=",
    "sign=",
    "token=",
    "secret=",
    "api_key=",
    "apikey=",
    "password=",
    "passwd=",
    "cookie:",
    "set-cookie:",
    "authorization:",
    "x-tt-passport-csrf-token:",
  ] {
    let mut out = String::with_capacity(text.len());
    let mut scan = 0usize;
    let mut changed = false;
    while scan < text.len() {
      let sub_low = text[scan..].to_ascii_lowercase();
      let Some(rel) = sub_low.find(pat) else {
        out.push_str(&text[scan..]);
        break;
      };
      let abs = scan + rel;
      let prev_is_word = abs > 0
        && text[..abs]
          .chars()
          .next_back()
          .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
      if prev_is_word {
        out.push_str(&text[scan..abs + 1]);
        scan = abs + 1;
        continue;
      }
      let val_start = abs + pat.len();
      out.push_str(&text[scan..val_start]);
      let after = &text[val_start..];
      let ws_prefix_len = if pat.ends_with(':') {
        after.len()
          - after
            .trim_start_matches(|c: char| c.is_whitespace() && !matches!(c, '\r' | '\n'))
            .len()
      } else {
        0
      };
      out.push_str(&after[..ws_prefix_len]);
      let val_slice = &after[ws_prefix_len..];
      let end_delim = |c: char| {
        if pat.ends_with(':') {
          matches!(c, '\r' | '\n')
        } else {
          c.is_whitespace() || matches!(c, '&' | ';' | '"' | '\'' | ',' | ')' | '}' | ']')
        }
      };
      let val_len = val_slice.find(end_delim).unwrap_or(val_slice.len());
      let val = &val_slice[..val_len];
      if val == "<redacted>" || val.is_empty() {
        out.push_str(val);
      } else {
        out.push_str("<redacted>");
        changed = true;
      }
      scan = val_start + ws_prefix_len + val_len;
    }
    if changed {
      text = out;
    }
  }

  // Redact JSON string values for sensitive keys like "token":"..." / "cookie":"..."
  for key in [
    "\"cookie\"",
    "\"token\"",
    "\"access_token\"",
    "\"refresh_token\"",
    "\"authorization\"",
    "\"sessionid\"",
    "\"password\"",
    "\"secret\"",
    "\"signature\"",
    "\"policy\"",
    "\"bearer_token\"",
  ] {
    let mut out = String::with_capacity(text.len());
    let mut scan = 0usize;
    let mut changed = false;
    while scan < text.len() {
      let sub_low = text[scan..].to_ascii_lowercase();
      let Some(rel) = sub_low.find(key) else {
        out.push_str(&text[scan..]);
        break;
      };
      let abs = scan + rel;
      let after_key = abs + key.len();
      let rest = &text[after_key..];
      let trimmed_colon = rest.trim_start();
      if let Some(after_colon) = trimmed_colon.strip_prefix(':') {
        let trimmed_val = after_colon.trim_start();
        if let Some(after_quote) = trimmed_val.strip_prefix('"') {
          let prefix_len = rest.len() - after_quote.len();
          let mut escaped = false;
          let mut val_end = after_quote.len();
          for (idx, ch) in after_quote.char_indices() {
            if escaped {
              escaped = false;
              continue;
            }
            if ch == '\\' {
              escaped = true;
            } else if ch == '"' {
              val_end = idx;
              break;
            }
          }
          out.push_str(&text[scan..after_key + prefix_len]);
          if &after_quote[..val_end] == "<redacted>" {
            out.push_str("<redacted>");
          } else {
            out.push_str("<redacted>");
            changed = true;
          }
          scan = after_key + prefix_len + val_end;
          continue;
        }
      }
      out.push_str(&text[scan..after_key]);
      scan = after_key;
    }
    if changed {
      text = out;
    }
  }
  text
}

pub fn redact_sensitive_text(raw: &str) -> String {
  if raw.is_empty() {
    return String::new();
  }
  let pass1 = redact_urls_in_text(raw, true);
  redact_kv_secrets_in_text(&pass1)
}

pub fn format_reqwest_error(err: &reqwest::Error) -> String {
  use std::error::Error as _;
  let mut parts = vec![err.to_string()];
  let mut cur = err.source();
  while let Some(src) = cur {
    let s = src.to_string();
    if !parts.last().is_some_and(|p| p == &s) {
      parts.push(s);
    }
    cur = src.source();
  }
  let chain = redact_sensitive_text(&parts.join(": "));
  match classify_transport_hint(&chain, err.is_timeout(), err.is_connect()) {
    Some(hint) => format!("{hint} ({chain})"),
    None => chain,
  }
}

pub fn build_protocol_http_client(
  proxy_url: Option<&url::Url>,
  timeout_secs: u64,
) -> Result<reqwest::Client, String> {
  let Some(upstream) = proxy_url else {
    return build_fresh_protocol_http_client(None, timeout_secs);
  };
  if crate::proxy_bridge::is_dynamic_rotating_proxy(upstream) {
    return build_fresh_protocol_http_client(Some(upstream), timeout_secs);
  }
  let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)?;
  let cache_key = (effective.as_str().to_string(), timeout_secs);
  let cache = PROTOCOL_CLIENT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  if let Ok(guard) = cache.lock() {
    if let Some(existing) = guard.get(&cache_key) {
      return Ok(existing.clone());
    }
  }

  let built = build_fresh_protocol_http_client(Some(upstream), timeout_secs)?;
  if let Ok(mut guard) = cache.lock() {
    if guard.len() > 32 {
      guard.clear();
    }
    guard.insert(cache_key, built.clone());
  }
  Ok(built)
}

fn extract_url_path_lower(url: &str) -> String {
  let no_frag = url.split('#').next().unwrap_or(url);
  let no_query = no_frag.split('?').next().unwrap_or(no_frag);
  no_query.trim().to_ascii_lowercase()
}

fn has_any_ext(s: &str, exts: &[&str]) -> bool {
  exts.iter().any(|ext| s.ends_with(ext))
}

const IMAGE_EXTS: &[&str] = &[
  ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg", ".avif", ".heic", ".heif", ".ico",
  ".image",
];
const VIDEO_EXTS: &[&str] = &[".mp4", ".webm", ".mov", ".m4v", ".mkv", ".avi"];
const AUDIO_EXTS: &[&str] = &[".mp3", ".wav", ".ogg", ".m4a", ".aac", ".flac", ".opus"];
const DOC_EXTS: &[&str] = &[
  ".txt", ".md", ".markdown", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv",
  ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".html", ".htm", ".py", ".rs", ".ts", ".js",
  ".tsx", ".jsx", ".css", ".sql", ".sh", ".toml", ".ini", ".conf", ".rtf",
];
const ARCHIVE_EXTS: &[&str] = &[
  ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".dmg", ".exe", ".apk", ".ipa",
];

pub fn classify_media_kind(url: &str, mime: Option<&str>, name: Option<&str>) -> &'static str {
  if let Some(m) = mime.map(str::trim).filter(|s| !s.is_empty()) {
    let low = m.to_ascii_lowercase();
    if low.starts_with("image/") {
      return "image";
    }
    if low.starts_with("video/") {
      return "video";
    }
    if low.starts_with("audio/") {
      return "audio";
    }
    if low.starts_with("text/")
      || low.contains("pdf")
      || low.contains("json")
      || low.contains("xml")
      || low.contains("yaml")
      || low.contains("csv")
      || low.contains("word")
      || low.contains("document")
      || low.contains("spreadsheet")
      || low.contains("excel")
      || low.contains("presentation")
      || low.contains("powerpoint")
      || low.contains("msword")
    {
      return "document";
    }
  }

  let url_low = url.trim().to_ascii_lowercase();
  if url_low.starts_with("data:image/") {
    return "image";
  }
  if url_low.starts_with("data:video/") {
    return "video";
  }
  if url_low.starts_with("data:audio/") {
    return "audio";
  }
  if url_low.starts_with("data:text/") || url_low.starts_with("data:application/pdf") {
    return "document";
  }

  let name_low = name
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  let path_low = extract_url_path_lower(url);

  for cand in [name_low.as_str(), path_low.as_str()] {
    if has_any_ext(cand, IMAGE_EXTS) {
      return "image";
    }
    if has_any_ext(cand, VIDEO_EXTS) {
      return "video";
    }
    if has_any_ext(cand, AUDIO_EXTS) {
      return "audio";
    }
    if has_any_ext(cand, DOC_EXTS) {
      return "document";
    }
    if has_any_ext(cand, ARCHIVE_EXTS) {
      return "file";
    }
  }
  if url_low.contains("mime_type=video")
    || url_low.contains("/video/tos/")
    || url_low.contains("bytevod.com")
    || url_low.contains("douyinvod.com")
    || url_low.contains("vlabvod.com")
    || url_low.contains("flow-vod")
  {
    return "video";
  }
  if url_low.contains("mime_type=image")
    || url_low.contains("imagex")
    || url_low.contains("byteimg.com")
    || url_low.contains("image_skill")
  {
    return "image";
  }
  "file"
}

pub fn is_text_previewable(mime: Option<&str>, name: Option<&str>, url: &str) -> bool {
  if let Some(m) = mime.map(str::trim).filter(|s| !s.is_empty()) {
    let low = m.to_ascii_lowercase();
    if low.starts_with("text/")
      || low.contains("json")
      || low.contains("xml")
      || low.contains("yaml")
      || low.contains("csv")
      || low.contains("javascript")
      || low.contains("typescript")
      || low.contains("markdown")
    {
      return true;
    }
    if low.starts_with("image/")
      || low.starts_with("video/")
      || low.starts_with("audio/")
      || low.contains("pdf")
      || low.contains("zip")
    {
      return false;
    }
  }
  let name_low = name
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  let path_low = extract_url_path_lower(url);
  const TEXT_EXTS: &[&str] = &[
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".html",
    ".htm", ".py", ".rs", ".ts", ".js", ".tsx", ".jsx", ".css", ".sql", ".sh", ".toml", ".ini",
    ".conf",
  ];
  TEXT_EXTS
    .iter()
    .any(|ext| name_low.ends_with(ext) || path_low.ends_with(ext))
}

fn looks_like_link_media_url(url: &str, name: &str) -> bool {
  let path_low = extract_url_path_lower(url);
  let name_low = name.trim().to_ascii_lowercase();
  let url_low = url.trim().to_ascii_lowercase();
  if has_any_ext(&path_low, IMAGE_EXTS)
    || has_any_ext(&path_low, VIDEO_EXTS)
    || has_any_ext(&path_low, AUDIO_EXTS)
    || has_any_ext(&path_low, DOC_EXTS)
    || has_any_ext(&path_low, ARCHIVE_EXTS)
    || has_any_ext(&name_low, IMAGE_EXTS)
    || has_any_ext(&name_low, VIDEO_EXTS)
    || has_any_ext(&name_low, AUDIO_EXTS)
    || has_any_ext(&name_low, DOC_EXTS)
    || has_any_ext(&name_low, ARCHIVE_EXTS)
  {
    return true;
  }
  url_low.contains("/download")
    || url_low.contains("response-content-disposition=attachment")
    || url_low.contains("content-disposition=attachment")
    || url_low.contains("download=1")
    || url_low.contains("download=true")
}

pub fn extract_markdown_media(text: &str) -> Vec<GroupMediaAttachment> {
  let mut out = Vec::new();
  let mut seen = std::collections::HashSet::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i + 3 < bytes.len() {
    let is_image_syntax = bytes[i] == b'!' && bytes[i + 1] == b'[';
    let is_link_syntax = bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!');
    if is_image_syntax || is_link_syntax {
      let label_start = if is_image_syntax { i + 2 } else { i + 1 };
      if let Some(close_bracket) = text[label_start..].find("](") {
        let label = text[label_start..label_start + close_bracket].trim();
        if label.contains('\n') {
          i += 1;
          continue;
        }
        let url_start = label_start + close_bracket + 2;
        if let Some(close_paren) = text[url_start..].find(')') {
          let raw_target = text[url_start..url_start + close_paren].trim();
          let url = raw_target
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(['<', '>']);
          let allowed_scheme = url.starts_with("https://")
            || url.starts_with("http://")
            || (is_image_syntax && url.starts_with("data:image/"));
          let keep = allowed_scheme
            && (is_image_syntax || looks_like_link_media_url(url, label));
          if keep && seen.insert(url.to_string()) {
            let inferred_kind = classify_media_kind(url, None, if label.is_empty() { None } else { Some(label) });
            let kind = if is_image_syntax && inferred_kind == "file" {
              "image"
            } else {
              inferred_kind
            };
            out.push(GroupMediaAttachment {
              kind: kind.to_string(),
              url: url.to_string(),
              mime_type: None,
              name: if label.is_empty() { None } else { Some(label.to_string()) },
              local_path: None,
              text_preview: None,
              size_bytes: None,
              sync_blob_sha256: None,
            });
          }
          i = url_start + close_paren + 1;
          continue;
        }
      }
    }
    i += 1;
  }
  out
}

pub fn is_safe_public_url(raw: &str, require_https: bool) -> bool {
  let Ok(parsed) = url::Url::parse(raw.trim()) else {
    return false;
  };
  let scheme_ok = if require_https {
    parsed.scheme() == "https"
  } else {
    matches!(parsed.scheme(), "http" | "https")
  };
  if !scheme_ok {
    return false;
  }
  match parsed.host() {
    None => false,
    Some(url::Host::Domain(dom)) => {
      let host = dom.trim_end_matches('.').to_ascii_lowercase();
      !host.is_empty() && host != "localhost" && !host.ends_with(".localhost")
    }
    Some(url::Host::Ipv4(ip)) => is_public_media_ip(ip.into()),
    Some(url::Host::Ipv6(ip)) => is_public_media_ip(ip.into()),
  }
}

fn is_public_media_ip(ip: IpAddr) -> bool {
  match ip.to_canonical() {
    IpAddr::V4(ip) => {
      let [first, second, third, _] = ip.octets();
      !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!((first, second, third), (0 | 224..=255, _, _) | (100, 64..=127, _) | (192, 0, 0) | (198, 18 | 19, _))
    }
    IpAddr::V6(ip) => {
      let segments = ip.segments();
      (segments[0] & 0xe000) == 0x2000
        && !matches!((segments[0], segments[1]), (0x2001, 0 | 0x0db8) | (0x2002, _) | (0x3fff, _))
    }
  }
}

pub(crate) async fn resolve_public_media_addrs(
  host: &str,
  port: u16,
  proxy_url: Option<&url::Url>,
) -> std::io::Result<Vec<SocketAddr>> {
  let clean_host = host.trim_matches(['[', ']']);
  if let Ok(ip) = clean_host.parse::<IpAddr>() {
    return if is_public_media_ip(ip) {
      Ok(vec![SocketAddr::new(ip, port)])
    } else {
      Err(std::io::Error::other("media host has no public address"))
    };
  }
  let dns_suffix = clean_host.trim_end_matches('.').rsplit_once('.').map(|(_, suffix)| suffix);
  let is_public_resolvable_domain = dns_suffix.is_some_and(|suffix| {
    !matches!(
      suffix.to_ascii_lowercase().as_str(),
      "arpa" | "example" | "internal" | "invalid" | "lan" | "local" | "localhost" | "onion" | "test"
    )
  });

  if proxy_url.is_some() {
    if !is_public_resolvable_domain {
      return Err(std::io::Error::other("media host has no public address"));
    }
    let doh_addrs = resolve_media_fake_ip(clean_host, port, proxy_url)
      .await
      .unwrap_or_default();
    return if doh_addrs.is_empty() {
      Err(std::io::Error::other("media host has no public address"))
    } else {
      Ok(doh_addrs)
    };
  }

  let resolved: Vec<_> = tokio::net::lookup_host((clean_host, port)).await?.collect();
  let mut addresses: Vec<_> = resolved.iter().copied()
    .filter(|address| is_public_media_ip(address.ip())).collect();
  if addresses.is_empty()
    && is_public_resolvable_domain
    && !resolved.is_empty()
    && resolved.iter().all(|address| match address.ip().to_canonical() {
      IpAddr::V4(ip) => matches!(ip.octets(), [198, 18 | 19, ..]),
      IpAddr::V6(ip) => ip.segments()[..2] == [0xfc00, 0],
    })
  {
    addresses = resolve_media_fake_ip(clean_host, port, None).await.unwrap_or_default();
  }
  if addresses.is_empty() {
    Err(std::io::Error::other("media host has no public address"))
  } else {
    Ok(addresses)
  }
}

async fn resolve_media_fake_ip(
  host: &str,
  port: u16,
  proxy_url: Option<&url::Url>,
) -> Option<Vec<SocketAddr>> {
  use futures_util::{stream::FuturesUnordered, StreamExt};

  const DOH_ENDPOINTS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
    "https://dns.alidns.com/resolve",
  ];
  let mut builder = crate::platform::new_reqwest_client_builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(5));
  if let Some(proxy_url) = proxy_url {
    let upstream = crate::proxy_bridge::resolve_local_http_proxy(proxy_url).ok()?;
    builder = builder.proxy(reqwest::Proxy::all(upstream.as_str()).ok()?);
  }
  let client = builder.build().ok()?;
  let mut tasks = FuturesUnordered::new();
  for endpoint in DOH_ENDPOINTS {
    let client = client.clone();
    let host = host.to_string();
    let endpoint = *endpoint;
    tasks.push(async move {
      let query = |kind: &'static str, record_type: u64| {
        let request = client
          .get(endpoint)
          .header(reqwest::header::ACCEPT, "application/dns-json")
          .query(&[("name", host.as_str()), ("type", kind)]);
        async move {
          let mut response = request.send().await.ok()?.error_for_status().ok()?;
          let response: serde_json::Value =
            serde_json::from_slice(&read_media_bytes(&mut response, 64 * 1024).await?).ok()?;
          if response.get("Status")?.as_u64()? != 0 {
            return None;
          }
          Some(
            response
              .get("Answer")?
              .as_array()?
              .iter()
              .filter(|answer| {
                answer.get("type").and_then(serde_json::Value::as_u64) == Some(record_type)
              })
              .filter_map(|answer| answer.get("data")?.as_str()?.parse::<IpAddr>().ok())
              .filter(|ip| is_public_media_ip(*ip))
              .map(|ip| SocketAddr::new(ip, port))
              .collect::<Vec<_>>(),
          )
        }
      };
      let (ipv4, ipv6) = tokio::join!(query("A", 1), query("AAAA", 28));
      let combined: Vec<_> = ipv4.into_iter().flatten().chain(ipv6.into_iter().flatten()).collect();
      if combined.is_empty() {
        None
      } else {
        Some(combined)
      }
    });
  }
  while let Some(res) = tasks.next().await {
    if let Some(addrs) = res {
      return Some(addrs);
    }
  }
  None
}

struct MediaDnsResolver;

impl reqwest::dns::Resolve for MediaDnsResolver {
  fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
    Box::pin(async move {
      let addresses = resolve_public_media_addrs(name.as_str(), 0, None).await?;
      Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
    })
  }
}

pub fn is_provider_first_party_media_url(
  provider_id: &crate::providers::ProviderId,
  raw: &str,
) -> bool {
  if !is_safe_public_url(raw, true) {
    return false;
  }
  let Ok(parsed) = url::Url::parse(raw.trim()) else {
    return false;
  };
  if parsed.port().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
    return false;
  }
  let Some(host) = parsed
    .host_str()
    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
  else {
    return false;
  };
  let domains: &[&str] = match provider_id.as_str() {
    "muse" => &[
      "muse.ai",
      "museai.com",
      "hatch.ai",
      "metaaivm.com",
      "metaaiusercontent.com",
      "ecto1usercontent.com",
      "meta-agents-apps.workers.dev",
    ],
    "cue" => &["manus.im", "cue.ai", "cue.im"],
    "hark" => &["hark.com", "hark.ai"],
    "dot" => &["openai.com", "chatgpt.com"],
    "gemini" => &["gemini.google.com", "google.com", "googleusercontent.com", "lh3.googleusercontent.com"],
    "xiaodou" => &[
      "doubao.com",
      "bytedance.com",
      "byteimg.com",
      "bytevod.com",
      "douyinvod.com",
      "vlabvod.com",
      "ibytedtos.com",
      "bytecdn.cn",
      "snssdk.com",
      "365yg.com",
      "oceancloudapi.com",
    ],
    _ => &[],
  };
  domains
    .iter()
    .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

pub async fn fetch_media_response_with_timeout(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
  timeout_secs: u64,
) -> Option<reqwest::Response> {
  let mut url = url::Url::parse(media_url.trim()).ok()?;
  let system_proxy = proxy_url.is_none().then(
    hyper_util::client::proxy::matcher::Matcher::from_system,
  );
  let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(10));
  let mut send_cookie = !cookie_header.trim().is_empty();
  for _ in 0..=5 {
    if !is_safe_public_url(url.as_str(), false)
      || !url.username().is_empty()
      || url.password().is_some()
    {
      return None;
    }
    let mut builder = crate::platform::new_reqwest_client_builder()
      .no_proxy()
      .redirect(reqwest::redirect::Policy::none())
      .user_agent(CHROME_UA)
      .connect_timeout(Duration::from_secs(10))
      .timeout(deadline.checked_duration_since(tokio::time::Instant::now())?);
    let matched = system_proxy.as_ref().and_then(|matcher| {
      matcher.intercept(&url.as_str().parse().ok()?)
    });
    let system_url = if let Some(proxy) = matched {
      let mut upstream = url::Url::parse(&proxy.uri().to_string()).ok()?;
      let basic = proxy.basic_auth().and_then(|value| {
        let encoded = value.to_str().ok()?.strip_prefix("Basic ")?;
        String::from_utf8(base64::engine::general_purpose::STANDARD.decode(encoded).ok()?).ok()
      });
      if let Some((username, password)) = proxy.raw_auth().or_else(|| basic.as_deref()?.split_once(':')) {
        upstream.set_username(username).ok()?;
        upstream.set_password(Some(password)).ok()?;
      }
      Some(upstream)
    } else {
      None
    };
    if let Some(upstream) = proxy_url.or(system_url.as_ref()) {
      let proxy = crate::proxy_bridge::resolve_media_http_proxy(upstream).ok()?;
      builder = builder.proxy(reqwest::Proxy::all(proxy.as_str()).ok()?);
    } else {
      builder = builder.dns_resolver(std::sync::Arc::new(MediaDnsResolver));
    }
    let client = builder.build().ok()?;
    send_cookie &= is_provider_first_party_media_url(provider_id, url.as_str());
    let mut request = client.get(url.clone());
    if provider_id.is_xiaodou() {
      request = request.header(reqwest::header::REFERER, "https://www.doubao.com/");
    }
    if send_cookie {
      request = request.header(reqwest::header::COOKIE, cookie_header);
    }
    let response = request.send().await.ok()?;
    if response.status().is_success() {
      return Some(response);
    }
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
      return None;
    }
    let next = url.join(response.headers().get(reqwest::header::LOCATION)?.to_str().ok()?).ok()?;
    if url.scheme() == "https" && next.scheme() != "https" {
      return None;
    }
    send_cookie &= url.origin() == next.origin();
    url = next;
  }
  None
}

pub async fn read_media_bytes(response: &mut reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
  if response.content_length().is_some_and(|length| length > max_bytes as u64) {
    return None;
  }
  let mut bytes = Vec::new();
  while let Some(chunk) = response.chunk().await.ok()? {
    if bytes.len().saturating_add(chunk.len()) > max_bytes {
      return None;
    }
    bytes.extend_from_slice(&chunk);
  }
  (!bytes.is_empty()).then_some(bytes)
}

pub async fn fetch_media_response(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
) -> Option<reqwest::Response> {
  fetch_media_response_with_timeout(proxy_url, provider_id, cookie_header, media_url, 30).await
}

pub async fn fetch_media_bytes_with_limit(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
  fallback_mime: &str,
  max_bytes: usize,
  timeout_secs: u64,
) -> Option<(Vec<u8>, String)> {
  let mut resp =
    fetch_media_response_with_timeout(proxy_url, provider_id, cookie_header, media_url, timeout_secs)
      .await?;
  let content_type = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .and_then(|v| v.to_str().ok())
    .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| fallback_mime.to_string());
  let bytes = read_media_bytes(&mut resp, max_bytes).await?;
  Some((bytes, content_type))
}

pub async fn fetch_media_as_data_url(
  proxy_url: Option<&url::Url>,
  provider_id: &crate::providers::ProviderId,
  cookie_header: &str,
  media_url: &str,
  fallback_mime: &str,
  max_bytes: usize,
) -> Option<String> {
  let mut resp = fetch_media_response(proxy_url, provider_id, cookie_header, media_url).await?;
  let content_type = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .and_then(|v| v.to_str().ok())
    .map(|s| s.split(';').next().unwrap_or(s).trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| fallback_mime.to_string());
  let bytes = read_media_bytes(&mut resp, max_bytes).await?;
  let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
  Some(format!("data:{content_type};base64,{b64}"))
}

pub fn is_proxy_or_waf_html_error(status: u16, body: &str) -> bool {
  if status == 407 || (500..600).contains(&status) {
    return true;
  }
  if status == 403 {
    let trimmed = body.trim_start();
    let low = trimmed.to_ascii_lowercase();
    return trimmed.starts_with('<')
      || low.contains("<!doctype html")
      || low.contains("<html")
      || low.contains("just a moment")
      || low.contains("cloudflare")
      || low.contains("attention required")
      || low.contains("access denied")
      || low.contains("proxy");
  }
  false
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn extract_markdown_media_deduplicates_and_classifies() {
    let md = "看图 ![img](https://cdn.example.com/a.png) 和 ![vid](https://cdn.example.com/b.mp4) 以及文档 [report.txt](https://cdn.example.com/report.txt) [总结.pdf](https://cdn.example.com/download?id=9) 普通链接 [官网](https://example.com/home) 以及重复 ![dup](https://cdn.example.com/a.png)";
    let list = extract_markdown_media(md);
    assert_eq!(list.len(), 4);
    assert_eq!(list[0].kind, "image");
    assert_eq!(list[0].url, "https://cdn.example.com/a.png");
    assert_eq!(list[1].kind, "video");
    assert_eq!(list[2].kind, "document");
    assert_eq!(list[2].name.as_deref(), Some("report.txt"));
    assert_eq!(list[3].kind, "document");
    assert_eq!(list[3].name.as_deref(), Some("总结.pdf"));
  }

  #[test]
  fn classify_transport_hint_identifies_proxy_tunnel_and_timeout() {
    assert_eq!(
      classify_transport_hint("hyper::Error(Connect, TunnelUnsuccessful): 503", false, true),
      Some("代理隧道不可用，请检查账号代理或系统代理节点")
    );
    assert_eq!(
      classify_transport_hint("proxy authentication required: 407", false, true),
      Some("代理认证失败 (HTTP 407)")
    );
    assert_eq!(
      classify_transport_hint("operation timed out", true, false),
      Some("连接超时")
    );
    assert_eq!(
      classify_transport_hint("connection refused", false, true),
      Some("网络连接失败，请检查代理或网络")
    );
    assert_eq!(classify_transport_hint("unexpected eof", false, false), None);
  }

  #[test]
  fn muse_first_party_media_url_includes_metaaivm() {
    assert!(is_provider_first_party_media_url(
      &crate::providers::ProviderId::muse(),
      "https://vm.metaaivm.com/media/raw/workspace/a.mp4"
    ));
  }

  #[test]
  fn detects_retryable_tls_errors_and_builds_http1_client() {
    assert!(is_retryable_transport_or_tls_chain(
      "error sending request: tls handshake unexpected eof",
      false,
      false,
      false,
      false,
    ));
    assert!(is_retryable_transport_or_tls_chain(
      "http2 error: GOAWAY",
      false,
      false,
      false,
      false,
    ));
    assert!(!is_retryable_transport_or_tls_chain(
      "HTTP 400 bad request",
      false,
      false,
      false,
      false,
    ));
    assert!(is_pre_send_connect_or_tls_chain("tls handshake failed", false));
    assert!(is_pre_send_connect_or_tls_chain("", true));
    assert!(!is_pre_send_connect_or_tls_chain("operation timed out", false));
    assert!(build_fresh_http1_protocol_client(None, 20).is_ok());
  }

  #[test]
  fn detects_proxy_or_waf_html_error_without_false_positive_on_json_auth() {
    assert!(is_proxy_or_waf_html_error(407, "Proxy Authentication Required"));
    assert!(is_proxy_or_waf_html_error(502, "bad gateway"));
    assert!(is_proxy_or_waf_html_error(403, "<!DOCTYPE html><html>Just a moment</html>"));
    assert!(is_proxy_or_waf_html_error(403, "Cloudflare attention required"));
    assert!(!is_proxy_or_waf_html_error(401, r#"{"error":"unauthorized"}"#));
    assert!(!is_proxy_or_waf_html_error(403, r#"{"error":"session expired"}"#));
  }

  #[test]
  fn direct_generation_options_normalize_and_enrich_video_prompts() {
    let opts = DirectGenerationOptions {
      task_type: Some("video".to_string()),
      video_model: Some("seedance_v2.0_mini".to_string()),
      duration_secs: Some(5),
      aspect_ratio: Some("16：9".to_string()),
      watermark_free: Some(true),
      wait_for_media: None,
    };
    assert!(opts.is_video_task());
    assert!(!opts.is_image_task());
    assert_eq!(opts.normalized_aspect_ratio().as_deref(), Some("16:9"));
    assert_eq!(opts.expected_media_kind(), Some("video"));

    let enriched = opts.format_prompt_for_natural_video_provider("一只橘猫在窗台打哈欠");
    assert!(enriched.starts_with("请生成一段视频：一只橘猫在窗台打哈欠"));
    assert!(enriched.contains("时长 5 秒"));
    assert!(enriched.contains("画幅比例 16:9"));

    let already_specified = opts.format_prompt_for_natural_video_provider("生成5秒16:9视频：橘猫");
    assert!(!already_specified.contains("时长 5 秒"));
    assert!(!already_specified.contains("画幅比例 16:9"));

    // "15秒" must NOT be mistaken for containing "5秒"
    let fifteen_prompt = opts.format_prompt_for_natural_video_provider("参考15秒的运镜风格生成一段视频");
    assert!(fifteen_prompt.contains("时长 5 秒"));

    // Strict aspect ratio validation
    assert!(DirectGenerationOptions::validate_aspect_ratio("invalid-ratio").is_err());
    assert_eq!(DirectGenerationOptions::validate_aspect_ratio("auto").unwrap(), None);

    // Image task prompt enrichment
    let img_opts = DirectGenerationOptions {
      task_type: Some("image".to_string()),
      video_model: None,
      duration_secs: None,
      aspect_ratio: Some("9:16".to_string()),
      watermark_free: None,
      wait_for_media: None,
    };
    let enriched_img = img_opts.format_prompt_for_natural_video_provider("一只在樱花树下的白猫");
    assert!(enriched_img.starts_with("请生成一张图片："));
    assert!(enriched_img.contains("画幅比例 9:16"));
  }

  #[test]
  fn redact_sensitive_text_and_sanitize_url_strip_signatures_and_credentials() {
    let signed = "https://private-us-east-1.manuscdn.com/sessionFile/abc/video.mp4?Policy=eyJzdGF0ZW1lbnQiOiJ4In0_&Key-Pair-Id=K2QY5QTL8&Signature=SECRET_SIG&custom_cdn_auth=CDN_OPAQUE_999";
    assert_eq!(
      sanitize_url_for_mcp(signed).as_deref(),
      Some("https://private-us-east-1.manuscdn.com/sessionFile/abc/video.mp4")
    );
    assert_eq!(sanitize_url_for_mcp("data:image/png;base64,AAA"), None);

    let noisy = format!(
      "HTTP 403 proxy http://alice:superpass@127.0.0.1:7890 failed on {signed} with Bearer tok_live_999 sessionid=my_sess_123 {{\"token\":\"json_tok_888\"}}"
    );
    let clean = redact_sensitive_text(&noisy);
    assert!(!clean.contains("superpass"));
    assert!(!clean.contains("SECRET_SIG"));
    assert!(!clean.contains("CDN_OPAQUE_999"));
    assert!(!clean.contains("eyJzdGF0ZW1lbnQi"));
    assert!(!clean.contains("K2QY5QTL8"));
    assert!(!clean.contains("tok_live_999"));
    assert!(!clean.contains("my_sess_123"));
    assert!(!clean.contains("json_tok_888"));
    assert!(clean.contains("<redacted>"));
  }
}
