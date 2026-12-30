//! Deterministic, zero-dependency property-based tests (SplitMix64 PRNG) covering every bug
//! fixed across Rounds 1-4 plus all 6 formal counterexamples (CE-1..CE-6).
//! Run with default seed or override via `DIEHAO_PROP_SEED=<u64>`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::mcp_bridge::{
  compute_direct_task_state, detect_image_magic_mime, diehao_tools_to_mcp_list,
  is_network_or_unc_path, media_items_to_mcp_json_with_dir, merge_turn_media_attachments,
  parse_generation_options_from_mcp_args, prune_mcp_task_map, redact_mcp_json_value,
  resolve_target_account, should_return_direct_wait_loop, validate_mcp_direct_wait_params,
  validate_mcp_group_wait_params, collect_direct_turn_messages, LocalMcpTaskRecord,
};
use crate::protocol_client::{
  is_sensitive_secret_key, redact_sensitive_text, sanitize_url_for_mcp, DirectGenerationOptions,
};
use crate::protocol_cue::{parse_session_view_messages, CueRemoteMessage};
use crate::protocol_muse::select_muse_history_turn_entries;
use crate::protocol_xiaodou::{
  build_multipart_image_body, classify_doubao_confirm_step_outcome,
  extract_target_conv_messages_from_messagelist, is_doubao_path_a_ambiguous_interrupt,
  is_doubao_video_confirm_card, parse_doubao_web_ability_sse,
  parse_doubao_web_conversation_list_snapshot, parse_without_watermark_response,
  resolve_unique_new_samantha_conv_id, safe_whitelisted_image_mime,
  slice_latest_doubao_turn_messages, validate_doubao_video_duration, validate_doubao_video_model,
  DoubaoConfirmDecision, DoubaoWebAbilityAck,
};
use crate::providers::ProviderId;
use crate::session_manager::{CueMediaReservation, DirectTaskRemoteBinding, SessionManager};
use crate::storage::{
  AccountKey, AccountRecord, AuthState, CueDirectChatRecord, GroupChatMessage,
  GroupMediaAttachment, GroupReplyStatus,
};

const PROP_CASES: usize = 500;

struct PropRng(u64);

impl PropRng {
  fn new(salt: u64) -> Self {
    let base = std::env::var("DIEHAO_PROP_SEED")
      .ok()
      .and_then(|s| s.parse::<u64>().ok())
      .unwrap_or(0xD1E4_A051_2026_1230);
    Self(base ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15))
  }
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }
  fn bool(&mut self) -> bool { self.next_u64() & 1 == 1 }
  fn range(&mut self, max_excl: usize) -> usize {
    if max_excl <= 1 { 0 } else { (self.next_u64() as usize) % max_excl }
  }
  fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T { &items[self.range(items.len())] }
  fn secret(&mut self, tag: &str) -> String {
    format!("SYN_{tag}_{:016x}", self.next_u64())
  }
  fn alnum(&mut self, min_len: usize, max_len: usize) -> String {
    const ABC: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let n = min_len + self.range(max_len.saturating_sub(min_len) + 1);
    (0..n).map(|_| ABC[self.range(ABC.len())] as char).collect()
  }
}

fn mk_msg(id: &str, role: &str, content: &str, status: GroupReplyStatus, media: Vec<GroupMediaAttachment>) -> GroupChatMessage {
  GroupChatMessage {
    id: id.to_string(), role: role.to_string(), sender: None, sender_name: String::new(),
    content: content.to_string(), created_at_ms: 1_700_000_000_000, status, targets: Vec::new(),
    error: None, stage_label: None, hop_depth: 0, auto_routed_channel: None, media,
    pending_approval: None, remote_id: None, note_actions: Vec::new(), reply_to_id: None, task: None,
  }
}

fn mk_media(kind: &str, url: &str, name: Option<&str>, local_path: Option<&str>) -> GroupMediaAttachment {
  GroupMediaAttachment {
    kind: kind.to_string(), url: url.to_string(), mime_type: None,
    name: name.map(ToString::to_string), local_path: local_path.map(ToString::to_string),
    text_preview: None, size_bytes: local_path.map(|_| 64), sync_blob_sha256: None,
  }
}

fn mk_acc(pid: ProviderId, uuid: &str, alias: &str, auth: AuthState, quota: Option<u8>) -> AccountRecord {
  AccountRecord {
    provider_id: pid, uuid: uuid.to_string(), alias: alias.to_string(),
    account_email: None, group_name: None, created_at_ms: 0, auto_alias: false,
    proxy_url: None, proxy_via_relay: false, proxy_relay_url: None, proxy_skip_system_proxy: false,
    proxy_pool_id: None, proxy_pool_node_id: None, proxy_session_nonce: None, timezone: None,
    avatar_url: None, quota_text: None, quota_percent: quota, quota_detail: None,
    auth_state: auth, auth_updated_at_ms: 0, cookie_expires_at_ms: None, cookie_session_only: false,
    lightweight_chat: false, cue_agents: Vec::new(), active_cue_agent_uid: None,
    video_quota_cooldown_until_ms: None, video_quota_cooldown_kind: None,
    video_quota_cooldown_reason: None, video_quota_streak: 0,
    video_completed_timestamps_ms: Vec::new(), video_observed_daily_cap: None,
  }
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
  fn new(prefix: &str) -> Self {
    let dir = std::env::temp_dir().join(format!("diehao_prop_{prefix}_{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    Self(dir)
  }
  fn path(&self) -> &Path { &self.0 }
}
impl Drop for TempDirGuard {
  fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

// 1. P0-2 + CE-1 + Strict Idempotency of redact_sensitive_text
#[test]
fn prop_01_redact_sensitive_text_non_interference_and_idempotency() {
  let mut rng = PropRng::new(1);
  let schemes = ["https://", "http://", "socks5://", "socks5h://", "wss://", "ws://"];
  let json_keys = [
    "sid_tt", "sessionid_ss", "mstoken", "api_key", "x-amz-security-token", "x-amz-signature",
    "token", "access_token", "refresh_token", "cookie", "authorization", "secret", "password",
    "signature", "policy", "x-bogus", "a_bogus", "custom_auth_token", "my_session_cookie",
  ];
  let kv_keys = [
    "sid_tt", "sessionid", "sessionid_ss", "mstoken", "x-amz-security-token", "api_key",
    "token", "secret", "password", "signature", "policy", "x-bogus", "a_bogus", "custom_secret",
  ];
  let headers = ["Cookie", "Set-Cookie", "Authorization", "X-TT-Passport-Csrf-Token", "X-API-Key", "X-Auth-Token"];

  for case in 0..PROP_CASES {
    let mut secrets = Vec::new();
    let mut parts = Vec::new();

    // URL with user:pass + opaque CDN query params
    let s_pass = rng.secret("UPASS");
    let s_q1 = rng.secret("Q1");
    let s_q2 = rng.secret("Q2");
    let scheme = *rng.pick(&schemes);
    let qkey = rng.alnum(4, 10);
    parts.push(format!("url={scheme}alice:{s_pass}@cdn.example.com/v/{}.mp4?{qkey}={s_q1}&OpaqueCdn={s_q2}#frag", rng.alnum(3, 8)));
    secrets.extend([s_pass, s_q1, s_q2]);

    // Bearer token
    let s_bearer = rng.secret("BEAR");
    parts.push(format!("Bearer {s_bearer}"));
    secrets.push(s_bearer);

    // KV secret
    let kv_k = *rng.pick(&kv_keys);
    let s_kv = rng.secret("KV");
    parts.push(format!("{kv_k}={s_kv}"));
    secrets.push(s_kv);

    // JSON object with arbitrary sensitive keys (CE-1!)
    let jk1 = *rng.pick(&json_keys);
    let jk2 = *rng.pick(&json_keys);
    assert!(is_sensitive_secret_key(jk1) && is_sensitive_secret_key(jk2));
    let s_j1 = rng.secret("J1");
    let s_j2 = rng.secret("J2");
    parts.push(format!(r#"{{"{jk1}":"{s_j1}","{jk2}": "{s_j2}\\"tail","safe":"ok"}}"#));
    secrets.extend([s_j1, s_j2]);

    // Header secret
    let hdr = *rng.pick(&headers);
    let s_hdr = rng.secret("HDR");
    parts.push(format!("\n{hdr}: {s_hdr}\nnext_line=ok"));
    secrets.push(s_hdr);

    let raw = parts.join(" ; ");
    let once = redact_sensitive_text(&raw);
    for sec in &secrets {
      assert!(!once.contains(sec), "case {case}: leaked secret {sec} in `{once}` from `{raw}`");
    }
    let twice = redact_sensitive_text(&once);
    assert_eq!(once, twice, "case {case}: redact_sensitive_text is NOT idempotent!\nonce:  {once}\ntwice: {twice}");
  }
}

// 2. P0-2 Deep MCP JSON value redaction (content/error/name/mime/replies + local_path exemption safety)
#[test]
fn prop_02_redact_mcp_json_tree_deep_coverage() {
  let mut rng = PropRng::new(2);
  let fields = ["content", "error", "name", "mime_type", "kind", "sync_error", "summary"];
  for case in 0..PROP_CASES {
    let s_url = rng.secret("U");
    let s_json = rng.secret("J");
    let s_lp_url = rng.secret("LPURL");
    let f1 = *rng.pick(&fields);
    let f2 = *rng.pick(&fields);
    let real_local = format!("E:\\Muse\\cache\\vid_{}.mp4", rng.alnum(4, 8));
    let mut tree = json!({
      f1: format!("https://cdn.example.com/a.mp4?Opaque={s_url}"),
      "media": [{
        f2: format!(r#"{{"sid_tt":"{s_json}"}}"#),
        "local_path": real_local,
      }],
      "replies": [{
        "local_path": format!("https://evil.example/a?sig={s_lp_url}"),
      }]
    });
    redact_mcp_json_value(&mut tree);
    let dumped = serde_json::to_string(&tree).unwrap();
    for sec in [&s_url, &s_json, &s_lp_url] {
      assert!(!dumped.contains(sec), "case {case}: leaked {sec} in {dumped}");
    }
    // Genuine local filesystem path must remain intact
    assert_eq!(tree["media"][0]["local_path"].as_str(), Some(real_local.as_str()));
    let mut tree2 = tree.clone();
    redact_mcp_json_value(&mut tree2);
    assert_eq!(tree, tree2, "case {case}: redact_mcp_json_value not idempotent");
  }
}

// 3. P0-2 sanitize_url_for_mcp total stripping & idempotency
#[test]
fn prop_03_sanitize_url_for_mcp_total_stripping() {
  let mut rng = PropRng::new(3);
  let schemes = ["https", "http", "data", "file", "javascript", "ftp", "socks5"];
  for case in 0..PROP_CASES {
    let sc = *rng.pick(&schemes);
    let s_cred = rng.secret("CRED");
    let s_q = rng.secret("Q");
    let s_f = rng.secret("F");
    let raw = if sc == "data" {
      format!("data:image/png;base64,{s_q}")
    } else {
      format!("{sc}://user:{s_cred}@cdn.example.com/p/{}.mp4?Policy={s_q}#{s_f}", rng.alnum(3, 8))
    };
    let res = sanitize_url_for_mcp(&raw);
    if matches!(sc, "http" | "https") {
      let clean = res.expect("http/https must succeed");
      for sec in [&s_cred, &s_q, &s_f] {
        assert!(!clean.contains(sec), "case {case}: leaked {sec} in {clean}");
      }
      let parsed = url::Url::parse(&clean).unwrap();
      assert!(parsed.username().is_empty() && parsed.password().is_none() && parsed.query().is_none() && parsed.fragment().is_none());
      assert_eq!(sanitize_url_for_mcp(&clean), Some(clean));
    } else {
      assert!(res.is_none(), "case {case}: non-http(s) scheme {sc} must return None, got {res:?}");
    }
  }
}

// 4. P0-1 Doubao latest_messagelist strict conversation isolation
#[test]
fn prop_04_doubao_messagelist_strict_conversation_isolation() {
  let mut rng = PropRng::new(4);
  for case in 0..PROP_CASES {
    let target = format!("38462665576{:06}", rng.range(999_999));
    let foreign = format!("99999999999{:06}", rng.range(999_999));
    let n = rng.range(12);
    let mut bucket = Vec::new();
    let mut expected_count = 0usize;
    for _ in 0..n {
      let idx = rng.range(50) as i64;
      let ts = rng.range(1000) as i64;
      match rng.range(6) {
        0 => { expected_count += 1; bucket.push(json!({"conversation_id": target, "index": idx, "create_time": ts, "user_type": 2})); }
        1 => bucket.push(json!({"conversation_id": foreign, "index": idx, "create_time": ts, "user_type": 2})),
        2 => bucket.push(json!({"index": idx, "create_time": ts, "user_type": 2})),
        3 => bucket.push(json!({"conversation_id": "", "index": idx, "create_time": ts})),
        4 => bucket.push(json!({"conversation_id": Value::Null, "index": idx, "create_time": ts})),
        _ => bucket.push(json!({"conversation_id": 123456789, "index": idx, "create_time": ts})),
      }
    }
    let payload = json!({
      "code": 0,
      "data": { "message_map": { &target: bucket, &foreign: [{"conversation_id": &foreign, "index": 1}] } }
    });
    let out = extract_target_conv_messages_from_messagelist(&payload, &target);
    if expected_count == 0 {
      assert!(out.is_none(), "case {case}: expected None when 0 valid entries");
    } else {
      let msgs = out.expect("expected Some");
      assert_eq!(msgs.len(), expected_count, "case {case}: count mismatch");
      for m in &msgs {
        assert_eq!(m.get("conversation_id").and_then(|v| v.as_str()), Some(target.as_str()));
      }
      for w in msgs.windows(2) {
        let k = |v: &Value| (v["index"].as_i64().unwrap_or(0), v["create_time"].as_i64().unwrap_or(0));
        assert!(k(&w[0]) <= k(&w[1]), "case {case}: not sorted");
      }
    }
  }
}

// 5. P0-1 Doubao latest turn slicing strictly requires user anchor
#[test]
fn prop_05_doubao_turn_slice_requires_user_anchor() {
  let mut rng = PropRng::new(5);
  for case in 0..PROP_CASES {
    let n = rng.range(16);
    let mut msgs = Vec::with_capacity(n);
    let mut last_user: Option<usize> = None;
    for i in 0..n {
      let ut = *rng.pick(&[1i64, 2, 2, 2, 3]);
      if ut == 1 { last_user = Some(i); }
      msgs.push(json!({"index": i, "user_type": ut}));
    }
    let sliced = slice_latest_doubao_turn_messages(&msgs);
    match last_user {
      None => assert!(sliced.is_none(), "case {case}: missing user anchor must return None"),
      Some(u) => {
        let s = sliced.expect("user anchor exists");
        assert_eq!(s.len(), n - u - 1, "case {case}: slice length mismatch");
        assert!(s.iter().all(|m| m["user_type"].as_i64() != Some(1)));
      }
    }
  }
}

// 6. P2 Watermark-free response parser strict code & VID matching
#[test]
fn prop_06_doubao_watermark_free_strict_code_and_vid_match() {
  let mut rng = PropRng::new(6);
  for case in 0..PROP_CASES {
    let target_vid = if rng.bool() { format!("v{}", rng.alnum(6, 10)) } else { String::new() };
    let other_vid = format!("vother_{}", rng.alnum(4, 8));
    let code_kind = rng.range(5);
    let wm_flag = rng.bool();
    let has_target = rng.bool();
    let has_other = rng.bool();
    let valid_url = format!("https://cdn.example.com/{}.mp4", rng.alnum(4, 8));
    let bad_scheme_url = format!("ftp://cdn.example.com/{}.mp4", rng.alnum(4, 8));
    let chosen_url = if rng.bool() { &valid_url } else { &bad_scheme_url };
    let mut dw = serde_json::Map::new();
    if has_target && !target_vid.is_empty() {
      dw.insert(target_vid.clone(), json!({"download_url": chosen_url}));
    }
    if has_other {
      dw.insert(other_vid.clone(), json!({"download_url": "https://cdn.example.com/other.mp4"}));
    }
    let mut root = serde_json::Map::new();
    match code_kind {
      0 => { root.insert("code".into(), json!(0)); }
      1 => { root.insert("code".into(), json!(10001)); }
      2 => { root.insert("code".into(), json!("0")); }
      3 => { root.insert("code".into(), Value::Null); }
      _ => {} // missing code
    }
    root.insert("data".into(), json!({"without_watermark": wm_flag, "download_video": Value::Object(dw)}));
    let got = parse_without_watermark_response(&Value::Object(root), &target_vid);
    let expected = if code_kind != 0 || !wm_flag {
      None
    } else if !target_vid.is_empty() {
      (has_target && chosen_url.starts_with("https://")).then(|| chosen_url.clone())
    } else if has_other {
      Some("https://cdn.example.com/other.mp4".to_string())
    } else { None };
    assert_eq!(got, expected, "case {case}: mismatch");
  }
}

// 7. P1-10 Single SSE state machine: no false rate-limit from prose, no FULL_MSG_NOTIFY dup
#[test]
fn prop_07_doubao_sse_single_machine_no_text_rate_limit_and_no_dup() {
  let mut rng = PropRng::new(7);
  for case in 0..PROP_CASES {
    let cid = format!("38462665576{:06}", rng.range(999_999));
    let p1 = format!("你好{}", rng.alnum(2, 5));
    let p2 = format!("世界 710022004 710012001 {}", rng.alnum(2, 5));
    let full = format!("{p1}{p2}");
    let inject_err = rng.range(3); // 0=none, 1=rate_limit, 2=needs_auth
    let mut sse = format!(
      "event: SSE_ACK\ndata: {{\"ack_client_meta\":{{\"conversation_id\":\"{cid}\",\"local_conversation_id\":\"l1\"}}}}\n\n\
       event: FULL_MSG_NOTIFY\ndata: {{\"message\":{{\"user_type\":1,\"content\":\"{{\\\"text\\\":\\\"用户提到 710022004 710012001\\\"}}\"}}}}\n\n\
       event: STREAM_MSG_NOTIFY\ndata: {{\"meta\":{{\"conversation_id\":\"{cid}\"}},\"content\":{{\"content_block\":[{{\"block_id\":\"b0\",\"block_type\":10000,\"content\":{{\"text_block\":{{\"text\":\"{p1}\"}}}}}}]}}}}\n\n\
       event: CHUNK_DELTA\ndata: {{\"text\":\"{p2}\"}}\n\n\
       event: FULL_MSG_NOTIFY\ndata: {{\"message\":{{\"user_type\":2,\"content_block\":[{{\"block_id\":\"b0\",\"block_type\":10000,\"content\":{{\"text_block\":{{\"text\":\"{full}\"}}}}}}]}}}}\n\n"
    );
    if inject_err == 1 {
      sse.push_str("event: STREAM_ERROR\ndata: {\"error_code\":710022004,\"error_msg\":\"rl\"}\n\n");
    } else if inject_err == 2 {
      sse.push_str("event: STREAM_ERROR\ndata: {\"error_code\":710012001,\"error_msg\":\"auth\"}\n\n");
    }
    sse.push_str("event: SSE_REPLY_END\ndata: {}\n\n");
    let ack = parse_doubao_web_ability_sse(&sse);
    assert_eq!(ack.conversation_id, cid, "case {case}");
    assert_eq!(ack.agent_text, full, "case {case}: unexpected duplication or drop");
    assert_eq!(ack.rate_limited, inject_err == 1, "case {case}: false rate_limited");
    assert_eq!(ack.needs_auth, inject_err == 2, "case {case}: false needs_auth");
  }
}

// 8. P1-10 Confirm card negative safety (never misclassify already-started reply)
#[test]
fn prop_08_doubao_confirm_card_never_false_triggers_on_started_reply() {
  let mut rng = PropRng::new(8);
  let started = ["预计等待", "正在生成", "开始为你生成", "开始为您生成", "已确认", "参数已经确认", "消耗视频生成额度", "视频已生成", "渲染中"];
  let confirm = ["请确认", "请先确认", "确认以下参数", "确认后", "回复确认", "参数确认"];
  for case in 0..PROP_CASES {
    let s = *rng.pick(&started);
    let c = *rng.pick(&confirm);
    let pad = rng.alnum(0, 12);
    let combined = format!("{pad}{c}，{s}。");
    assert!(!is_doubao_video_confirm_card(&combined), "case {case}: started reply misclassified as confirm card: {combined}");
    let pure_confirm = format!("参数如下（{pad}），{c}。");
    assert!(is_doubao_video_confirm_card(&pure_confirm), "case {case}: real confirm card missed: {pure_confirm}");
  }
}

// 9. P1-6 + P1-10 + CE-2 Doubao confirm & Path A ambiguous interrupt safety
#[test]
fn prop_09_doubao_confirm_and_path_a_ambiguous_interrupt_safety() {
  let mut rng = PropRng::new(9);
  let statuses = [200u16, 400, 401, 403, 422, 429, 500, 502, 503];
  for case in 0..PROP_CASES {
    let status = *rng.pick(&statuses);
    let has_video = rng.bool();
    let ack = DoubaoWebAbilityAck {
      conversation_id: "38462665576450562".to_string(),
      local_conversation_id: String::new(),
      agent_text: if rng.bool() { String::new() } else { "已收到".to_string() },
      media: if has_video { vec![mk_media("video", "https://cdn.example/v.mp4", Some("v.mp4"), None)] } else { Vec::new() },
      rate_limited: rng.bool(),
      needs_auth: rng.bool(),
      paywall: rng.bool(),
      error_msg: rng.bool().then(|| "confirm err".to_string()),
      stream_interrupted: rng.bool(),
      saw_reply_end: rng.bool(),
    };
    let dec = classify_doubao_confirm_step_outcome(status, &ack, "err", "38462665576450562");
    if status == 401 || status == 403 || ack.needs_auth {
      assert!(matches!(dec, DoubaoConfirmDecision::NeedsAuth(_)), "case {case}: expected NeedsAuth");
    } else if status == 429 || status >= 500 {
      assert!(matches!(dec, DoubaoConfirmDecision::SubmissionUnknown(_)), "case {case}: expected SubmissionUnknown on {status}");
    } else if status >= 400 {
      assert!(matches!(dec, DoubaoConfirmDecision::Error(_)), "case {case}: expected Error on {status}");
    } else if ack.rate_limited {
      assert!(matches!(dec, DoubaoConfirmDecision::Error(_)), "case {case}");
    } else if has_video {
      assert_eq!(dec, DoubaoConfirmDecision::ImmediateVideo);
    } else if ack.paywall {
      assert_eq!(dec, DoubaoConfirmDecision::ImmediatePaywall);
    } else if ack.error_msg.is_some() {
      assert!(matches!(dec, DoubaoConfirmDecision::Error(_)), "case {case}: confirm error MUST NOT be swallowed");
    } else if ack.stream_interrupted || (!ack.saw_reply_end && ack.agent_text.trim().is_empty()) {
      assert!(matches!(dec, DoubaoConfirmDecision::SubmissionUnknown(_)), "case {case}: interrupted/empty EOF must be SubmissionUnknown");
    } else {
      assert_eq!(dec, DoubaoConfirmDecision::ProceedToRender);
    }

    // CE-2: Path A clean premature EOF without SSE_REPLY_END & empty agent_text MUST trigger ambiguous interrupt!
    let amb = is_doubao_path_a_ambiguous_interrupt(&ack);
    let expect_amb = !ack.paywall && ack.media.is_empty() && ack.error_msg.is_none()
      && (ack.stream_interrupted || (!ack.saw_reply_end && ack.agent_text.trim().is_empty()));
    assert_eq!(amb, expect_amb, "case {case}: Path A CE-2 mismatch");
  }
}

// 10. P1-7 Samantha snapshot & unique conversation ID resolution safety
#[test]
fn prop_10_samantha_snapshot_and_unique_conv_binding_safety() {
  let mut rng = PropRng::new(10);
  for case in 0..PROP_CASES {
    let submit_sec: i64 = 1_775_000_000;
    let mut items = Vec::new();
    let mut before = HashMap::new();
    let n_before = rng.range(4);
    for i in 0..n_before {
      let cid = format!("old_{i}");
      let ts = submit_sec - 100 - (i as i64);
      before.insert(cid.clone(), ts);
      items.push(json!({"conversation_id": cid, "create_time": ts}));
    }
    let n_fresh = rng.range(4);
    let mut expected_fresh = Vec::new();
    for i in 0..n_fresh {
      let cid = format!("new_{i}");
      let fresh = rng.bool();
      let zero_or_neg = !fresh && rng.bool();
      let raw_ts = if zero_or_neg {
        -(rng.range(5) as i64)
      } else if fresh {
        let sec = submit_sec + (rng.range(30) as i64) - 10;
        if rng.bool() { sec * 1000 } else { sec } // test ms/sec normalization
      } else {
        submit_sec - 600 - (rng.range(500) as i64)
      };
      if fresh { expected_fresh.push(cid.clone()); }
      items.push(json!({"conversation_id": cid, "create_time": raw_ts}));
    }
    let snap_val = json!({"code": 0, "data": {"conversation_list": items}});
    let parsed = parse_doubao_web_conversation_list_snapshot(&snap_val).unwrap();
    assert!(parsed.values().all(|&t| t > 0 && t < 10_000_000_000), "case {case}: non-positive or unnormalized ms ts leaked");
    let chosen = resolve_unique_new_samantha_conv_id(&before, &parsed, submit_sec);
    if expected_fresh.len() == 1 {
      assert_eq!(chosen.as_deref(), Some(expected_fresh[0].as_str()), "case {case}: failed to pick unique fresh conv");
    } else {
      assert!(chosen.is_none(), "case {case}: MUST return None when fresh count is {}, got {chosen:?}", expected_fresh.len());
    }
    // Missing array or non-zero code must always Err
    assert!(parse_doubao_web_conversation_list_snapshot(&json!({"code": 0, "data": {}})).is_err());
    assert!(parse_doubao_web_conversation_list_snapshot(&json!({"code": 1 + rng.range(500) as i64, "data": {"conversation_list": []}})).is_err());
  }
}

// 11. P0-3 / P1-4 Real Cue E2E session_view -> apply_cue_remote_messages_to_chat -> collect_direct_turn_messages
#[test]
fn prop_11_cue_e2e_session_view_to_turn_aggregation_isolation() {
  let mut rng = PropRng::new(11);
  let tmp = TempDirGuard::new("cue_e2e");
  std::fs::write(tmp.path().join("a.mp4"), b"ftypisom12345678").unwrap();
  let key = AccountKey { provider_id: ProviderId::cue(), uuid: "u-cue".to_string() };

  for case in 0..PROP_CASES {
    let use_explicit_reply = rng.bool();
    let u1_id = format!("ev_u1_{case}");
    let a1_id = format!("ev_a1_{case}");
    let u2_id = format!("ev_u2_{case}");
    let a2_id = format!("ev_a2_{case}");
    let late_id = format!("ev_late_{case}");
    let session_view = if use_explicit_reply {
      json!({
        "events": [
          {"id": u1_id, "type": "chat", "sender": "user", "timestamp": 1000, "content": "生成任务A视频"},
          {"id": a1_id, "type": "chat", "sender": "assistant", "timestamp": 1010, "replyToEventId": u1_id, "content": "收到任务A"},
          {"id": u2_id, "type": "chat", "sender": "user", "timestamp": 2000, "content": "生成任务B聊天"},
          {"id": a2_id, "type": "chat", "sender": "assistant", "timestamp": 2010, "replyToEventId": u2_id, "content": "收到任务B"},
          {"id": late_id, "type": "chat", "sender": "assistant", "timestamp": 3000, "replyToEventId": u1_id, "content": "任务A延迟成片"}
        ]
      })
    } else {
      json!({
        "turns": [
          { "userEventId": u1_id, "events": [
            {"id": u1_id, "type": "chat", "sender": "user", "timestamp": 1000, "content": "生成任务A视频"},
            {"id": a1_id, "type": "chat", "sender": "assistant", "timestamp": 1010, "content": "收到任务A"},
            {"id": late_id, "type": "chat", "sender": "assistant", "timestamp": 3000, "content": "任务A延迟成片"}
          ]},
          { "userEventId": u2_id, "events": [
            {"id": u2_id, "type": "chat", "sender": "user", "timestamp": 2000, "content": "生成任务B聊天"},
            {"id": a2_id, "type": "chat", "sender": "assistant", "timestamp": 2010, "content": "收到任务B"}
          ]}
        ]
      })
    };
    let (remote_msgs, latest) = parse_session_view_messages(&session_view);
    let prepared: Vec<(CueRemoteMessage, Vec<GroupMediaAttachment>)> = remote_msgs.into_iter().map(|m| {
      let media = if m.id == late_id { vec![mk_media("video", "https://cdn.example/a.mp4", Some("a.mp4"), Some("a.mp4"))] } else { Vec::new() };
      (m, media)
    }).collect();
    let mut chat = CueDirectChatRecord {
      provider_id: Some(ProviderId::cue()), account_uuid: "u-cue".to_string(),
      thread_url: None, last_remote_event_id: None, active_topic_id: Some("t1".to_string()),
      active_topic_title: None, archived_topics: Vec::new(), messages: Vec::new(),
    };
    let (dirty, _, _) = SessionManager::apply_cue_remote_messages_to_chat(
      &mut chat, &key, "Cue", false, tmp.path(), false, &Some("t1".to_string()), Some("t1"),
      None, None, latest, false, prepared, &HashSet::new(),
    );
    assert!(dirty, "case {case}");
    let t1 = collect_direct_turn_messages(&chat.messages, &format!("cue-{u1_id}"), &format!("cue-{a1_id}"));
    let t2 = collect_direct_turn_messages(&chat.messages, &format!("cue-{u2_id}"), &format!("cue-{a2_id}"));
    assert!(t1.iter().any(|m| m.remote_id.as_deref() == Some(late_id.as_str())), "case {case}: Turn A missed delayed video");
    assert!(!t2.iter().any(|m| m.remote_id.as_deref() == Some(late_id.as_str())), "case {case}: Turn A delayed video BLED into Turn B!");
  }
}

// 12. P0-3 + P1-9 + CE-4 Cue topic switch & cancelled turn zombie non-interference
#[test]
fn prop_12_cue_topic_switch_and_cancelled_turn_non_interference() {
  let mut rng = PropRng::new(12);
  let tmp = TempDirGuard::new("cue_cancel");
  let key = AccountKey { provider_id: ProviderId::cue(), uuid: "u-cue".to_string() };

  for case in 0..PROP_CASES {
    let mut u1 = mk_msg("u1", "user", "生成视频", GroupReplyStatus::Done, vec![]);
    u1.remote_id = Some(format!("ru_{case}"));
    u1.created_at_ms = 10_000;
    let mut a1 = mk_msg("a1", "assistant", "", GroupReplyStatus::Error, vec![]);
    a1.remote_id = rng.bool().then(|| format!("ra_{case}"));
    a1.created_at_ms = 10_010;
    let cancel_via_set = rng.bool();
    let mut cancelled_set = HashSet::new();
    if cancel_via_set { cancelled_set.insert("a1".to_string()); } else { a1.error = Some("已手动停止生成".to_string()); }

    let mut chat = CueDirectChatRecord {
      provider_id: Some(ProviderId::cue()), account_uuid: "u-cue".to_string(),
      thread_url: None, last_remote_event_id: None, active_topic_id: Some("topic_a".to_string()),
      active_topic_title: None, archived_topics: Vec::new(), messages: vec![u1.clone(), a1.clone()],
    };

    // (a) Topic switched while fetching -> MUST be rejected with zero mutation
    let late_msg = CueRemoteMessage {
      id: format!("ev_late_{case}"), role: "assistant".to_string(), content: "延迟视频".to_string(),
      created_at_ms: 15_000, attachments: Vec::new(),
      reply_to_id: if rng.bool() { u1.remote_id.clone() } else { None },
    };
    let (dirty_sw, _, _) = SessionManager::apply_cue_remote_messages_to_chat(
      &mut chat, &key, "Cue", false, tmp.path(), false, &Some("topic_old".to_string()), Some("topic_old"),
      None, None, None, true, vec![(late_msg.clone(), vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), None)])], &cancelled_set,
    );
    assert!(!dirty_sw && chat.messages.len() == 2, "case {case}: topic switch leaked write!");

    // (b) CE-4: Same topic, background sync (expected_assistant_msg_id == None) receives late push for cancelled turn
    let (dirty_cancel, _, _) = SessionManager::apply_cue_remote_messages_to_chat(
      &mut chat, &key, "Cue", false, tmp.path(), false, &Some("topic_a".to_string()), None,
      None, None, None, true, vec![(late_msg, vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), None)])], &cancelled_set,
    );
    assert!(!dirty_cancel, "case {case}: CE-4 zombie late push mutated cancelled Cue chat!");
    assert_eq!(chat.messages.len(), 2, "case {case}: CE-4 zombie bubble appended after cancel!");
    assert_eq!(chat.messages[1].status, GroupReplyStatus::Error);
  }
}

// 13. P1-5 + CE-3 Cue media merge convergence, zero duplication after data: URL rewrite, sibling preservation
#[test]
fn prop_13_cue_media_merge_convergence_no_dup_and_sibling_preservation() {
  let mut rng = PropRng::new(13);
  let tmp = TempDirGuard::new("cue_media");
  std::fs::write(tmp.path().join("img1.png"), b"\x89PNG\r\n\x1a\nok").unwrap();
  std::fs::write(tmp.path().join("img2.png"), b"\x89PNG\r\n\x1a\nok2").unwrap();
  std::fs::write(tmp.path().join("vid1.mp4"), b"ftypisom123456").unwrap();
  std::fs::write(tmp.path().join("zero.png"), b"").unwrap();

  for case in 0..PROP_CASES {
    let q1 = rng.secret("S1");
    let q2 = rng.secret("S2");
    // CE-3: existing image had URL rewritten to `data:...` or `""` by media_cache.rs
    let stripped_url = if rng.bool() { "data:image/png;base64,iVBORw0KGgo=" } else { "" };
    let ex1 = mk_media("image", stripped_url, Some("img1.png"), Some("img1.png"));
    let ex2 = mk_media("image", &format!("https://cdn.example/img2.png?Sig={q1}"), Some("img2.png"), Some("img2.png"));
    let existing = vec![ex1.clone(), ex2.clone()];

    // Incoming partial update with only img1.png carrying remote signed URL and no local_path
    let inc1 = mk_media("image", &format!("https://cdn.example/img1.png?Sig={q2}"), Some("img1.png"), None);
    let (merged, _) = SessionManager::merge_cue_media_items(&existing, vec![inc1], tmp.path());
    assert_eq!(merged.len(), 2, "case {case}: CE-3 duplicated img1 or dropped sibling img2: {merged:?}");
    assert_eq!(merged[0].local_path.as_deref(), Some("img1.png"), "case {case}: lost cached local_path on img1");
    assert_eq!(merged[1].local_path.as_deref(), Some("img2.png"), "case {case}: lost sibling img2");

    // Partition cache check: valid cached img1 (with data:/"" url) MUST NOT re-download; 0-byte MUST re-download
    let atts = vec![
      (format!("https://cdn.example/img1.png?Sig={q2}"), Some("image/png".to_string()), Some("img1.png".to_string())),
      (format!("https://cdn.example/zero.png?Sig={q2}"), Some("image/png".to_string()), Some("zero.png".to_string())),
    ];
    let ex_with_zero = vec![ex1, mk_media("image", "", Some("zero.png"), Some("zero.png"))];
    let (resolved, missing) = SessionManager::partition_cue_attachments_with_cache(&atts, Some(&ex_with_zero), tmp.path(), &HashMap::new());
    assert!(resolved[0].is_some(), "case {case}: valid cached image missed cache reuse");
    assert!(missing.len() == 1 && missing[0].0 == 1, "case {case}: 0-byte cached file must be marked missing");

    // Preview thumbnail -> rendered video upgrade
    let preview_name = *rng.pick(&["preview.png", "thumb_1.png", "poster.jpg", "cover.webp"]);
    let prev = vec![mk_media("image", &format!("https://cdn.example/{preview_name}?Sig={q1}"), Some(preview_name), Some("img1.png"))];
    let vid = vec![mk_media("video", &format!("https://cdn.example/out.mp4?Sig={q2}"), Some("out.mp4"), Some("vid1.mp4"))];
    let (up, changed) = SessionManager::merge_cue_media_items(&prev, vid, tmp.path());
    assert!(changed && up.len() == 1 && up[0].kind == "video", "case {case}: preview -> video upgrade failed");
  }
}

// 14. P0-3 + CE-5 Cue media reservation mutual exclusion & follow-up bubble liveness
#[test]
fn prop_14_cue_media_reservation_mutual_exclusion_and_followup_liveness() {
  let mut rng = PropRng::new(14);
  let tmp = TempDirGuard::new("cue_res");
  std::fs::write(tmp.path().join("ready.mp4"), b"ftypisom123456").unwrap();
  std::fs::write(tmp.path().join("empty.mp4"), b"").unwrap();

  for case in 0..PROP_CASES {
    let mut map: HashMap<String, CueMediaReservation> = HashMap::new();
    let r1 = SessionManager::try_reserve_cue_slot_in_map(&mut map, "u1", Some("video"), |_| false).unwrap();
    assert!(r1.is_some());
    // Active non-terminal reservation MUST reject concurrent 2nd submission on same account
    assert!(SessionManager::try_reserve_cue_slot_in_map(&mut map, "u1", Some("video"), |_| false).is_err(), "case {case}");
    // Another account is unaffected
    assert!(SessionManager::try_reserve_cue_slot_in_map(&mut map, "u2", Some("video"), |_| false).unwrap().is_some());

    // CE-5: Test aggregated turn terminal check when initial `a1` has NO media,
    // and follow-up bubble `cue-a2` delivers video / refusal / invalid file
    let mut u1 = mk_msg("u1", "user", "生成视频", GroupReplyStatus::Done, vec![]);
    u1.remote_id = Some("ru1".to_string());
    let a1 = mk_msg("a1", "assistant", "好，我看看。", GroupReplyStatus::Done, vec![]);
    let scenario = rng.range(5);
    let msgs = match scenario {
      0 => vec![u1, a1], // still pending follow-up
      1 => {
        let mut f = mk_msg("cue-a2", "assistant", "做好了", GroupReplyStatus::Done, vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), Some("ready.mp4"))]);
        f.reply_to_id = Some("ru1".to_string());
        vec![u1, a1, f]
      }
      2 => {
        let mut f = mk_msg("cue-a2", "assistant", "视频生成失败，审核未通过", GroupReplyStatus::Done, vec![]);
        f.reply_to_id = Some("ru1".to_string());
        vec![u1, a1, f]
      }
      3 => {
        // 0-byte file on disk -> NOT terminal yet!
        let mut f = mk_msg("cue-a2", "assistant", "做好了", GroupReplyStatus::Done, vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), Some("empty.mp4"))]);
        f.reply_to_id = Some("ru1".to_string());
        vec![u1, a1, f]
      }
      _ => {
        let mut err_a1 = a1;
        err_a1.status = GroupReplyStatus::Error;
        vec![u1, err_a1]
      }
    };
    let is_term = SessionManager::is_cue_turn_terminal_for_reservation(&msgs, "u1", "a1", Some("video"), tmp.path());
    let expected_term = matches!(scenario, 1 | 2 | 4);
    assert_eq!(is_term, expected_term, "case {case} scenario {scenario}: CE-5 liveness/safety mismatch");
    let r_next = SessionManager::try_reserve_cue_slot_in_map(&mut map, "u1", Some("video"), |_| is_term);
    assert_eq!(r_next.is_ok(), expected_term, "case {case}: reservation release mismatch");
  }
}

// 15. P1-9 Direct task state machine safety & wait_for_media=false liveness
#[test]
fn prop_15_direct_task_state_machine_safety_and_wait_for_media() {
  let mut rng = PropRng::new(15);
  let statuses = [
    GroupReplyStatus::Queued, GroupReplyStatus::Sending, GroupReplyStatus::Streaming,
    GroupReplyStatus::Reconciling, GroupReplyStatus::Done, GroupReplyStatus::Error, GroupReplyStatus::NeedsAuth,
  ];
  let expected_kinds = [None, Some("video"), Some("image")];
  let contents = ["正常回复", "视频生成额度已用完", "审核未通过", "基础功能无需开通订阅即可体验"];

  for case in 0..PROP_CASES {
    let status = *rng.pick(&statuses);
    let in_flight = matches!(status, GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming | GroupReplyStatus::Reconciling);
    let exp = *rng.pick(&expected_kinds);
    let local_ready = rng.bool();
    let cache_failed = !local_ready && rng.bool();
    let cancelled = rng.bool();
    let sub_unknown = rng.bool();
    let content = *rng.pick(&contents);
    let wait_for_media = rng.bool();

    let st = compute_direct_task_state(in_flight, status, exp, local_ready, cache_failed, cancelled, sub_unknown, content);
    if exp.is_none() {
      assert!(!st.is_refusal && !st.waiting_async_media && st.phase != "refused", "case {case}: chat misclassified as refusal/async");
    }
    if in_flight {
      assert!(!st.is_refusal && !st.done && !st.turn_done, "case {case}: in-flight prematurely done/refused");
    }
    if cancelled {
      assert_eq!(st.phase, "cancelled", "case {case}");
      assert!(!st.waiting_async_media, "case {case}");
    } else if status == GroupReplyStatus::NeedsAuth {
      assert_eq!(st.phase, "auth_required", "case {case}");
    } else if sub_unknown {
      assert_eq!(st.phase, "submission_unknown", "case {case}");
    }
    if !cancelled && !sub_unknown && !in_flight && status == GroupReplyStatus::Done && exp.is_some() && !local_ready && cache_failed && !st.is_refusal {
      assert_eq!(st.phase, "downloading", "case {case}: cache failure reported as completed!");
      assert!(!st.done, "case {case}");
    }
    let ret = should_return_direct_wait_loop(st.phase, st.done, st.turn_done, wait_for_media, local_ready, st.waiting_async_media);
    if !wait_for_media && st.turn_done {
      assert!(ret, "case {case}: wait_for_media=false failed to return when turn_done=true!");
    }
    if wait_for_media && st.waiting_async_media && !matches!(st.phase, "completed" | "refused" | "auth_required" | "failed" | "cancelled" | "submission_unknown") {
      assert!(!ret, "case {case}: wait_for_media=true returned early while waiting async media!");
    }
  }
}

// 16. R2-P1 + CE-6 Strict MCP parameter pre-validation & schema type alignment
#[test]
fn prop_16_mcp_parameter_prevalidation_rejects_bad_types_and_ranges() {
  let mut rng = PropRng::new(16);
  // CE-6 schema check: diehao_send_group.wait_timeout_secs MUST be integer [0, 600]
  let tools = diehao_tools_to_mcp_list();
  let sg = tools.iter().find(|t| t["name"] == "diehao_send_group").unwrap();
  let wt_schema = &sg["inputSchema"]["properties"]["wait_timeout_secs"];
  assert_eq!(wt_schema["type"], "integer");
  assert_eq!(wt_schema["minimum"], 0);
  assert_eq!(wt_schema["maximum"], 600);

  for case in 0..PROP_CASES {
    // Out-of-range wait_timeout_secs
    let bad_wait = if rng.bool() { 601 + rng.range(5000) as u64 } else { 1 + rng.range(4) as u64 };
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": bad_wait}), true, Some("video")).is_err(), "case {case}");
    assert!(validate_mcp_direct_wait_params("diehao_generate_video", &json!({"wait_timeout_secs": bad_wait}), true, Some("video")).is_err(), "case {case}");
    let good_wait = 5 + rng.range(596) as u64;
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": good_wait}), false, None).is_ok(), "case {case}");
    assert!(validate_mcp_group_wait_params(&json!({"wait_timeout_secs": rng.range(601) as u64})).is_ok(), "case {case}");
    assert!(validate_mcp_group_wait_params(&json!({"wait_timeout_secs": 601 + rng.range(999) as u64})).is_err(), "case {case}");

    // Bad non-integer / non-bool types
    let bad_val = rng.pick(&[json!("30"), json!(5.5), json!(-1), json!([]), json!({})]).clone();
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_timeout_secs": bad_val}), false, None).is_err(), "case {case}");
    assert!(validate_mcp_direct_wait_params("diehao_ask_account", &json!({"wait_for_media": bad_val}), false, None).is_err(), "case {case}");
    assert!(validate_mcp_group_wait_params(&json!({"wait_timeout_secs": bad_val})).is_err(), "case {case}");

    // Doubao video duration & model validation
    let d = rng.range(80) as u32;
    assert_eq!(validate_doubao_video_duration(Some(d)).is_ok(), (4..=15).contains(&d), "case {case}: d={d}");
    let bad_model = format!("invalid_{}", rng.alnum(4, 8));
    assert!(validate_doubao_video_model(Some(&bad_model)).is_err(), "case {case}");
    assert!(parse_generation_options_from_mcp_args(&json!({"duration_secs": 0}), true, Some("muse")).is_err());
    assert!(parse_generation_options_from_mcp_args(&json!({"duration_secs": 61}), true, Some("muse")).is_err());
  }
}

// 17. P1-11 + P2 Account resolution enforces platform, video capability, auth, and min quota
#[test]
fn prop_17_account_resolution_strict_platform_and_auth_filter() {
  let mut rng = PropRng::new(17);
  let pids = [ProviderId::muse(), ProviderId::cue(), ProviderId::xiaodou(), ProviderId::hark(), ProviderId::dot()];
  let auths = [AuthState::Authenticated, AuthState::LoggedOut, AuthState::Unknown];

  for case in 0..PROP_CASES {
    let n = 1 + rng.range(8);
    let mut accs = Vec::with_capacity(n);
    for i in 0..n {
      let pid = rng.pick(&pids).clone();
      let auth = *rng.pick(&auths);
      let quota = rng.bool().then(|| rng.range(101) as u8);
      accs.push(mk_acc(pid, &format!("u{i}"), &format!("Acc_{i}"), auth, quota));
    }
    let req_pid = rng.bool().then(|| rng.pick(&pids).as_str());
    let req_uid = rng.bool().then(|| format!("u{}", rng.range(n + 1)));
    let req_alias = if req_uid.is_none() && rng.bool() { Some(format!("Acc_{}", rng.range(n))) } else { None };
    let video_only = rng.bool();

    if let Ok(chosen) = resolve_target_account(&accs, req_uid.as_deref(), req_alias.as_deref(), req_pid, video_only) {
      assert_eq!(chosen.auth_state, AuthState::Authenticated, "case {case}: non-authenticated account chosen");
      if let Some(p) = req_pid { assert_eq!(chosen.provider_id.as_str(), p, "case {case}: cross-platform leak"); }
      if let Some(ref u) = req_uid { assert_eq!(chosen.uuid, *u, "case {case}: uuid mismatch"); }
      if video_only { assert!(matches!(chosen.provider_id.as_str(), "muse" | "cue" | "xiaodou"), "case {case}: non-video platform chosen"); }
      if req_uid.is_none() && req_alias.is_none() {
        let min_q = accs.iter()
          .filter(|a| a.auth_state == AuthState::Authenticated
            && req_pid.map(|p| a.provider_id.as_str() == p).unwrap_or(true)
            && (!video_only || matches!(a.provider_id.as_str(), "muse" | "cue" | "xiaodou")))
          .map(|a| a.quota_percent.unwrap_or(50)).min().unwrap();
        assert_eq!(chosen.quota_percent.unwrap_or(50), min_q, "case {case}: did not select lowest used quota");
      }
    }
  }
}

// 18. P1-11 Muse history turn selection: zero cross-turn bleed, no empty match, ambiguity rejected
#[test]
fn prop_18_muse_history_turn_selection_no_cross_turn_bleed() {
  let mut rng = PropRng::new(18);
  for case in 0..PROP_CASES {
    let n_turns = 2 + rng.range(5);
    let mut vals = Vec::new();
    let mut prompts = Vec::new();
    let mut turn_spans = Vec::new();
    for t in 0..n_turns {
      let prompt = format!("唯一提示词_{t}_{}", rng.alnum(6, 10));
      let ts = 1_700_000_000_000u64 + (t as u64) * 120_000;
      vals.push(json!({"role": "user", "text": prompt, "timestamp_ms": ts}));
      let a_start = vals.len();
      let n_asst = 1 + rng.range(3);
      for j in 0..n_asst {
        vals.push(json!({"role": "assistant", "text": format!("turn_{t}_reply_{j}")}));
      }
      turn_spans.push((a_start, vals.len()));
      prompts.push(prompt);
    }
    let refs: Vec<&Value> = vals.iter().collect();
    let pick_t = rng.range(n_turns);
    let selected = select_muse_history_turn_entries(&refs, Some(&prompts[pick_t]), None, None).expect("unique prompt must match");
    let (s_lo, s_hi) = turn_spans[pick_t];
    assert_eq!(selected.len(), s_hi - s_lo, "case {case}: wrong assistant slice length (cross-turn bleed!)");
    for (idx, e) in selected.iter().enumerate() {
      assert_eq!(e["text"].as_str(), Some(format!("turn_{pick_t}_reply_{idx}").as_str()), "case {case}: bled turn");
    }
    // Unmatched non-empty prompt MUST return None
    assert!(select_muse_history_turn_entries(&refs, Some("不存在的提示词XYZ"), None, None).is_none(), "case {case}");
  }
}

// 19. P0-1 + R3 Eviction preserves ALL active tasks and bindings
#[test]
fn prop_19_eviction_preserves_active_tasks_and_bindings() {
  let mut rng = PropRng::new(19);
  for case in 0..PROP_CASES {
    // DirectTaskRemoteBinding pruning
    let mut bmap = HashMap::new();
    let n = 20 + rng.range(80);
    let cap = 5 + rng.range(25);
    let mut active_ids = Vec::new();
    for i in 0..n {
      let id = format!("m{i}");
      let active = rng.range(5) == 0;
      if active { active_ids.push(id.clone()); }
      bmap.insert(id, DirectTaskRemoteBinding {
        active, cancelled: !active && rng.bool(), is_media_task: rng.bool(),
        created_at_ms: rng.range(10_000) as u64, ..Default::default()
      });
    }
    let keep = "m0";
    SessionManager::prune_direct_task_bindings_map(&mut bmap, keep, cap);
    assert!(bmap.contains_key(keep), "case {case}: keep_key evicted");
    for aid in &active_ids {
      assert!(bmap.contains_key(aid), "case {case}: active binding {aid} evicted!");
    }

    // LocalMcpTaskRecord pruning
    let mut tmap = HashMap::new();
    let mut active_media_ids = Vec::new();
    for i in 0..n {
      let id = format!("t{i}");
      let completed = rng.bool();
      let is_media = rng.bool();
      if !completed && is_media { active_media_ids.push(id.clone()); }
      tmap.insert(id.clone(), LocalMcpTaskRecord {
        task_id: id.clone(), kind: "direct".into(), provider_id: "xiaodou".into(),
        account_uuid: "u1".into(), account_alias: "a1".into(), group_id: String::new(),
        user_msg_id: String::new(), assistant_msg_id: id,
        expected_media_kind: is_media.then(|| "video".into()),
        prompt_hint: String::new(), remote_thread_url: None,
        created_at_ms: rng.range(10_000) as u64, completed,
      });
    }
    prune_mcp_task_map(&mut tmap, cap);
    for mid in &active_media_ids {
      assert!(tmap.contains_key(mid), "case {case}: active media task {mid} evicted!");
    }
  }
}

// 20. P1-12 Attachment security: UNC/network path detection, image magic bytes, MIME whitelist, multipart header injection
#[test]
fn prop_20_attachment_security_unc_magic_mime_and_multipart_sanitization() {
  let mut rng = PropRng::new(20);
  let valid_headers: [(&[u8], &str); 5] = [
    (&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], "image/png"),
    (&[0xFF, 0xD8, 0xFF, 0xE0], "image/jpeg"),
    (b"RIFF\x00\x00\x00\x00WEBP", "image/webp"),
    (b"GIF89a\x01\x00", "image/gif"),
    (b"BM\x00\x00", "image/bmp"),
  ];
  for case in 0..PROP_CASES {
    let host = rng.alnum(3, 8);
    let share = rng.alnum(3, 8);
    for unc in [
      format!(r"\\{host}\{share}\a.png"),
      format!("//{host}/{share}/a.png"),
      format!(r"\\?\UNC\{host}\{share}\a.png"),
      format!(r"\\.\unc\{host}\{share}\a.png"),
    ] {
      assert!(is_network_or_unc_path(Path::new(&unc)), "case {case}: missed UNC {unc}");
    }
    assert!(!is_network_or_unc_path(Path::new(&format!(r"\\?\E:\Muse\{share}.png"))), "case {case}: false positive on local extended path");

    // Image magic bytes
    let (hdr, expected_mime) = *rng.pick(&valid_headers);
    let mut img = hdr.to_vec();
    for _ in 0..rng.range(16) { img.push(rng.range(256) as u8); }
    assert_eq!(detect_image_magic_mime(&img), Some(expected_mime), "case {case}");
    let fake_text = format!("<html>{}</html>", rng.alnum(4, 20));
    assert_eq!(detect_image_magic_mime(fake_text.as_bytes()), None, "case {case}");

    // MIME whitelist rejects control chars & non-image types
    assert!(safe_whitelisted_image_mime(&format!("image/png\r\nX-Hdr: {}", rng.alnum(2, 6)), "png").is_err());
    assert!(safe_whitelisted_image_mime("text/plain", "txt").is_err());

    // Multipart filename injection sanitization + raw byte preservation
    let bad_name = format!("a\"b\r\nX-Inject: {}\n.png", rng.alnum(3, 6));
    let body = build_multipart_image_body("BOUND", &bad_name, "image/png", &img, "png");
    let header_end = body.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let header_str = std::str::from_utf8(&body[..header_end]).unwrap();
    assert!(!header_str.contains("X-Inject:\r") && header_str.lines().count() == 3, "case {case}: CRLF injection in multipart header: {header_str}");
    assert_eq!(&body[header_end + 4..header_end + 4 + img.len()], img.as_slice());
  }
}

// 21. P1-5 + R3 Sync reply merge: no status regression, placeholder replacement, deleted cache recovery
#[test]
fn prop_21_sync_reply_merge_no_status_regression_and_placeholder_replacement() {
  let mut rng = PropRng::new(21);
  let tmp = TempDirGuard::new("sync_merge");
  std::fs::write(tmp.path().join("good.mp4"), b"ftypisom123456").unwrap();

  for case in 0..PROP_CASES {
    // Deleted/missing local file MUST recover when incoming has valid cached file
    let stale_media = vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), Some("deleted.mp4"))];
    let mut msg = mk_msg("a1", "assistant", "视频仍在云端渲染中", GroupReplyStatus::Done, stale_media);
    let fresh = vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), Some("good.mp4"))];
    let (changed, recovered_vid) = SessionManager::merge_sync_reply_into_message_locked(&mut msg, "真实成片说明", fresh, tmp.path());
    assert!(changed && recovered_vid, "case {case}: failed to recover deleted cache file");
    assert_eq!(msg.status, GroupReplyStatus::Done);
    assert_eq!(msg.content, "真实成片说明");

    // Longer existing real reply must NEVER be overwritten by shorter text or placeholder, and Done never regresses
    let long_real = format!("完整视频已生成并且质量非常高_{}", rng.alnum(10, 20));
    let mut done_msg = mk_msg("a2", "assistant", &long_real, GroupReplyStatus::Done, vec![mk_media("video", "https://cdn/v.mp4", Some("v.mp4"), Some("good.mp4"))]);
    let incoming_txt = if rng.bool() { "豆包视频渲染中" } else { "短文本" };
    let (ch2, _) = SessionManager::merge_sync_reply_into_message_locked(&mut done_msg, incoming_txt, Vec::new(), tmp.path());
    assert!(!ch2, "case {case}: overwrote better reply with `{incoming_txt}`");
    assert_eq!(done_msg.content, long_real);
    assert_eq!(done_msg.status, GroupReplyStatus::Done);
  }
}

// 22. P1-3 + P0-2 MCP media JSON requires real non-empty disk file and redacts URLs & names
#[test]
fn prop_22_media_json_requires_nonempty_disk_file_and_redacts_urls() {
  let mut rng = PropRng::new(22);
  let tmp = TempDirGuard::new("media_json");
  std::fs::write(tmp.path().join("valid.mp4"), b"ftypisom1234").unwrap();
  std::fs::write(tmp.path().join("empty.mp4"), b"").unwrap();
  std::fs::create_dir_all(tmp.path().join("a_dir")).unwrap();

  for case in 0..PROP_CASES {
    let sig = rng.secret("SIG");
    let nsec = rng.secret("NSEC");
    let lp_case = rng.range(5);
    let lp = match lp_case {
      0 => Some("valid.mp4"),
      1 => Some("empty.mp4"),
      2 => Some("missing.mp4"),
      3 => Some("a_dir"),
      _ => None,
    };
    let item = mk_media("video", &format!("https://cdn.example/v.mp4?Signature={sig}"), Some(&format!("vid_token={nsec}.mp4")), lp);
    let (json_items, flags) = media_items_to_mcp_json_with_dir(Some(tmp.path()), &[item]);
    let expect_ready = lp_case == 0;
    assert_eq!(flags, vec![expect_ready], "case {case} lp_case={lp_case}");
    assert_eq!(json_items[0]["local_ready"], expect_ready);
    assert_eq!(json_items[0]["local_path"].is_string(), expect_ready);
    assert!(json_items[0]["url"].is_null());
    let dumped = serde_json::to_string(&json_items).unwrap();
    assert!(!dumped.contains(&sig) && !dumped.contains(&nsec), "case {case}: leaked secret in {dumped}");
  }
}

// 23. P2 Prompt enrichment duration word boundaries & video/image verbs & aspect ratio
#[test]
fn prop_23_prompt_enrichment_duration_word_boundary_and_media_verbs() {
  let mut rng = PropRng::new(23);
  let valid_ratios = ["16:9", "9:16", "1:1", "3:4", "4:3", "21:9"];
  for case in 0..PROP_CASES {
    let secs = 1 + rng.range(9) as u32;
    let ratio = *rng.pick(&valid_ratios);
    let tricky_prompt = format!("参考1{secs}秒和{secs}seconds的风格：一只橘猫{}", rng.alnum(2, 6));

    // Video prompt enrichment
    let vopts = DirectGenerationOptions {
      task_type: Some("video".into()), video_model: Some("seedance_v2.0_mini".into()),
      duration_secs: Some(secs), aspect_ratio: Some(ratio.replace(':', "：")),
      watermark_free: None, wait_for_media: None,
    };
    let out_v = vopts.format_prompt_for_natural_video_provider(&tricky_prompt);
    assert!(out_v.contains("视频"), "case {case}: missing video verb: {out_v}");
    assert!(out_v.contains(&format!("时长 {secs} 秒")), "case {case}: fooled by 1{secs}秒 or {secs}seconds: {out_v}");
    assert!(out_v.contains(&format!("画幅比例 {ratio}")), "case {case}");

    // Image prompt enrichment
    let iopts = DirectGenerationOptions {
      task_type: Some("image".into()), video_model: None, duration_secs: None,
      aspect_ratio: Some(ratio.replace(':', "x")), watermark_free: None, wait_for_media: None,
    };
    let out_i = iopts.format_prompt_for_natural_video_provider(&format!("樱花树下的白猫_{}", rng.alnum(2, 6)));
    assert!(out_i.starts_with("请生成一张图片："), "case {case}: missing image verb: {out_i}");
    assert!(out_i.contains(&format!("画幅比例 {ratio}")), "case {case}");

    // Invalid aspect ratios rejected
    let bad_r = format!("{}:{}", 2 + rng.range(5), 5 + rng.range(5));
    if !valid_ratios.contains(&bad_r.as_str()) {
      assert!(DirectGenerationOptions::validate_aspect_ratio(&bad_r).is_err(), "case {case}: accepted {bad_r}");
    }
  }
}

// 24. P1-5 + CE-3 Cross-bubble turn media merge dedup & no local_path loss
#[test]
fn prop_24_turn_media_merge_dedup_and_no_local_path_loss() {
  let mut rng = PropRng::new(24);
  for case in 0..PROP_CASES {
    let q1 = rng.secret("Q1");
    let q2 = rng.secret("Q2");
    let name = format!("clip_{}.mp4", rng.alnum(3, 6));
    let cached_first = rng.bool();
    let m_uncached = mk_media("video", &format!("https://cdn.example/{name}?Sig={q1}"), Some(&name), None);
    let cached_url = if rng.bool() { String::new() } else { format!("https://cdn.example/{name}?Sig={q2}") };
    let m_cached = mk_media("video", &cached_url, Some(&name), Some("local_clip.mp4"));
    let (b1, b2) = if cached_first {
      (mk_msg("a1", "assistant", "1", GroupReplyStatus::Done, vec![m_cached]),
       mk_msg("a2", "assistant", "2", GroupReplyStatus::Done, vec![m_uncached]))
    } else {
      (mk_msg("a1", "assistant", "1", GroupReplyStatus::Done, vec![m_uncached]),
       mk_msg("a2", "assistant", "2", GroupReplyStatus::Done, vec![m_cached]))
    };
    let merged = merge_turn_media_attachments(&[&b1, &b2]);
    assert_eq!(merged.len(), 1, "case {case}: duplicated asset across bubbles: {merged:?}");
    assert_eq!(merged[0].local_path.as_deref(), Some("local_clip.mp4"), "case {case}: lost local_path during turn merge");
  }
}
