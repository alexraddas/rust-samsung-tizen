//! Samsung Tizen TVs (2016+): src/drivers/samsung-tizen.ts, with
//! samsung/ipcontrol.ts and the art-mode part of samsung/art.ts. Same
//! behaviour, same messages.
//!
//!   IP Control  JSON-RPC over TLS on 1515/1516 (discrete power, input, mute
//!               with feedback); certificate pinned, lowercase SHA-256 hex
//!               (the TypeScript client's format, so saved pins carry over).
//!   remote      wss://tv:8002/api/v2/channels/samsung.remote.control (keys)
//!   art         wss://tv:8002/api/v2/channels/com.samsung.art-app (Frames:
//!               art-mode status and on/off; the gallery's uploads stay in
//!               the main process, src/core/art/service.ts)
//!   web API     http://tv:8001/api/v2/ (reachable, PowerState, FrameTVSupport)
use anyhow::{anyhow, bail};
use async_trait::async_trait;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use hc_driver_sdk::Driver;
use hc_driver_sdk::ctx::Ctx;
use hc_driver_sdk::http;
use hc_driver_sdk::net;
use hc_driver_sdk::protocol::{Json, Level, Status, js_number, js_string};
use hc_driver_sdk::tls;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

const APP_NAME: &str = "SG9tZUNvbnRyb2w="; // base64("HomeControl")

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type Sink = SplitSink<WebSocketStream<Box<dyn Stream>>, Message>;

fn obj(v: Value) -> Json {
    match v {
        Value::Object(m) => m,
        _ => Json::new(),
    }
}

pub fn key_for_input(binding: f64) -> Option<String> {
    if (1001.0..=1004.0).contains(&binding) && binding.fract() == 0.0 {
        return Some(format!("KEY_HDMI{}", binding as i64 % 1000));
    }
    (binding == 1100.0 || binding == 1101.0).then(|| "KEY_TV".to_string())
}

/// Control4 input binding → IP Control source name.
pub fn source_for_input(binding: f64) -> Option<String> {
    if (1001.0..=1006.0).contains(&binding) && binding.fract() == 0.0 {
        return Some(format!("HDMI{}", binding as i64 - 1000));
    }
    (binding == 1100.0 || binding == 1101.0).then(|| "dtv".to_string())
}

pub fn input_for_source(source: &str) -> Option<i64> {
    let s = source.to_uppercase();
    if let Some(n) = s.strip_prefix("HDMI") {
        if n.len() == 1 && n.chars().all(|c| c.is_ascii_digit()) {
            return Some(1000 + n.parse::<i64>().unwrap_or(0));
        }
    }
    (s == "DTV").then_some(1101)
}

/// A UUID v4 for art requests.
fn uuid() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

// ---- IP Control -----------------------------------------------------------

struct IpControl {
    host: String,
    port: u16,
    token: Mutex<Option<String>>,
    fingerprint: Mutex<Option<String>>,
    id: AtomicU64,
}

impl IpControl {
    fn token(&self) -> Option<String> {
        self.token.lock().unwrap().clone()
    }
    fn fingerprint(&self) -> Option<String> {
        self.fingerprint.lock().unwrap().clone()
    }

    async fn connect(&self, timeout: Duration) -> anyhow::Result<(tls::LegacyStream, String)> {
        // Older TVs (2018) offer IP Control only with DHE and a 1024-bit group.
        let (s, fp) = tls::connect_legacy_dhe(&self.host, self.port, timeout).await?;
        if fp.is_empty() {
            bail!("TV presented no certificate");
        }
        Ok((s, fp.to_lowercase()))
    }

    /// Record the certificate's fingerprint without sending anything.
    async fn pin(&self) -> anyhow::Result<String> {
        let (_s, fp) = self.connect(Duration::from_secs(8)).await?;
        if let Some(p) = self.fingerprint() {
            if p != fp {
                bail!("TV certificate changed since pairing");
            }
        }
        *self.fingerprint.lock().unwrap() = Some(fp.clone());
        Ok(fp)
    }

    async fn post(
        &self,
        payload: &str,
        timeout: Duration,
        sends_token: bool,
    ) -> anyhow::Result<String> {
        tokio::time::timeout(timeout, async {
            let (mut s, fp) = self.connect(timeout).await?;
            match self.fingerprint() {
                Some(p) if p != fp => bail!("TV certificate changed since pairing; refusing to send credentials"),
                None if sends_token => bail!("no pinned certificate; pair first"),
                None => *self.fingerprint.lock().unwrap() = Some(fp),
                Some(_) => {}
            }
            // "Content-Length" spelled exactly so: the TV ignores the body otherwise.
            let req = format!(
                "POST / HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                self.host,
                self.port,
                payload.len()
            );
            s.write_all(req.as_bytes()).await?;
            let mut buf: Vec<u8> = vec![];
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    bail!("connection closed before a reply");
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..split]).to_string();
                let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
                let len = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
                });
                let body = &buf[split + 4..];
                if len.is_some_and(|l| body.len() < l) {
                    continue;
                }
                if !(200..300).contains(&status) {
                    bail!("HTTP {status}");
                }
                return Ok(String::from_utf8_lossy(body).to_string());
            }
        })
        .await
        .map_err(|_| anyhow!("timed out"))?
    }

    async fn call(
        &self,
        method: &str,
        params: Option<Value>,
        with_token: bool,
        timeout: Duration,
    ) -> anyhow::Result<Value> {
        let token = self.token();
        if with_token && token.is_none() {
            bail!("not paired");
        }
        let id = self.id.fetch_add(1, Ordering::SeqCst) + 1;
        let mut body = json!({ "jsonrpc": "2.0", "id": id.to_string(), "method": method });
        if with_token {
            let mut p = obj(json!({ "AccessToken": token }));
            if let Some(Value::Object(extra)) = params {
                p.extend(extra);
            }
            body["params"] = Value::Object(p);
        } else if let Some(p) = params {
            body["params"] = p;
        }
        let res = self.post(&body.to_string(), timeout, with_token).await?;
        let json: Value =
            serde_json::from_str(&res).map_err(|_| anyhow!("{method}: invalid JSON reply"))?;
        if let Some(e) = json.get("error").filter(|e| !e.is_null()) {
            let msg = e.get("message").and_then(Value::as_str).unwrap_or("error");
            bail!("{method}: {msg} ({})", js_string(e.get("code")));
        }
        Ok(json.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn field(
        &self,
        method: &str,
        params: Option<Value>,
        name: &str,
    ) -> anyhow::Result<String> {
        let r = self
            .call(method, params, true, Duration::from_secs(8))
            .await?;
        r.get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| anyhow!("unexpected reply: missing {name}"))
    }

    async fn pair(&self) -> anyhow::Result<String> {
        let r = self
            .call("createAccessToken", None, false, Duration::from_secs(80))
            .await?;
        let token = r
            .get("AccessToken")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "no token returned; show an HDMI input with Samsung Home closed, then retry"
                )
            })?;
        *self.token.lock().unwrap() = Some(token.to_string());
        Ok(token.to_string())
    }
    async fn get_power(&self) -> anyhow::Result<bool> {
        Ok(self.field("powerControl", None, "power").await? == "powerOn")
    }
    async fn set_power(&self, on: bool) -> anyhow::Result<()> {
        self.call(
            "powerControl",
            Some(json!({ "power": if on { "powerOn" } else { "powerOff" } })),
            true,
            Duration::from_secs(8),
        )
        .await
        .map(|_| ())
    }
    async fn get_input(&self) -> anyhow::Result<String> {
        self.field("inputSourceControl", None, "inputSource").await
    }
    async fn set_input(&self, source: &str) -> anyhow::Result<()> {
        self.call(
            "inputSourceControl",
            Some(json!({ "inputSource": source })),
            true,
            Duration::from_secs(8),
        )
        .await
        .map(|_| ())
    }
    async fn get_mute(&self) -> anyhow::Result<bool> {
        Ok(self.field("muteControl", None, "mute").await? == "muteOn")
    }
    async fn set_mute(&self, m: bool) -> anyhow::Result<()> {
        self.call(
            "muteControl",
            Some(json!({ "mute": if m { "muteOn" } else { "muteOff" } })),
            true,
            Duration::from_secs(8),
        )
        .await
        .map(|_| ())
    }
}

// ---- the TV's WebSocket channels (8002) --------------------------------------

/// Open a channel on 8002 (self-signed certificate, not pinned, as the
/// TypeScript driver does). Returns the sink and the incoming stream.
async fn open_channel(
    host: &str,
    path: &str,
    token: Option<&str>,
) -> anyhow::Result<(
    Sink,
    futures_util::stream::SplitStream<WebSocketStream<Box<dyn Stream>>>,
)> {
    let url = format!(
        "wss://{host}:8002{path}?name={APP_NAME}{}",
        token.map(|t| format!("&token={t}")).unwrap_or_default()
    );
    let (s, _) = tls::connect(host, 8002, Duration::from_secs(5), false).await?;
    let boxed: Box<dyn Stream> = Box::new(s);
    let (ws, _) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::client_async(url, boxed),
    )
    .await
    .map_err(|_| anyhow!("Opening handshake has timed out"))??;
    Ok(ws.split())
}

#[derive(Default)]
struct Art {
    sink: Option<Sink>,
    pending: HashMap<String, oneshot::Sender<Result<Json, String>>>,
    /// Which connection is current (a stale close doesn't touch the new one).
    generation: u64,
}

#[derive(Default, Clone)]
struct TvState {
    power: Option<bool>,
    input: Option<i64>,
    mute: Option<bool>,
    frame: Option<bool>,
    art_shown: bool,
    art_probe_at: Option<Instant>,
}

pub struct Samsung {
    me: OnceLock<Weak<Samsung>>,
    ctx: Ctx,
    binding: u32,
    host: String,
    ipc: IpControl,
    st: Mutex<TvState>,
    remote: tokio::sync::Mutex<Option<Sink>>,
    remote_open: Mutex<bool>,
    art: tokio::sync::Mutex<Art>,
    art_opening: tokio::sync::Mutex<()>,
}

impl Samsung {
    pub fn new(ctx: Ctx) -> Self {
        let binding = ctx
            .device()
            .proxies
            .iter()
            .find(|p| p.kind == "tv")
            .map(|p| p.binding_id)
            .unwrap_or(5001);
        let host = {
            let h = ctx.prop("Host");
            if h.is_empty() {
                ctx.device().address.clone().unwrap_or_default()
            } else {
                h
            }
        };
        let port = {
            let p = ctx.prop("IP Control Port");
            if p.is_empty() {
                1515
            } else {
                p.trim().parse().unwrap_or(0)
            }
        };
        let ipc = IpControl {
            host: host.clone(),
            port,
            token: Mutex::new(ctx.secret("ipcontrol_token").filter(|t| !t.is_empty())),
            fingerprint: Mutex::new(ctx.secret("ipcontrol_cert").filter(|f| !f.is_empty())),
            id: AtomicU64::new(0),
        };
        Samsung {
            me: OnceLock::new(),
            ctx,
            binding,
            host,
            ipc,
            st: Mutex::new(TvState::default()),
            remote: tokio::sync::Mutex::new(None),
            remote_open: Mutex::new(false),
            art: tokio::sync::Mutex::new(Art::default()),
            art_opening: tokio::sync::Mutex::new(()),
        }
    }

    fn me(&self) -> Arc<Samsung> {
        self.me.get().and_then(Weak::upgrade).expect("started")
    }
    fn ipc_ready(&self) -> bool {
        self.ipc.token().is_some()
    }

    async fn web_api(&self) -> Option<Value> {
        let r = http::request_with(
            &self.host,
            8001,
            "GET",
            "/api/v2/",
            &[],
            None,
            Duration::from_millis(2500),
        )
        .await
        .ok()?;
        if !(200..300).contains(&r.status) {
            return None;
        }
        serde_json::from_str(&r.body).ok()
    }

    /// Is this a Frame? Asked once, from the TV's web API.
    async fn is_frame(&self) -> bool {
        if let Some(f) = self.st.lock().unwrap().frame {
            return f;
        }
        let Some(d) = self.web_api().await else {
            return false;
        };
        let frame = d.pointer("/device/FrameTVSupport").and_then(Value::as_str) == Some("true");
        self.st.lock().unwrap().frame = Some(frame);
        if frame {
            self.ctx
                .update_state(self.binding, obj(json!({ "frame": true })));
        }
        frame
    }

    /// What OFF does on a Frame: show art (true) or power off (false).
    async fn art_enabled(&self) -> bool {
        let mode = {
            let m = self.ctx.prop("Art Mode");
            if self.ctx.has_prop("Art Mode") {
                m
            } else {
                "Auto".into()
            }
        };
        match mode.trim().to_lowercase().as_str() {
            "yes" | "on" | "art" => return true,
            "no" | "off" => return false,
            _ => {}
        }
        let c4 = self.ctx.prop("On Power Off");
        if !c4.is_empty() {
            return c4.to_lowercase().starts_with("art");
        }
        self.is_frame().await
    }

    /// Is a powered-on Frame showing art? Unknown → false. Before the art
    /// channel has ever worked, tried at most every 10 minutes (the first
    /// try may put an Allow prompt on the TV).
    async fn showing_art(&self) -> bool {
        if !self.is_frame().await {
            return false;
        }
        let trusted = self.ctx.secret("token").is_some_and(|t| !t.is_empty())
            || self.ctx.secret("art_ok").is_some_and(|t| !t.is_empty());
        if !trusted {
            let recent = self
                .st
                .lock()
                .unwrap()
                .art_probe_at
                .is_some_and(|t| t.elapsed() < Duration::from_secs(600));
            if recent {
                return false;
            }
            self.st.lock().unwrap().art_probe_at = Some(Instant::now());
            self.ctx
                .info("checking art mode: if the TV asks, Allow \"HomeControl\"");
        }
        match self.art_status(Duration::from_secs(4)).await {
            Ok(on) => {
                // Some Frames accept the art channel without issuing a token; remember that it worked.
                if !trusted {
                    self.ctx.set_secret("art_ok", "1");
                }
                let changed = {
                    let mut st = self.st.lock().unwrap();
                    let c = st.art_shown != on;
                    st.art_shown = on;
                    c
                };
                if changed {
                    self.ctx
                        .update_state(self.binding, obj(json!({ "art": on })));
                }
                on
            }
            Err(e) => {
                self.ctx.debug(format!("art status failed: {e:#}"));
                false
            }
        }
    }

    // -- the art channel ----------------------------------------------------

    async fn art_open(&self) -> anyhow::Result<()> {
        if self.art.lock().await.sink.is_some() {
            return Ok(());
        }
        let _one = self.art_opening.lock().await;
        if self.art.lock().await.sink.is_some() {
            return Ok(());
        }
        let token = self.ctx.secret("token").filter(|t| !t.is_empty());
        let limit = if token.is_some() {
            Duration::from_secs(8)
        } else {
            Duration::from_secs(90)
        };
        let opened = tokio::time::timeout(limit, async {
            let hint_ctx = self.ctx.clone();
            let hint = (token.is_none()).then(|| {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    hint_ctx.warn("art mode: accept \"HomeControl\" on the TV screen");
                })
            });
            let r = async {
                let (sink, mut rx) = open_channel(
                    &self.host,
                    "/api/v2/channels/com.samsung.art-app",
                    token.as_deref(),
                )
                .await
                .map_err(|e| anyhow!("art channel: {e:#}"))?;
                // ms.channel.connect (then ms.channel.ready on newer firmware, or 1.5 s).
                let mut connected_at: Option<tokio::time::Instant> = None;
                loop {
                    let wait = connected_at.map(|t| t + Duration::from_millis(1500));
                    let next = match wait {
                        Some(w) => match tokio::time::timeout_at(w, rx.next()).await {
                            Ok(m) => m,
                            Err(_) => break,
                        },
                        None => rx.next().await,
                    };
                    let Some(Ok(m)) = next else {
                        bail!("art channel: closed")
                    };
                    let Message::Text(t) = m else { continue };
                    let Ok(msg) = serde_json::from_str::<Value>(t.as_str()) else {
                        continue;
                    };
                    match msg.get("event").and_then(Value::as_str) {
                        Some("ms.channel.connect") => {
                            if let Some(tk) = msg.pointer("/data/token").and_then(Value::as_str) {
                                if Some(tk) != token.as_deref() {
                                    self.ctx.set_secret("token", tk);
                                    self.ctx.info("paired with TV; token saved");
                                }
                            }
                            connected_at = Some(tokio::time::Instant::now());
                        }
                        Some("ms.channel.ready") => break,
                        Some("ms.channel.unauthorized") => {
                            bail!("TV refused the art channel (pairing denied or token revoked)")
                        }
                        Some("d2d_service_message") => {
                            if let Some(d) = msg.get("data").and_then(Value::as_str) {
                                self.on_art(d).await;
                            }
                        }
                        _ => {}
                    }
                }
                Ok((sink, rx))
            }
            .await;
            if let Some(h) = hint {
                h.abort();
            }
            r
        })
        .await
        .map_err(|_| {
            anyhow!(if token.is_some() {
                "art channel did not open"
            } else {
                "pairing not accepted on the TV within 90 s"
            })
        })??;
        let (sink, mut rx) = opened;
        let generation = {
            let mut art = self.art.lock().await;
            art.generation += 1;
            art.sink = Some(sink);
            art.generation
        };
        let me = self.me();
        self.ctx.spawn(async move {
            while let Some(Ok(m)) = rx.next().await {
                let Message::Text(t) = m else { continue };
                let Ok(msg) = serde_json::from_str::<Value>(t.as_str()) else {
                    continue;
                };
                if msg.get("event").and_then(Value::as_str) == Some("d2d_service_message") {
                    if let Some(d) = msg.get("data").and_then(Value::as_str) {
                        me.on_art(d).await;
                    }
                }
            }
            let mut art = me.art.lock().await;
            if art.generation == generation {
                art.sink = None;
                for (_, tx) in art.pending.drain() {
                    let _ = tx.send(Err("art channel closed".into()));
                }
            }
        });
        Ok(())
    }

    async fn on_art(&self, raw: &str) {
        let Ok(Value::Object(d)) = serde_json::from_str::<Value>(raw) else {
            return;
        };
        let id = d
            .get("request_id")
            .filter(|v| !v.is_null())
            .or_else(|| d.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let Some(id) = id else { return };
        let Some(tx) = self.art.lock().await.pending.remove(&id) else {
            return;
        };
        if d.get("event").and_then(Value::as_str) == Some("error") {
            let text: String = Value::Object(d.clone())
                .to_string()
                .chars()
                .take(200)
                .collect();
            let _ = tx.send(Err(format!("art mode error: {text}")));
        } else {
            let _ = tx.send(Ok(d));
        }
    }

    async fn art_send(&self, body: Value, timeout: Duration) -> anyhow::Result<Json> {
        self.art_open().await?;
        let req_id = uuid();
        let mut data = obj(body.clone());
        data.insert("id".into(), json!(req_id));
        data.insert("request_id".into(), json!(req_id));
        let msg = json!({ "method": "ms.channel.emit", "params": { "event": "art_app_request", "to": "host", "data": Value::Object(data).to_string() } });
        let (tx, rx) = oneshot::channel();
        {
            let mut art = self.art.lock().await;
            art.pending.insert(req_id.clone(), tx);
            let Some(sink) = art.sink.as_mut() else {
                bail!("art channel closed")
            };
            if sink
                .send(Message::Text(msg.to_string().into()))
                .await
                .is_err()
            {
                art.pending.remove(&req_id);
                bail!("art channel closed");
            }
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(d))) => Ok(d),
            Ok(Ok(Err(e))) => Err(anyhow!(e)),
            Ok(Err(_)) => bail!("art channel closed"),
            Err(_) => {
                self.art.lock().await.pending.remove(&req_id);
                bail!("art mode {} timed out", js_string(body.get("request")))
            }
        }
    }

    async fn art_close(&self) {
        let mut art = self.art.lock().await;
        if let Some(mut s) = art.sink.take() {
            let _ = s.close().await;
        }
        art.generation += 1;
    }

    /// One retry on a fresh socket: the TV drops idle channels without closing them.
    async fn art_request(&self, body: Value, timeout: Duration) -> anyhow::Result<Json> {
        match self
            .art_send(body.clone(), timeout.min(Duration::from_secs(3)))
            .await
        {
            Ok(d) => Ok(d),
            Err(e) => {
                let m = format!("{e:#}");
                if m.starts_with("art mode error") {
                    return Err(e);
                }
                self.art_close().await;
                self.ctx
                    .warn(format!("art channel: {m}; retrying on a new connection"));
                self.art_send(body, timeout).await
            }
        }
    }

    async fn art_status(&self, timeout: Duration) -> anyhow::Result<bool> {
        let r = self
            .art_request(json!({ "request": "get_artmode_status" }), timeout)
            .await?;
        Ok(r.get("value").and_then(Value::as_str) == Some("on"))
    }

    async fn art_set(&self, on: bool) -> anyhow::Result<()> {
        if let Err(e) = self
            .art_request(
                json!({ "request": "set_artmode_status", "value": if on { "on" } else { "off" } }),
                Duration::from_secs(6),
            )
            .await
        {
            // The change often lands even when the reply is lost; believe the TV.
            if self.art_status(Duration::from_secs(4)).await.ok() != Some(on) {
                return Err(e);
            }
        }
        Ok(())
    }

    // -- the remote-key channel ---------------------------------------------

    async fn remote(&self) -> anyhow::Result<()> {
        if self.remote.lock().await.is_some() && *self.remote_open.lock().unwrap() {
            return Ok(());
        }
        let token = self.ctx.secret("token").filter(|t| !t.is_empty());
        if token.is_none() {
            self.ctx
                .warn("pairing: accept \"HomeControl\" on the TV screen");
        }
        let limit = if token.is_some() {
            Duration::from_secs(8)
        } else {
            Duration::from_secs(90)
        };
        let r = tokio::time::timeout(limit, async {
            let (sink, mut rx) = open_channel(
                &self.host,
                "/api/v2/channels/samsung.remote.control",
                token.as_deref(),
            )
            .await
            .map_err(|e| anyhow!("remote channel: {e:#}"))?;
            loop {
                let Some(Ok(m)) = rx.next().await else {
                    bail!("remote channel: closed")
                };
                let Message::Text(t) = m else { continue };
                let Ok(msg) = serde_json::from_str::<Value>(t.as_str()) else {
                    continue;
                };
                match msg.get("event").and_then(Value::as_str) {
                    Some("ms.channel.connect") => {
                        if let Some(tk) = msg.pointer("/data/token").and_then(Value::as_str) {
                            if Some(tk) != token.as_deref() {
                                self.ctx.set_secret("token", tk);
                                self.ctx.info("paired with TV; token saved");
                            }
                        }
                        return Ok((sink, rx));
                    }
                    Some("ms.channel.unauthorized") => {
                        bail!("TV refused the connection (pairing denied or token revoked)")
                    }
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| {
            anyhow!(if token.is_some() {
                "TV did not accept the connection"
            } else {
                "pairing not accepted on the TV within 90 s"
            })
        })??;
        let (sink, mut rx) = r;
        *self.remote.lock().await = Some(sink);
        *self.remote_open.lock().unwrap() = true;
        let me = self.me();
        self.ctx.spawn(async move {
            while let Some(Ok(_)) = rx.next().await {}
            *me.remote_open.lock().unwrap() = false;
            *me.remote.lock().await = None;
        });
        Ok(())
    }

    async fn key(&self, k: &str) -> anyhow::Result<()> {
        self.remote().await?;
        let msg = json!({ "method": "ms.remote.control", "params": { "Cmd": "Click", "DataOfCmd": k, "Option": "false", "TypeOfRemote": "SendRemoteKey" } });
        let mut r = self.remote.lock().await;
        let s = r
            .as_mut()
            .ok_or_else(|| anyhow!("remote channel: closed"))?;
        s.send(Message::Text(msg.to_string().into()))
            .await
            .map_err(|e| anyhow!("remote channel: {e}"))
    }

    async fn remote_close(&self) {
        if let Some(mut s) = self.remote.lock().await.take() {
            let _ = s.close().await;
        }
        *self.remote_open.lock().unwrap() = false;
    }

    // -- power, input -------------------------------------------------------

    async fn ensure_pinned(&self) -> anyhow::Result<()> {
        if self.ipc.token().is_none() || self.ipc.fingerprint().is_some() {
            return Ok(());
        }
        let fp = self.ipc.pin().await?;
        self.ctx.set_secret("ipcontrol_cert", &fp);
        self.ctx.info("IP Control certificate pinned");
        Ok(())
    }

    async fn pair_ip_control(&self) -> anyhow::Result<()> {
        self.ctx.warn("IP Control pairing: accept the authorization prompt on the TV (show an HDMI input, close Samsung Home)");
        let token = self.ipc.pair().await?;
        self.ctx.set_secret("ipcontrol_token", &token);
        if let Some(fp) = self.ipc.fingerprint() {
            self.ctx.set_secret("ipcontrol_cert", &fp);
        }
        self.ctx.info("IP Control paired; token saved");
        Ok(())
    }

    async fn reachable(&self) -> bool {
        let Some(d) = self.web_api().await else {
            return false;
        };
        // Newer models report standby explicitly while the API stays up.
        match d.pointer("/device/PowerState") {
            None => true,
            Some(v) => v.as_str() == Some("on"),
        }
    }

    fn set_power(&self, on: bool) {
        let (first, input) = {
            let mut st = self.st.lock().unwrap();
            if st.power == Some(on) {
                return;
            }
            let first = st.power.is_none();
            st.power = Some(on);
            // Off or showing art, the input is unknown (a Frame leaving art
            // doesn't always come back on the HDMI it was on).
            if !on {
                st.input = None;
            }
            if on {
                st.art_shown = false;
            }
            (first, st.input)
        };
        let mut patch = obj(json!({ "power": on, "input": input }));
        if on {
            patch.insert("art".into(), json!(false));
        }
        self.ctx.update_state(self.binding, patch);
        if !first {
            self.ctx.emit(
                self.binding,
                if on { "POWER_ON" } else { "POWER_OFF" },
                None,
            );
        }
    }

    async fn poll(&self) {
        if self.ipc_ready() {
            let r: anyhow::Result<()> = async {
                self.ensure_pinned().await?;
                let on = self.ipc.get_power().await? && !self.showing_art().await;
                self.set_power(on);
                if !on {
                    return Ok(());
                }
                let (src, m) = tokio::try_join!(self.ipc.get_input(), self.ipc.get_mute())?;
                let next = input_for_source(&src);
                let mut patch = Json::new();
                let mut emit = false;
                {
                    let mut st = self.st.lock().unwrap();
                    if next != st.input {
                        st.input = next;
                        patch.insert("input".into(), next.map(Value::from).unwrap_or(Value::Null));
                        emit = true;
                    }
                    if Some(m) != st.mute {
                        st.mute = Some(m);
                        patch.insert("mute".into(), json!(m));
                    }
                }
                if emit {
                    self.ctx.emit(
                        self.binding,
                        "INPUT_CHANGED",
                        Some(obj(json!({ "input": next, "source": src }))),
                    );
                }
                if !patch.is_empty() {
                    self.ctx.update_state(self.binding, patch);
                }
                Ok(())
            }
            .await;
            match r {
                Ok(()) => return,
                // TV in deep standby closes 1515; fall through to the reachability check.
                Err(e) => self.ctx.debug(format!("IP Control poll failed: {e:#}")),
            }
        }
        let up = self.reachable().await;
        self.set_power(up);
    }

    /// Is the screen on? IP Control knows; else the web API, less art.
    async fn is_on(&self) -> bool {
        if self.ipc_ready() {
            if self.ensure_pinned().await.is_err() {
                return false;
            }
            return match self.ipc.get_power().await {
                Ok(p) => p && !self.showing_art().await,
                Err(_) => false,
            };
        }
        self.reachable().await && !self.showing_art().await
    }

    /// Powered (screen on or showing art), ignoring art mode.
    async fn powered(&self) -> bool {
        if self.ipc_ready() {
            if self.ensure_pinned().await.is_err() {
                return false;
            }
            return self.ipc.get_power().await.unwrap_or(false);
        }
        self.reachable().await
    }

    /// Retry while the TV is still switching modes ("Method not found").
    async fn settle<T, F, Fut>(&self, f: F, ms: u64) -> anyhow::Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<T>>,
    {
        let end = Instant::now() + Duration::from_millis(ms);
        loop {
            match f().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let m = format!("{e:#}").to_lowercase();
                    if Instant::now() > end
                        || !(m.contains("method not found") || m.contains("-32601"))
                    {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(700)).await;
                }
            }
        }
    }

    /// Frame showing art → back to TV mode.
    async fn leave_art(&self) -> anyhow::Result<bool> {
        if !self.showing_art().await {
            return Ok(false);
        }
        self.art_set(false).await?;
        self.ctx.info("art mode off");
        if self.ipc_ready() {
            let src = self.settle(|| self.ipc.get_input(), 10_000).await?;
            let input = input_for_source(&src);
            self.st.lock().unwrap().input = input;
            self.ctx
                .update_state(self.binding, obj(json!({ "input": input })));
        }
        Ok(true)
    }

    async fn wait_for(&self, on: bool, ms: u64) -> bool {
        let end = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < end {
            if self.is_on().await == on {
                return true;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        false
    }

    async fn exit_apps(&self) {
        let exit = {
            let v = self.ctx.prop("Exit Apps Before Input");
            if self.ctx.has_prop("Exit Apps Before Input") {
                v
            } else {
                "Yes".into()
            }
        };
        if !exit.to_lowercase().starts_with('y')
            || self.ctx.secret("token").is_none_or(|t| t.is_empty())
        {
            return;
        }
        match self.key("KEY_EXIT").await {
            Ok(()) => tokio::time::sleep(Duration::from_secs(1)).await,
            Err(e) => self
                .ctx
                .debug(format!("EXIT before input change failed: {e:#}")),
        }
    }

    async fn ipc_on(&self) {
        if !self.ipc_ready() {
            return;
        }
        if self.ensure_pinned().await.is_ok() {
            let _ = self.ipc.set_power(true).await;
        }
    }

    /// A Frame can come out of standby straight into art.
    async fn woke(&self) -> bool {
        if self.powered().await {
            let _ = self.leave_art().await;
            true
        } else {
            false
        }
    }
}

#[async_trait]
impl Driver for Samsung {
    async fn start(self: Arc<Self>) -> anyhow::Result<()> {
        let _ = self.me.set(Arc::downgrade(&self));
        if self.host.is_empty() {
            self.ctx.set_status(
                Status::Error,
                Some("no address (set the Host property)".into()),
            );
            return Ok(());
        }
        self.ctx.set_status(Status::Online, None);
        self.poll().await;
        let every = {
            let n = if self.ctx.has_prop("Poll Interval (ms)") {
                js_number(Some(&Value::from(self.ctx.prop("Poll Interval (ms)"))))
                    .as_f64()
                    .unwrap_or(f64::NAN)
            } else {
                3000.0
            };
            (if n.is_nan() { 3000.0 } else { n }).max(1000.0)
        };
        let me = self.clone();
        self.ctx
            .every(Duration::from_millis(every as u64), move || {
                let me = me.clone();
                async move { me.poll().await }
            });
        Ok(())
    }

    async fn command(&self, _b: u32, command: &str, p: &Json) -> anyhow::Result<()> {
        match command {
            "ON" => {
                if self.is_on().await {
                    self.set_power(true);
                    return Ok(());
                }
                if self.powered().await && self.leave_art().await? {
                    self.set_power(true);
                    return Ok(());
                }
                // Wake first: a TV in deep standby has no network at all.
                let mac = self.ctx.prop("MAC Address");
                if !mac.is_empty() {
                    let bcast = {
                        let b = self.ctx.prop("WOL Broadcast");
                        if b.is_empty() {
                            "255.255.255.255".to_string()
                        } else {
                            b
                        }
                    };
                    if let Err(e) = net::send_wol(&mac, &bcast).await {
                        self.ctx
                            .log(Level::Warn, format!("Wake-on-LAN send failed: {e:#}"));
                    }
                    self.ctx.info(format!("Wake-on-LAN sent to {mac}"));
                }
                self.ipc_on().await; // standby with network on: this alone turns it on
                if self.wait_for(true, 25_000).await || self.woke().await {
                    self.set_power(true);
                    return Ok(());
                }
                self.ipc_on().await; // woke onto standby: ask again
                if self.wait_for(true, 8_000).await || self.woke().await {
                    self.set_power(true);
                    return Ok(());
                }
                bail!(if mac.is_empty() {
                    "TV is off and no MAC Address is set for Wake-on-LAN"
                } else {
                    "TV did not wake: check it has power and that Settings → General → Network → Expert Settings → Power On with Mobile is on"
                })
            }
            "OFF" => {
                if self.art_enabled().await {
                    if !self.powered().await {
                        self.set_power(false); // already in standby
                        return Ok(());
                    }
                    match self.art_set(true).await {
                        Ok(()) => {
                            self.ctx.set_secret("art_ok", "1");
                            self.ctx.info("art mode on");
                            self.set_power(false);
                            return Ok(());
                        }
                        Err(e) => self
                            .ctx
                            .warn(format!("art mode failed ({e:#}); powering off instead")),
                    }
                }
                if self.ipc_ready() {
                    self.ensure_pinned().await?;
                    self.ipc.set_power(false).await?;
                    self.set_power(false);
                    return Ok(());
                }
                if !self.reachable().await {
                    self.set_power(false);
                    return Ok(());
                }
                self.key("KEY_POWER").await?;
                self.remote_close().await;
                Ok(())
            }
            "SET_INPUT" => {
                let n = js_number(p.get("INPUT")).as_f64().unwrap_or(f64::NAN);
                let raw = js_string(p.get("INPUT"));
                let source = source_for_input(n);
                let ipc_off = self.ctx.prop("IP Control Port") == "off";
                if let (Some(source), true) = (&source, self.ipc_ready() || !ipc_off) {
                    if !self.ipc_ready() {
                        self.pair_ip_control().await?;
                    }
                    self.ensure_pinned().await?;
                    self.exit_apps().await;
                    self.settle(|| self.ipc.set_input(source), 8_000).await?;
                    // Confirm from the TV rather than assuming.
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    let now = self.ipc.get_input().await?;
                    if now.to_uppercase() != source.to_uppercase() {
                        bail!("TV reports {now} after selecting {source}");
                    }
                    let input = n as i64;
                    self.st.lock().unwrap().input = Some(input);
                    self.ctx
                        .update_state(self.binding, obj(json!({ "input": input })));
                    self.ctx.emit(
                        self.binding,
                        "INPUT_CHANGED",
                        Some(obj(json!({ "input": input, "source": source }))),
                    );
                    return Ok(());
                }
                let k = key_for_input(n)
                    .ok_or_else(|| anyhow!("input {raw} has no remote key mapping"))?;
                self.key(&k).await?;
                let input = n as i64;
                self.st.lock().unwrap().input = Some(input);
                self.ctx
                    .update_state(self.binding, obj(json!({ "input": input })));
                self.ctx.emit(
                    self.binding,
                    "INPUT_CHANGED",
                    Some(obj(json!({ "input": input }))),
                );
                Ok(())
            }
            "MUTE_ON" | "MUTE_OFF" => {
                let m = command == "MUTE_ON";
                if self.ipc_ready() {
                    self.ensure_pinned().await?;
                    self.ipc.set_mute(m).await?;
                    self.st.lock().unwrap().mute = Some(m);
                    self.ctx
                        .update_state(self.binding, obj(json!({ "mute": m })));
                    return Ok(());
                }
                // The remote-key channel only has a mute toggle.
                self.key("KEY_MUTE").await
            }
            other => Err(anyhow!("{other} is not supported by this TV's local API")),
        }
    }

    async fn stop(&self) {
        self.remote_close().await;
        self.art_close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_keys_and_sources() {
        assert_eq!(key_for_input(1004.0).as_deref(), Some("KEY_HDMI4"));
        assert_eq!(key_for_input(1101.0).as_deref(), Some("KEY_TV"));
        assert_eq!(key_for_input(1102.0), None);
        assert_eq!(source_for_input(1001.0).as_deref(), Some("HDMI1"));
        assert_eq!(source_for_input(1101.0).as_deref(), Some("dtv"));
        assert_eq!(source_for_input(3001.0), None);
        assert_eq!(input_for_source("HDMI3"), Some(1003));
        assert_eq!(input_for_source("dtv"), Some(1101));
        assert_eq!(input_for_source("USB"), None);
        assert_eq!(APP_NAME, "SG9tZUNvbnRyb2w=");
        let u = uuid();
        assert_eq!((u.len(), &u[14..15]), (36, "4"));
    }
}
