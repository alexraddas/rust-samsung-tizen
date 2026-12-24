# rust-samsung-tizen

Samsung Tizen TVs: IP Control over TLS (incl. DHE-1024 for 2018 sets), wss remote keys, Frame art mode.

A [HomeControl](https://github.com/alexraddas) device driver in Rust, published so it can be reused as a starting point in other projects. It implements the `Driver` trait from [rust-driver-sdk](https://github.com/alexraddas/rust-driver-sdk) and has no dependency on the rest of HomeControl.

## What it does

Samsung Tizen TVs (2016+): src/drivers/samsung-tizen.ts, with
samsung/ipcontrol.ts and the art-mode part of samsung/art.ts. Same
behaviour, same messages.

  IP Control  JSON-RPC over TLS on 1515/1516 (discrete power, input, mute
              with feedback); certificate pinned, lowercase SHA-256 hex
              (the TypeScript client's format, so saved pins carry over).
  remote      wss://tv:8002/api/v2/channels/samsung.remote.control (keys)
  art         wss://tv:8002/api/v2/channels/com.samsung.art-app (Frames:
              art-mode status and on/off; the gallery's uploads stay in
              the main process, src/core/art/service.ts)
  web API     http://tv:8001/api/v2/ (reachable, PowerState, FrameTVSupport)

## Notes

IP Control (TLS, pinned; DHE-1024 for 2018 TVs, see `src/dhe.rs`), wss remote keys with token, Frame art channel

## Interface

- Driver id: `samsung-tizen` (device: one instance per device, commands are addressed by binding id)
- Settings read (`ctx.prop`): `Art Mode`, `Exit Apps Before Input`, `Host`, `IP Control Port`, `MAC Address`, `On Power Off`, `Poll Interval (ms)`, `WOL Broadcast`
- Secrets kept (`ctx.secret`): `art_ok`, `ipcontrol_cert`, `ipcontrol_token`, `token`
- Commands handled: `MUTE_ON`, `OFF`, `SET_INPUT`

## Using it in your own program

```toml
[dependencies]
rust-samsung-tizen = { git = "https://github.com/alexraddas/rust-samsung-tizen" }
hc-driver-sdk = { git = "https://github.com/alexraddas/rust-driver-sdk", tag = "v0.1.0" }
tokio = { version = "1", features = ["full"] }
```

```rust
use hc_driver_sdk::{Driver, ctx::Ctx};
use hc_driver_sdk::protocol::{DeviceConfig, ProxyBinding};
use std::{collections::HashMap, sync::Arc};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Everything the driver reports arrives here as one JSON line each:
    // {"id":1,"m":{"t":"state","proxyId":..,"patch":{..}}}, events, status, logs.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let settings: HashMap<String, String> = HashMap::from([("Art Mode".into(), "...".into())]);
    // One device: its settings and the proxies (controls) it reports on.
    let proxies = vec![ProxyBinding { proxy_id: 10, kind: "proxy_type".into(), binding_id: 1, name: "Main".into() }];
    let device = DeviceConfig { device_id: 1, name: "My samsung-tizen".into(), address: None, properties: settings, proxies };
    let ctx = Ctx::new(1, tx, device, HashMap::new());
    let driver: Arc<dyn Driver> = Arc::new(samsung::Samsung::new(ctx.clone()));
    driver.clone().start().await?;
    tokio::spawn(async move { while let Some(line) = rx.recv().await { println!("{line}"); } });
    // driver.command(target, "SOME_COMMAND", &params).await?;
    tokio::signal::ctrl_c().await?;
    driver.stop().await;
    Ok(())
}
```

See the [rust-driver-sdk README](https://github.com/alexraddas/rust-driver-sdk#readme) for the message format and the `Ctx` API.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
