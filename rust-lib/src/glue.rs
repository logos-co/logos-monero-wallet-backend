//! Logos module glue for `monero_wallet_backend` (rust-first authoring).
//!
//! `concurrency: "multi"`: every method takes `&self`; state lives behind a `Mutex`. A reactor
//! thread drives the engine's tickets, polls sync/balances into events, and expires stale
//! send previews — so the UIs poll for startup state and subscribe only for steady-state
//! updates. Structured values cross as JSON strings: `{ ok, ... }` / `{ ok: false, error }`.
//!
//! The UI never sees a core receipt: this module tracks `(jobId, receipt)` and hands the UI
//! its own job id, so a job id that crosses the event plane authorises nothing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use logos_rust_sdk::LogosError;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::gate;
use crate::model::{can_change_network, effective_network, forget_refusal, format_xmr, is_network, normalize_history, parse_xmr, Registry, SendState, Sends, WalletMeta, NETWORKS};

pub trait MoneroWalletBackendModule: Send + Sync + 'static {
    /// Name who holds the two roles: `{ approvers?, custodians? }` → `{ ok, approvers, custodians }`.
    /// TOTAL — a role the document does not name is held by nobody — and in force at once, on a
    /// module serving the defaults (`monero_wallet_ui_backend`, the wallet app's backend, holds both
    /// roles: Monero's password is a once-per-session unlock, so the surface that spends is the
    /// surface that unlocks) since it loaded. A malformed document is refused and the roles in force stay.
    ///
    /// UNGATED, deliberately and for now — the same standing gap keystore_module documents: any
    /// caller can name itself custodian. Protecting it is deferred, not refuted.
    fn configure(&self, config_json: String) -> String;
    /// `{ ok, kind, identity, approvers, custodians }` — who this call authenticated as, and who
    /// holds the roles. A headless relay uses it to say exactly which `configure` would admit it.
    fn caller_identity(&self) -> String;

    /// `{ ok, networks: [...], active }`.
    fn list_networks(&self) -> String;
    /// CUSTODIAN. Refused while a wallet is open or a send is in flight.
    fn set_active_network(&self, network: String) -> String;

    /// `{ ok, wallets: [{ name, network, label, viewOnly, restoreHeight, address }] }` — the
    /// registry merged with what the engine finds on disk; unverified files have network="".
    fn list_wallets(&self) -> String;
    /// CUSTODIAN. Open on the selected network; a verified wallet on another network is refused.
    /// `{ ok, jobId }`; poll job_status. The core verifies the encrypted wallet before connecting.
    fn open_wallet(&self, name: String, password: String) -> String;
    /// CUSTODIAN. `{ ok, jobId }`. The wallet is registered on the active network.
    fn create_wallet(&self, name: String, password: String, label: String) -> String;
    /// `params_json`: `{ name, password, seed, restoreHeight, seedOffset?, label? }` → `{ ok, jobId }`.
    fn restore_from_seed(&self, params_json: String) -> String;
    /// `params_json`: `{ name, password, address, viewKey, spendKey?, restoreHeight, label? }` → `{ ok, jobId }`.
    fn restore_from_keys(&self, params_json: String) -> String;
    /// `{ ok, jobId }`.
    fn close_wallet(&self) -> String;
    /// CUSTODIAN. Remove a wallet for good: the engine deletes its files, then its registry entry
    /// goes (the list is rebuilt from the files, so dropping the entry alone would bring it back).
    /// Refused while that wallet is open, opening or closing. `{ ok, jobId }`, job kind `forget`,
    /// already settled when this returns: job_status says done (`result: { name, removed }`) or
    /// failed with the engine's reason. The money stays on the chain; only the recovery phrase
    /// (or the keys) reaches it again, so the surface warns first.
    fn forget_wallet(&self, name: String) -> String;
    fn change_password(&self, old_password: String, new_password: String) -> String;
    /// Pass-through to the engine, which re-checks the password. Never cached here.
    fn reveal_seed(&self, password: String) -> String;
    fn reveal_view_key(&self, password: String) -> String;
    /// `{ ok, state: queued|running|done|failed, result?, error? }` for a backend job id.
    fn job_status(&self, job_id: String) -> String;

    /// The engine's status plus `syncPercent` and the registry's meta for the open wallet.
    fn wallet_status(&self) -> String;
    /// `{ ok, balance, unlocked, balanceXmr, unlockedXmr }` — atomic units as decimal strings.
    /// A read the engine could not serve answers `{ ok: false, busy: true }` while it is building
    /// or committing: unread, not zero, and not a failure a poller should report.
    fn balances(&self, account_index: i64) -> String;
    /// `{ ok, address, subaddresses: [{ index, address, label }] }`.
    fn receive_info(&self, account_index: i64) -> String;
    fn create_subaddress(&self, account_index: i64, label: String) -> String;
    /// Rename a subaddress, or clear the label with an empty string. `{ ok, index, label }`.
    fn set_subaddress_label(&self, account_index: i64, address_index: i64, label: String) -> String;
    /// `{ ok, rows: [...] }`, newest first, amounts as decimal strings + XMR strings.
    fn history(&self) -> String;
    fn address_valid(&self, address: String) -> bool;
    /// The node module's health for the active network.
    fn node_health(&self) -> String;
    /// The active network's node config, with the RPC password REDACTED to `hasPassword`.
    /// A wallet surface needs to know a password is set, never what it is.
    fn node_config(&self) -> String;
    /// Whether monerod_module can serve the active network: `{ ok, available, rpcUrl?, status?, error? }`.
    fn local_node(&self) -> String;
    /// CUSTODIAN. Point the active network at a different daemon.
    /// `{ url, onionUrl?, username?, password?, proxy?, trusted?, mode? }` — omitting `password`
    /// KEEPS the stored one; send `""` to clear it. `mode` is `remote` unless it says `local`.
    /// `proxy` is which Tor: empty for the one that comes with Logos, else `socks5h://host:port`.
    /// Refused while a wallet is open, because wallet2 binds its daemon at init.
    fn set_node_config(&self, config_json: String) -> String;
    /// The active network's "Use Tor for", from the node module: `{ ok, network, torUse:
    /// all|identifying|none, torUseChosen, existing }`.
    fn tor_use(&self) -> String;
    /// CUSTODIAN. Store the user's choice for the active network; refused while a wallet is open.
    fn set_tor_use(&self, mode: String) -> String;
    /// CUSTODIAN. With your own node, where the active network's payments go: `servers` (a public
    /// node over Tor) or `node`. `{ ok, network, localSends, localSendsChosen,
    /// localSendsRecommended, sendNode? }`; refused while a wallet is open.
    fn set_local_sends(&self, via: String) -> String;

    /// Build a transaction for review. `send_json`: `{ address, amountXmr | amount, priority?, accountIndex? }`.
    /// `{ ok, requestId }`; poll send_status for the preview. At most one send in flight. The
    /// caller is recorded as the send's `requester`.
    /// `{ ok: false, code: "waiting_for_tor" }` while the wallet has not moved to Tor yet.
    fn prepare_send(&self, send_json: String) -> String;
    /// `{ ok, requestId, requester, state: preparing|previewed|committing|sent|failed|cancelled|unknown, preview?, txids?, error? }`.
    /// `requester` is the module that called prepare_send, as the gate authenticated it.
    fn send_status(&self, request_id: String) -> String;
    /// `{ ok, sends: [{ requestId, requester, state }] }` — every request not yet acked away; what a headless
    /// approver polls to find previews awaiting a decision.
    fn list_sends(&self) -> String;
    /// APPROVER. Broadcast a previewed transaction. This governs BROADCAST — the engine already
    /// signed when it built the preview.
    fn confirm_send(&self, request_id: String) -> String;
    /// The send's requester, or an approver. Anyone else is refused as not authorized.
    fn cancel_send(&self, request_id: String) -> String;

    fn format_xmr(&self, atomic: String) -> String;
    fn parse_xmr(&self, xmr: String) -> String;

    fn on_context_ready(&self, _ctx: &RustModuleContext) {}
}

pub trait MoneroWalletBackendModuleEvents {
    /// The engine's state moved; payload is wallet_status()'s shape.
    fn wallet_state_changed(&self, payload: String);
    /// `{ walletHeight, daemonHeight, percent, synchronized }`, on every change.
    fn sync_progress(&self, payload: String);
    /// `{ balance, unlocked }` for account 0, on every change.
    fn balance_changed(&self, payload: String);
    fn send_status_changed(&self, request_id: String, state: String);
    fn job_finished(&self, job_id: String, state: String);
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

struct TrackedJob {
    kind: String,
    core: (String, String),
    state: String,
    result: Value,
    error: String,
    wallet: String,
    meta: Option<WalletMeta>,
    /// Consecutive ticks the engine could not be reached. A crashed module never answers, and
    /// polling it forever is what left a send sitting on "committing" with no explanation.
    misses: u32,
}

struct Inner {
    registry: Registry,
    settings_path: Option<std::path::PathBuf>,
    active: String,
    jobs: HashMap<String, TrackedJob>,
    next_job: u64,
    sends: Sends,
    last_state: String,
    last_sync: Value,
    last_balance: (String, String),
    node_ready: bool,
}

struct MoneroWalletBackendModuleImpl {
    inner: Arc<Mutex<Inner>>,
    reactor: Mutex<Option<std::thread::JoinHandle<()>>>,
    roles: Mutex<gate::Roles>,
}

impl Default for MoneroWalletBackendModuleImpl {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                registry: Registry::new(None), settings_path: None, active: "stagenet".into(),
                jobs: HashMap::new(), next_job: 1, sends: Sends::default(),
                last_state: String::new(), last_sync: Value::Null, last_balance: (String::new(), String::new()),
                node_ready: false,
            })),
            reactor: Mutex::new(None),
            roles: Mutex::new(gate::Roles::default()),
        }
    }
}

fn ok(v: Value) -> String { let mut m = v; m["ok"] = json!(true); m.to_string() }
/// The one opaque refusal. Kept verbatim so a headless relay can recognise and translate it.
fn not_authorized() -> String { json!({ "ok": false, "error": "not authorized" }).to_string() }

fn caller() -> gate::Caller {
    match logos_rust_sdk::current_caller() {
        logos_rust_sdk::LogosCaller::Unknown => gate::Caller::Unknown,
        logos_rust_sdk::LogosCaller::HostAnchor => gate::Caller::HostAnchor,
        logos_rust_sdk::LogosCaller::Module { name, .. } => gate::Caller::Module(name),
        logos_rust_sdk::LogosCaller::Derived { parent, leaf } => gate::Caller::Derived { parent, leaf },
        logos_rust_sdk::LogosCaller::Operator { name } => gate::Caller::Operator(name),
    }
}
fn err(e: impl std::fmt::Display) -> String { json!({ "ok": false, "error": e.to_string() }).to_string() }

fn core_json(r: Result<Value, LogosError>) -> Result<Value, String> {
    r.map_err(|e| format!("wallet core: {e:?}"))
}

/// The generated client types LIDL maps; the rest of this file reads them as JSON.
fn obj(m: BTreeMap<String, Value>) -> Value { Value::Object(m.into_iter().collect()) }
fn map_of(v: Value) -> BTreeMap<String, Value> {
    match v { Value::Object(m) => m.into_iter().collect(), _ => BTreeMap::new() }
}

/// The engine's `result`-typed replies come back as the StdLogosResult envelope; unwrap one.
fn unwrap_result(v: Value) -> Result<Value, String> {
    if let Some(s) = v.get("success").and_then(Value::as_bool) {
        if s { return Ok(v.get("value").cloned().unwrap_or(Value::Null)); }
        return Err(v.get("error").and_then(Value::as_str).unwrap_or("engine error").to_string());
    }
    if let Some(o) = v.get("ok").and_then(Value::as_bool) {
        if o { return Ok(v.get("result").cloned().unwrap_or(v.clone())); }
        return Err(v.get("error").and_then(Value::as_str).unwrap_or("engine error").to_string());
    }
    Ok(v)
}

impl MoneroWalletBackendModuleImpl {
    /// A wallet is open or opening. The node module locks its settings too, once the engine
    /// reports the open; this also covers an engine that does not report it.
    fn wallet_in_use(&self) -> bool {
        let state = modules().monero_wallet_core_module.status().ok()
            .and_then(|s| s.get("state").and_then(|v| v.as_str().map(str::to_string)))
            .unwrap_or_default();
        state != "no_wallet" && !state.is_empty() && state != "failed"
    }

    fn may_custody(&self, method: &str) -> bool {
        gate::custodian_admits(method, &self.roles.lock().unwrap().custodians, &caller())
    }
    fn may_approve(&self, method: &str) -> bool {
        gate::approver_admits(method, &self.roles.lock().unwrap().approvers, &caller())
    }
    fn may_end_session(&self, method: &str) -> bool {
        gate::session_admits(method, &self.roles.lock().unwrap(), &caller())
    }
    fn may_request(&self) -> bool { gate::requester_admits(&caller()) }

    fn start_core_job(&self, kind: &str, params: Value, wallet: &str, meta: Option<WalletMeta>) -> String {
        let core = modules().monero_wallet_core_module;
        let v = match core_json(core.start_job(kind, &map_of(params))).and_then(unwrap_result) {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let (Some(id), Some(receipt)) = (v.get("jobId").and_then(Value::as_str), v.get("receipt").and_then(Value::as_str)) else {
            return err("engine returned no job id");
        };
        let mut g = self.inner.lock().unwrap();
        let jid = format!("b{}", g.next_job); g.next_job += 1;
        g.jobs.insert(jid.clone(), TrackedJob {
            kind: kind.into(), core: (id.into(), receipt.into()), state: "queued".into(),
            result: Value::Null, error: String::new(), wallet: wallet.into(), meta,
            misses: 0,
        });
        ok(json!({ "jobId": jid }))
    }

    fn current_network(&self) -> String {
        let st = modules().monero_wallet_core_module.status().map(obj).unwrap_or(Value::Null);
        let g = self.inner.lock().unwrap();
        effective_network(&st, &g.active).into()
    }

    fn persist_settings(g: &Inner) {
        if let Some(p) = g.settings_path.as_ref() {
            let tmp = p.with_extension("json.tmp");
            if std::fs::write(&tmp, json!({ "activeNetwork": g.active }).to_string()).is_ok() {
                let _ = std::fs::rename(&tmp, p).map_err(|e| eprintln!("monero_wallet_backend: settings persist failed: {e}"));
            }
        }
    }

    /// Ask-then-initialize the node module: only an `unconfigured` registry licenses a write, so a
    /// device another app already configured keeps its endpoints. Runs from the reactor rather than
    /// `on_context_ready` — a call made there arrives before the token handshake has settled and is
    /// rejected ("auth token not recognized", measured in the standalone host) — and repeats until
    /// the node module answers, so one refused call cannot leave the registry empty for the session.
    fn ensure_node_initialised(inner: &Arc<Mutex<Inner>>) {
        if inner.lock().unwrap().node_ready { return; }
        let node = modules().monero_node_module;
        let Ok(raw) = node.config_status() else { return };
        let st: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        match st.get("state").and_then(Value::as_str) {
            Some("unconfigured") => {
                if node.init_defaults().is_ok() { inner.lock().unwrap().node_ready = true; }
            }
            Some("configured") => inner.lock().unwrap().node_ready = true,
            _ => {}
        }
    }

    /// One reactor turn: advance tracked jobs, then sync/balance, then send expiry.
    /// The engine did not answer. After a few consecutive misses it is not coming back on its
    /// own, so settle the job rather than leaving the surface on a spinner forever.
    fn note_engine_miss(inner: &Arc<Mutex<Inner>>, jid: &str) {
        const GIVE_UP_AFTER: u32 = 5;   // ~5 s of reactor ticks
        let mut g = inner.lock().unwrap();
        let Some(job) = g.jobs.get_mut(jid) else { return };
        job.misses += 1;
        if job.misses < GIVE_UP_AFTER { return; }
        let kind = job.kind.clone();
        let rid = job.wallet.clone();
        job.state = "failed".into();
        job.error = "the wallet engine stopped responding".into();
        if kind == "commit_transaction" {
            // The one case where "failed" would be a lie: the engine may have relayed the
            // transaction before it died. Say what is actually known.
            let msg = "the wallet engine stopped while broadcasting. The transaction may or may \
                       not have reached the network — reopen the wallet and check Activity \
                       before sending again";
            job.error = msg.into();
            if let Some(s) = g.sends.get_mut(&rid) {
                s.state = SendState::Unknown(msg.into());
            }
            drop(g);
            emit_send_status_changed(&rid, "unknown");
            emit_job_finished(jid, "failed");
            return;
        }
        if kind == "create_transaction" {
            if let Some(s) = g.sends.get_mut(&rid) {
                s.state = SendState::Failed("the wallet engine stopped while building".into());
            }
            drop(g);
            emit_send_status_changed(&rid, "failed");
            emit_job_finished(jid, "failed");
            return;
        }
        drop(g);
        emit_job_finished(jid, "failed");
    }

    fn reactor_tick(inner: &Arc<Mutex<Inner>>, slow: bool) {
        Self::ensure_node_initialised(inner);
        let core = modules().monero_wallet_core_module;

        // 1) Tracked jobs.
        let pending: Vec<(String, (String, String))> = {
            let g = inner.lock().unwrap();
            g.jobs.iter().filter(|(_, j)| j.state == "queued" || j.state == "running")
                .map(|(id, j)| (id.clone(), j.core.clone())).collect()
        };
        for (jid, (cid, receipt)) in pending {
            // Distinguish "the engine has not finished" from "the engine is not there".
            let reply = core.job_status(&cid, &receipt);
            let reachable = reply.is_ok();
            let st = reply.map(obj).unwrap_or(Value::Null);
            if !reachable {
                Self::note_engine_miss(inner, &jid);
                continue;
            }
            {
                let mut g = inner.lock().unwrap();
                if let Some(j) = g.jobs.get_mut(&jid) { j.misses = 0; }
            }
            let state = st.get("state").and_then(Value::as_str).unwrap_or("").to_string();
            if state == "done" || state == "failed" {
                // Distinguish "the engine says it failed" from "the engine says done and we
                // could not read the result". For a commit those mean opposite things.
                let mut result_unreadable = false;
                let outcome = if state == "done" {
                    let r = core_json(core.job_result(&cid, &receipt)).and_then(unwrap_result);
                    if r.is_err() { result_unreadable = true; }
                    r
                } else {
                    Err(st.get("error").and_then(Value::as_str).unwrap_or("job failed").to_string())
                };
                let _ = core.ack_job(&cid, &receipt);
                let mut g = inner.lock().unwrap();
                let (kind, wallet, meta) = match g.jobs.get(&jid) {
                    Some(j) => (j.kind.clone(), j.wallet.clone(), j.meta.clone()),
                    None => continue,
                };
                let final_state;
                match outcome {
                    Ok(res) => {
                        final_state = "done";
                        // A wallet that opened is registered/refreshed with what the engine learned.
                        if kind == "open_wallet" || kind == "create_wallet" || kind == "restore_from_seed" || kind == "restore_from_keys" {
                            let mut m = meta.or_else(|| g.registry.get(&wallet).cloned()).unwrap_or_default();
                            if let Some(n) = res.get("network").and_then(Value::as_str) { m.network = n.into(); }
                            else if m.network.is_empty() { m.network = g.active.clone(); }
                            if let Some(a) = res.get("address").and_then(Value::as_str) { m.address = a.into(); }
                            if let Some(v) = res.get("watchOnly").and_then(Value::as_bool) { m.view_only = v; }
                            let _ = g.registry.upsert(&wallet, m).map_err(|e| eprintln!("monero_wallet_backend: registry persist failed: {e}"));
                        }
                        // Send jobs advance the send state machine.
                        if kind == "create_transaction" || kind == "commit_transaction" {
                            let rid = wallet.clone();   // the send request id rides in `wallet`
                            let mut changed = None;
                            if let Some(s) = g.sends.get_mut(&rid) {
                                if kind == "create_transaction" {
                                    s.tx_handle = res.get("txHandle").and_then(Value::as_str).map(String::from);
                                    let amount = res.get("amount").and_then(Value::as_str).unwrap_or("0").to_string();
                                    let fee = res.get("fee").and_then(Value::as_str).unwrap_or("0").to_string();
                                    let total = amount.parse::<u64>().unwrap_or(0).saturating_add(fee.parse::<u64>().unwrap_or(0)).to_string();
                                    s.preview = Some(json!({
                                        "destination": res.get("destination").cloned().unwrap_or(json!("")),
                                        "amount": amount, "amountXmr": format_xmr(&amount).unwrap_or_default(),
                                        "fee": fee, "feeXmr": format_xmr(&fee).unwrap_or_default(),
                                        "total": total, "totalXmr": format_xmr(&total).unwrap_or_default(),
                                        "txCount": res.get("txCount").cloned().unwrap_or(json!(1)),
                                        "txids": res.get("txids").cloned().unwrap_or(json!("")),
                                    }));
                                    // Only advance a send that is still waiting for this build.
                                    // A user who cancelled while it was preparing must not have
                                    // it silently reappear as spendable.
                                    if s.state == SendState::Preparing {
                                        s.state = SendState::Previewed;
                                        s.prepared_at = Some(Instant::now());
                                    }
                                } else {
                                    s.txids = res.get("txids").and_then(Value::as_str).map(String::from);
                                    s.state = SendState::Sent;
                                }
                                changed = Some((rid.clone(), s.state.name().to_string()));
                            }
                            if let Some((r, st)) = changed { emit_send_status_changed(&r, &st); }
                        }
                        if let Some(j) = g.jobs.get_mut(&jid) { j.state = "done".into(); j.result = res; }
                    }
                    Err(e) => {
                        final_state = "failed";
                        if kind == "create_transaction" || kind == "commit_transaction" {
                            let rid = wallet.clone();
                            // The engine reported DONE and only the result fetch failed: for a
                            // commit that means it relayed and we cannot read the txid. Calling
                            // that "failed" would tell the user nothing was sent.
                            let unknown = kind == "commit_transaction" && result_unreadable;
                            let st = if unknown {
                                SendState::Unknown("the engine broadcast this but its result could not be read \
                                                    — check Activity before sending again".into())
                            } else {
                                SendState::Failed(e.clone())
                            };
                            let name = st.name().to_string();
                            if let Some(s) = g.sends.get_mut(&rid) { s.state = st; }
                            emit_send_status_changed(&rid, &name);
                        }
                        if let Some(j) = g.jobs.get_mut(&jid) { j.state = "failed".into(); j.error = e; }
                    }
                }
                drop(g);
                emit_job_finished(&jid, final_state);
            } else if !state.is_empty() {
                let mut g = inner.lock().unwrap();
                if let Some(j) = g.jobs.get_mut(&jid) { j.state = state; }
            }
        }

        // 2) Sync + balance, on the slow tick.
        if slow {
            if let Ok(st) = core.status().map(obj) {
                let state = st.get("state").and_then(Value::as_str).unwrap_or("").to_string();
                let wh = st.get("walletHeight").and_then(Value::as_u64).unwrap_or(0);
                let dh = st.get("daemonHeight").and_then(Value::as_u64).unwrap_or(0);
                let synced = st.get("synchronized").and_then(Value::as_bool).unwrap_or(false);
                let percent = if dh == 0 { 0 } else { ((wh.min(dh) as u128 * 100) / dh as u128) as u64 };
                let sync = json!({ "walletHeight": wh, "daemonHeight": dh, "percent": percent, "synchronized": synced });
                let (state_changed, sync_changed) = {
                    let mut g = inner.lock().unwrap();
                    let sc = g.last_state != state; if sc { g.last_state = state.clone(); }
                    let yc = g.last_sync != sync; if yc { g.last_sync = sync.clone(); }
                    (sc, yc)
                };
                if state_changed { emit_wallet_state_changed(&st.to_string()); }
                if sync_changed { emit_sync_progress(&sync.to_string()); }
                if state == "ready" || state == "syncing" {
                    let b = core.balance(0).unwrap_or_else(|_| "0".into());
                    let u = core.unlocked_balance(0).unwrap_or_else(|_| "0".into());
                    let changed = { let mut g = inner.lock().unwrap(); let c = g.last_balance != (b.clone(), u.clone()); if c { g.last_balance = (b.clone(), u.clone()); } c };
                    if changed { emit_balance_changed(&json!({ "balance": b, "unlocked": u }).to_string()); }
                }
            }
            let expired = { let mut g = inner.lock().unwrap(); g.sends.expire(Instant::now()) };
            for r in expired { emit_send_status_changed(&r, "failed"); }
        }
    }
}

impl MoneroWalletBackendModule for MoneroWalletBackendModuleImpl {
    fn on_context_ready(&self, ctx: &RustModuleContext) {
        let base = std::path::Path::new(&ctx.instance_persistence_path);
        {
            let mut g = self.inner.lock().unwrap();
            g.registry = Registry::new(Some(base.join("wallets.json")));
            let sp = base.join("settings.json");
            if let Ok(s) = std::fs::read_to_string(&sp) {
                if let Ok(v) = serde_json::from_str::<Value>(&s) {
                    if let Some(n) = v.get("activeNetwork").and_then(Value::as_str) { if is_network(n) { g.active = n.into(); } }
                }
            }
            g.settings_path = Some(sp);
        }
        // Roles from `roles.json`, three-state like the keystore: absent → defaults; readable →
        // use it; present-but-unreadable → both roles emptied, so a torn file refuses rather
        // than reverting to defaults that admit the GUI.
        let rp = base.join("roles.json");
        if rp.exists() {
            let mut r = self.roles.lock().unwrap();
            match std::fs::read_to_string(&rp).map_err(|e| e.to_string()).and_then(|t| r.read_saved(&t)) {
                Ok(true) => eprintln!("monero_wallet_backend: {}", gate::Roles::former_app_note(&rp.display().to_string())),
                Ok(false) => {}
                Err(e) => { eprintln!("monero_wallet_backend: roles.json unreadable ({e}); both roles emptied"); let _ = r.configure("{}"); }
            }
        }
        let inner = Arc::clone(&self.inner);
        let handle = std::thread::spawn(move || {
            let mut n: u64 = 0;
            loop {
                std::thread::sleep(Duration::from_millis(1000));
                n += 1;
                Self::reactor_tick(&inner, n % 3 == 0);
            }
        });
        *self.reactor.lock().unwrap() = Some(handle);
    }

    fn configure(&self, config_json: String) -> String {
        let mut r = self.roles.lock().unwrap();
        match r.configure(&config_json) {
            Ok(()) => json!({ "ok": true, "approvers": r.approvers, "custodians": r.custodians }).to_string(),
            Err(e) => err(e),
        }
    }

    fn caller_identity(&self) -> String {
        let (kind, name) = match caller() {
            gate::Caller::Unknown => ("unknown", String::new()),
            gate::Caller::HostAnchor => ("host", String::new()),
            gate::Caller::Module(n) => ("module", n),
            gate::Caller::Derived { parent, leaf } => ("derived", format!("{parent}.{leaf}")),
            gate::Caller::Operator(n) => ("operator", n),
        };
        let r = self.roles.lock().unwrap();
        json!({ "ok": true, "kind": kind, "identity": name, "approvers": r.approvers, "custodians": r.custodians }).to_string()
    }

    fn list_sends(&self) -> String {
        let g = self.inner.lock().unwrap();
        ok(json!({ "sends": g.sends.all_json() }))
    }

    fn list_networks(&self) -> String {
        let g = self.inner.lock().unwrap();
        ok(json!({ "networks": NETWORKS, "active": g.active }))
    }

    fn set_active_network(&self, network: String) -> String {
        if !self.may_custody("set_active_network") { return not_authorized(); }
        if !is_network(&network) { return err(format!("unknown network: {network}")); }
        let st = modules().monero_wallet_core_module.status().map(obj).unwrap_or(Value::Null);
        if !can_change_network(&st) {
            return err("close the open wallet before switching networks");
        }
        let mut g = self.inner.lock().unwrap();
        if g.jobs.values().any(|j| matches!(j.kind.as_str(), "open_wallet" | "create_wallet" | "restore_from_seed" | "restore_from_keys" | "close_wallet")
            && matches!(j.state.as_str(), "queued" | "running")) { return err("a wallet operation is in flight"); }
        if !g.sends.open_requests().is_empty() { return err("a send is in flight"); }
        g.active = network;
        Self::persist_settings(&g);
        ok(json!({ "active": g.active }))
    }

    fn list_wallets(&self) -> String {
        let on_disk = modules().monero_wallet_core_module.list_wallets().map(Value::Array).unwrap_or(json!([]));
        let mut g = self.inner.lock().unwrap();
        // Discover files without guessing their network from the picker.
        if let Some(arr) = on_disk.as_array() {
            for n in arr.iter().filter_map(Value::as_str) {
                let _ = g.registry.discover_wallet(n);
            }
        }
        ok(json!({ "wallets": g.registry.list_json() }))
    }

    fn open_wallet(&self, name: String, password: String) -> String {
        if !self.may_custody("open_wallet") { return not_authorized(); }
        let network = {
            let g = self.inner.lock().unwrap();
            match g.registry.network_for_open(&name, &g.active) {
                Ok(network) => network,
                Err(e) => return err(e),
            }
        };
        self.start_core_job("open_wallet", json!({ "name": name, "password": password, "network": network }), &name, None)
    }

    fn create_wallet(&self, name: String, password: String, label: String) -> String {
        if !self.may_custody("create_wallet") { return not_authorized(); }
        let network = self.inner.lock().unwrap().active.clone();
        let meta = WalletMeta { network: network.clone(), label, ..Default::default() };
        self.start_core_job("create_wallet", json!({ "name": name, "password": password, "network": network }), &name, Some(meta))
    }

    fn restore_from_seed(&self, params_json: String) -> String {
        if !self.may_custody("restore_from_seed") { return not_authorized(); }
        let p: Value = match serde_json::from_str(&params_json) { Ok(v) => v, Err(e) => return err(e) };
        let name = p.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        if name.is_empty() { return err("name is required"); }
        let network = self.inner.lock().unwrap().active.clone();
        let rh = p.get("restoreHeight").and_then(Value::as_u64).unwrap_or(0);
        let meta = WalletMeta { network: network.clone(), label: p.get("label").and_then(Value::as_str).unwrap_or("").into(), restore_height: rh, ..Default::default() };
        let params = json!({ "name": name, "password": p.get("password").cloned().unwrap_or(json!("")), "network": network,
                             "seed": p.get("seed").cloned().unwrap_or(json!("")), "restoreHeight": rh,
                             "seedOffset": p.get("seedOffset").cloned().unwrap_or(json!("")) });
        self.start_core_job("restore_from_seed", params, &name, Some(meta))
    }

    fn restore_from_keys(&self, params_json: String) -> String {
        if !self.may_custody("restore_from_keys") { return not_authorized(); }
        let p: Value = match serde_json::from_str(&params_json) { Ok(v) => v, Err(e) => return err(e) };
        let name = p.get("name").and_then(Value::as_str).unwrap_or("").to_string();
        if name.is_empty() { return err("name is required"); }
        let network = self.inner.lock().unwrap().active.clone();
        let rh = p.get("restoreHeight").and_then(Value::as_u64).unwrap_or(0);
        let view_only = p.get("spendKey").and_then(Value::as_str).map_or(true, str::is_empty);
        let meta = WalletMeta { network: network.clone(), label: p.get("label").and_then(Value::as_str).unwrap_or("").into(), restore_height: rh, view_only, ..Default::default() };
        let params = json!({ "name": name, "password": p.get("password").cloned().unwrap_or(json!("")), "network": network,
                             "address": p.get("address").cloned().unwrap_or(json!("")), "viewKey": p.get("viewKey").cloned().unwrap_or(json!("")),
                             "spendKey": p.get("spendKey").cloned().unwrap_or(json!("")), "restoreHeight": rh });
        self.start_core_job("restore_from_keys", params, &name, Some(meta))
    }

    fn close_wallet(&self) -> String {
        if !self.may_end_session("close_wallet") { return not_authorized(); }
        self.start_core_job("close_wallet", json!({}), "", None)
    }

    fn forget_wallet(&self, name: String) -> String {
        if !self.may_custody("forget_wallet") { return not_authorized(); }
        let core = modules().monero_wallet_core_module;
        let st = core.status().map(obj).unwrap_or(Value::Null);
        {
            let g = self.inner.lock().unwrap();
            let in_flight: Vec<(String, String)> = g.jobs.values()
                .filter(|j| matches!(j.state.as_str(), "queued" | "running"))
                .map(|j| (j.kind.clone(), j.wallet.clone())).collect();
            if let Some(e) = forget_refusal(&name, &st, &in_flight) { return err(e); }
        }
        // Synchronous in the engine (it only removes files), so the job is settled at once. It is
        // still a job, so a surface tracks a forget exactly as it tracks the other lifecycle calls.
        let deleted = core_json(core.delete_wallet(&name)).and_then(unwrap_result);
        let mut g = self.inner.lock().unwrap();
        let outcome = match deleted {
            Ok(v) => Ok(json!({ "name": name, "removed": v.get("removed").cloned().unwrap_or(json!([])) })),
            // Files already gone (by hand, or a forget that failed after the engine deleted): the
            // stale entry is all that is left of it, and it goes too.
            Err(e) if e.starts_with("no such wallet") && g.registry.get(&name).is_some() => Ok(json!({ "name": name, "removed": [] })),
            Err(e) => Err(e),
        };
        if outcome.is_ok() {
            let _ = g.registry.remove(&name).map_err(|e| eprintln!("monero_wallet_backend: registry persist failed: {e}"));
        }
        let jid = format!("b{}", g.next_job); g.next_job += 1;
        let (state, result, error) = match outcome {
            Ok(r) => ("done", r, String::new()),
            Err(e) => ("failed", Value::Null, e),
        };
        g.jobs.insert(jid.clone(), TrackedJob {
            kind: "forget".into(), core: (String::new(), String::new()), state: state.into(),
            result, error, wallet: name, meta: None, misses: 0,
        });
        drop(g);
        emit_job_finished(&jid, state);
        ok(json!({ "jobId": jid }))
    }

    fn change_password(&self, old_password: String, new_password: String) -> String {
        if !self.may_custody("change_password") { return not_authorized(); }
        self.start_core_job("change_password", json!({ "oldPassword": old_password, "newPassword": new_password }), "", None)
    }

    fn reveal_seed(&self, password: String) -> String {
        if !self.may_custody("reveal_seed") { return not_authorized(); }
        match core_json(modules().monero_wallet_core_module.reveal_seed(&password)).and_then(unwrap_result) {
            Ok(v) => ok(v), Err(e) => err(e),
        }
    }

    fn reveal_view_key(&self, password: String) -> String {
        if !self.may_custody("reveal_view_key") { return not_authorized(); }
        match core_json(modules().monero_wallet_core_module.reveal_view_key(&password)).and_then(unwrap_result) {
            Ok(v) => ok(v), Err(e) => err(e),
        }
    }

    fn job_status(&self, job_id: String) -> String {
        let g = self.inner.lock().unwrap();
        match g.jobs.get(&job_id) {
            None => err("unknown jobId"),
            Some(j) => ok(json!({ "jobId": job_id, "kind": j.kind, "state": j.state,
                                  "result": if j.state == "done" { j.result.clone() } else { Value::Null },
                                  "error": if j.state == "failed" { Some(j.error.clone()) } else { None } })),
        }
    }

    fn wallet_status(&self) -> String {
        let mut st = modules().monero_wallet_core_module.status().map(obj).unwrap_or(json!({ "state": "unavailable" }));
        let g = self.inner.lock().unwrap();
        // Only when the engine answered with heights. A busy engine sends none at all, and a
        // percentage derived from their absence is a claim about a chain nobody read.
        if let (Some(wh), Some(dh)) = (st.get("walletHeight").and_then(Value::as_u64),
                                       st.get("daemonHeight").and_then(Value::as_u64)) {
            st["syncPercent"] = json!(if dh == 0 { 0 } else { ((wh.min(dh) as u128 * 100) / dh as u128) as u64 });
        }
        st["activeNetwork"] = json!(effective_network(&st, &g.active));
        if let Some(n) = st.get("wallet").and_then(Value::as_str) {
            if let Some(m) = g.registry.get(n) { st["meta"] = serde_json::to_value(m).unwrap_or(Value::Null); }
        }
        ok(st)
    }

    fn balances(&self, account_index: i64) -> String {
        let core = modules().monero_wallet_core_module;
        // A failed read is NOT a zero balance, and the engine answers "" while it is busy
        // building. Either way, refuse rather than invent a number about someone's money.
        let (Ok(b), Ok(u)) = (core.balance(account_index), core.unlocked_balance(account_index)) else {
            return err("the wallet engine did not answer");
        };
        // Busy is "not read", not a failure: a build holds the wallet lock for ~15 s, and a
        // caller polling behind it would otherwise stack one error line per poll.
        if b.is_empty() || u.is_empty() {
            return json!({ "ok": false, "busy": true, "error": "the wallet is busy" }).to_string();
        }
        ok(json!({ "balance": b, "unlocked": u,
                   "balanceXmr": format_xmr(&b).unwrap_or_default(), "unlockedXmr": format_xmr(&u).unwrap_or_default() }))
    }

    fn receive_info(&self, account_index: i64) -> String {
        let core = modules().monero_wallet_core_module;
        let addr = core.address(account_index, 0).unwrap_or_default();
        let subs = core.subaddresses(account_index).map(Value::Array).unwrap_or(json!([]));
        ok(json!({ "address": addr, "subaddresses": subs }))
    }

    fn create_subaddress(&self, account_index: i64, label: String) -> String {
        match core_json(modules().monero_wallet_core_module.create_subaddress(account_index, &label)).and_then(unwrap_result) {
            Ok(v) => ok(v), Err(e) => err(e),
        }
    }

    fn set_subaddress_label(&self, account_index: i64, address_index: i64, label: String) -> String {
        match core_json(modules().monero_wallet_core_module.set_subaddress_label(account_index, address_index, &label))
            .and_then(unwrap_result)
        {
            Ok(v) => ok(v), Err(e) => err(e),
        }
    }

    fn history(&self) -> String {
        // "no rows" and "could not ask" are different answers; only one of them is
        // "No transactions yet." on the user's screen.
        match modules().monero_wallet_core_module.history() {
            Ok(rows) => ok(json!({ "rows": normalize_history(&Value::Array(rows)) })),
            Err(_) => err("the wallet engine did not answer"),
        }
    }

    fn address_valid(&self, address: String) -> bool {
        let network = self.current_network();
        modules().monero_wallet_core_module.address_valid(&address, &network).unwrap_or(false)
    }

    fn node_health(&self) -> String {
        let network = self.current_network();
        modules().monero_node_module.node_health(&network).unwrap_or_else(|e| err(format!("node module: {e:?}")))
    }

    fn node_config(&self) -> String {
        let network = self.current_network();
        let raw = match modules().monero_node_module.get_node_config(&network) {
            Ok(s) => s,
            Err(e) => return err(format!("node module: {e:?}")),
        };
        let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        if v.get("ok").and_then(Value::as_bool) != Some(true) {
            return raw;
        }
        let mut cfg = v.get("result").cloned().unwrap_or(json!({}));
        // Redact rather than forward: the daemon RPC password is not this surface's business,
        // and a PROP carrying it would be cached and broadcast to every replica.
        let had = cfg.get("password").and_then(Value::as_str).map(|s| !s.is_empty()).unwrap_or(false);
        if let Some(o) = cfg.as_object_mut() {
            o.remove("password");
            o.insert("hasPassword".into(), json!(had));
            o.insert("network".into(), json!(network));
        }
        ok(cfg)
    }

    fn local_node(&self) -> String {
        let network = self.current_network();
        modules().monero_node_module.local_node(&network).unwrap_or_else(|e| err(format!("node module: {e:?}")))
    }

    fn set_node_config(&self, config_json: String) -> String {
        if !self.may_custody("set_node_config") { return not_authorized(); }
        let network = self.inner.lock().unwrap().active.clone();
        // wallet2 binds its daemon address at Wallet_init, so switching under an open wallet
        // would leave the engine talking to the old node while the config says otherwise.
        let state = modules().monero_wallet_core_module.status().ok()
            .and_then(|s| s.get("state").and_then(|v| v.as_str().map(str::to_string)))
            .unwrap_or_default();
        if state != "no_wallet" && !state.is_empty() && state != "failed" {
            return err("close the wallet before changing the node");
        }
        let mut incoming: Value = match serde_json::from_str(&config_json) {
            Ok(v) => v,
            Err(e) => return err(format!("bad config: {e}")),
        };
        if !incoming.is_object() { return err("config must be an object"); }
        // Carry the stored password forward unless the caller states a new one: the UI never
        // reads it back (node_config redacts), so it cannot echo it here.
        if incoming.get("password").is_none() {
            if let Ok(raw) = modules().monero_node_module.get_node_config(&network) {
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    if let Some(p) = v.get("result").and_then(|r| r.get("password")).cloned() {
                        if let Some(o) = incoming.as_object_mut() { o.insert("password".into(), p); }
                    }
                }
            }
        }
        match modules().monero_node_module.set_node_config(&network, &incoming.to_string()) {
            Ok(s) => s,
            Err(e) => err(format!("node module: {e:?}")),
        }
    }

    fn tor_use(&self) -> String {
        let network = self.inner.lock().unwrap().active.clone();
        modules().monero_node_module.tor_use(&network).unwrap_or_else(|e| err(format!("node module: {e:?}")))
    }

    fn set_tor_use(&self, mode: String) -> String {
        if !self.may_custody("set_tor_use") { return not_authorized(); }
        if self.wallet_in_use() {
            return err("Close your open accounts to change this.");
        }
        let network = self.inner.lock().unwrap().active.clone();
        modules().monero_node_module.set_tor_use(&network, &mode).unwrap_or_else(|e| err(format!("node module: {e:?}")))
    }

    fn set_local_sends(&self, via: String) -> String {
        if !self.may_custody("set_local_sends") { return not_authorized(); }
        if self.wallet_in_use() {
            return err("Close your open accounts to change this.");
        }
        let network = self.inner.lock().unwrap().active.clone();
        modules().monero_node_module.set_local_sends(&network, &via).unwrap_or_else(|e| err(format!("node module: {e:?}")))
    }

    fn prepare_send(&self, send_json: String) -> String {
        if !self.may_request() { return not_authorized(); }
        // The engine refuses too; asking first gives the surface a code rather than a failed send.
        let st = modules().monero_wallet_core_module.status().map(obj).unwrap_or(Value::Null);
        if st.get("waitingForTor").and_then(Value::as_bool) == Some(true) {
            return json!({ "ok": false, "code": "waiting_for_tor",
                           "error": "You can send once the wallet has caught up and moved to Tor." }).to_string();
        }
        let p: Value = match serde_json::from_str(&send_json) { Ok(v) => v, Err(e) => return err(e) };
        let amount = match (p.get("amountXmr").and_then(Value::as_str), p.get("amount").and_then(Value::as_str)) {
            (Some(x), _) => match parse_xmr(x) { Some(a) => a, None => return err("amountXmr is not a valid XMR amount (max 12 decimals)") },
            (None, Some(a)) => a.to_string(),
            _ => return err("amountXmr or amount is required"),
        };
        let address = p.get("address").and_then(Value::as_str).unwrap_or("").to_string();
        if address.is_empty() { return err("address is required"); }
        if !self.address_valid(address.clone()) { return err("invalid address for the active network"); }
        // may_request admitted only a plainly-named module, so there is always a name to record.
        let requester = caller().named().unwrap_or_default().to_string();
        let rid = match self.inner.lock().unwrap().sends.begin(p.clone(), &requester) { Ok(r) => r, Err(e) => return err(e) };
        let params = json!({ "address": address, "amount": amount,
                             "priority": p.get("priority").cloned().unwrap_or(json!(0)),
                             "accountIndex": p.get("accountIndex").cloned().unwrap_or(json!(0)) });
        let r = self.start_core_job("create_transaction", params, &rid, None);
        let started: Value = serde_json::from_str(&r).unwrap_or(Value::Null);
        if !started.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            let mut g = self.inner.lock().unwrap();
            if let Some(s) = g.sends.get_mut(&rid) { s.state = SendState::Failed(started.get("error").and_then(Value::as_str).unwrap_or("engine refused").into()); }
            return r;
        }
        emit_send_status_changed(&rid, "preparing");
        ok(json!({ "requestId": rid }))
    }

    fn send_status(&self, request_id: String) -> String {
        self.inner.lock().unwrap().sends.status_json(&request_id).to_string()
    }

    fn confirm_send(&self, request_id: String) -> String {
        if !self.may_approve("confirm_send") { return not_authorized(); }
        let handle = {
            let mut g = self.inner.lock().unwrap();
            let Some(s) = g.sends.get_mut(&request_id) else { return err("unknown requestId") };
            if s.state != SendState::Previewed { return err(format!("send is {}, not previewed", s.state.name())); }
            let Some(h) = s.tx_handle.clone() else { return err("no transaction handle") };
            s.state = SendState::Committing;
            h
        };
        emit_send_status_changed(&request_id, "committing");
        let reply = self.start_core_job("commit_transaction", json!({ "txHandle": handle }), &request_id, None);
        // If the engine was never reached, nothing was broadcast and the send must not be left
        // on "committing" forever — that wedges every future send for the life of the process.
        // The engine may also have died mid-call, so this is Unknown, not Failed.
        if serde_json::from_str::<Value>(&reply).ok()
            .and_then(|v| v.get("ok").and_then(Value::as_bool)) != Some(true)
        {
            let msg = "the wallet engine could not be reached to broadcast. Check Activity \
                       before sending again";
            let mut g = self.inner.lock().unwrap();
            if let Some(s) = g.sends.get_mut(&request_id) {
                if s.state == SendState::Committing { s.state = SendState::Unknown(msg.into()); }
            }
            drop(g);
            emit_send_status_changed(&request_id, "unknown");
        }
        reply
    }

    fn cancel_send(&self, request_id: String) -> String {
        if !self.may_request() { return not_authorized(); }
        let approvers = self.roles.lock().unwrap().approvers.clone();
        let who = caller();
        let handle = {
            let mut g = self.inner.lock().unwrap();
            let Some(s) = g.sends.get_mut(&request_id) else { return err("unknown requestId") };
            // Not another requester's send: ids are sequential, so they are guessable.
            if !gate::canceller_admits(&s.requester, &approvers, &who) { return not_authorized(); }
            if s.state.terminal() { return err(format!("send already {}", s.state.name())); }
            if s.state == SendState::Committing { return err("cannot cancel a broadcast in progress"); }
            s.state = SendState::Cancelled;
            s.tx_handle.take()
        };
        emit_send_status_changed(&request_id, "cancelled");
        if let Some(h) = handle {
            let _ = modules().monero_wallet_core_module.start_job("dispose_transaction", &map_of(json!({ "txHandle": h })));
        }
        ok(json!({ "requestId": request_id }))
    }

    fn format_xmr(&self, atomic: String) -> String { format_xmr(&atomic).unwrap_or_default() }
    fn parse_xmr(&self, xmr: String) -> String { parse_xmr(&xmr).unwrap_or_default() }
}

#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    install::<MoneroWalletBackendModuleImpl>();
}
