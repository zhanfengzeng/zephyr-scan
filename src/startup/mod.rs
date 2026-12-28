//! Startup: bringing each component of the engine up, one at a time.
//!
//! # Why this module exists
//!
//! `main()` had grown to nearly 700 lines and did about twenty things: install
//! logging, load configuration, connect two cache tiers, load YARA rules, set
//! the audit-chain key, set observe mode, load IOCs, load the AI model,
//! initialize the sandbox, start rule and model distribution, build the task
//! store, install config hot-reload, connect the report store, start SIEM, log
//! SLO, start the sandbox poller, start two retention sweeps, bind ICAP, bind
//! HTTP, load TLS, drive the drain sequence and shut down.
//!
//! That shape has costs beyond readability. Each new component had to be
//! inserted at the right point in one long sequence, and every insertion risked
//! the ordering assumptions the others rely on — logging must be up before
//! anything that warns, the audit key must be set before anything that audits,
//! the task store must be built before `AppState` is cloned into listeners.
//! Testing any single one of them meant running the whole binary.
//!
//! # The contract each function keeps
//!
//! Every function here takes the configuration it needs, does one thing, and
//! **logs exactly what the inline code logged** — same messages, same levels,
//! same fields, same order. This refactor is structural; behaviour is
//! unchanged, and the integration tests plus a real-process smoke test are what
//! establish that rather than the claim.
//!
//! Two rules the functions follow, because they are the project's invariants
//! rather than style preferences:
//!
//! * **Fail closed where it matters, degrade loudly where it does not.** A rule
//!   corpus that will not compile is a warning and a built-in fallback; a TLS
//!   certificate that will not load is a hard startup error. Each function
//!   documents which it is and why.
//! * **No secret material in logs.** Paths and counts are logged; keys and
//!   payloads never are.

pub mod background;
pub mod components;
pub mod state;
