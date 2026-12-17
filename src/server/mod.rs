//! Network front ends.

pub mod http;
pub mod icap;

use std::sync::Arc;

use crate::cache::Cache;
use crate::config::Settings;

/// State shared by every request handler.
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub cache: Arc<dyn Cache>,
}

impl AppState {
    pub fn new(settings: Settings, cache: Arc<dyn Cache>) -> Self {
        Self {
            settings: Arc::new(settings),
            cache,
        }
    }
}
