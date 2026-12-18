//! 网络前端。

pub mod http;
pub mod icap;

use std::sync::Arc;

use crate::cache::CacheManager;
use crate::config::Settings;

/// 所有请求处理器共享的状态。
#[derive(Clone)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub cache: Arc<CacheManager>,
}

impl AppState {
    pub fn new(settings: Settings, cache: CacheManager) -> Self {
        Self {
            settings: Arc::new(settings),
            cache: Arc::new(cache),
        }
    }
}
