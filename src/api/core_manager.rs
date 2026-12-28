use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, RwLock};
use tracing::{error, info, warn};

use super::persist_store::PersistStore;

const STARTUP_CHECK_STEPS: usize = 6;
const STARTUP_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);
const RESTORE_RETRY_ATTEMPTS: usize = 3;
const RESTORE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

pub const PERSIST_KEY_CORE_AUTO_START: &str = "core_auto_start";
pub const PERSIST_KEY_CORE_IS_NEED_ELEVATE: &str = "core_is_need_elevate";

#[derive(Clone)]
pub struct CoreManager {
    inner: Arc<CoreManagerInner>,
}

struct CoreManagerInner {
    process: RwLock<Option<Child>>,
    core_path: RwLock<String>,
    work_dir: PathBuf,
    config_json: RwLock<Option<String>>,
    config_api_port: RwLock<u16>,
    config_api_password: RwLock<String>,
    persist_store: Option<PersistStore>,
    shutting_down: AtomicBool,
    logs: Mutex<VecDeque<CoreLogEntry>>,
    max_log_lines: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreLogEntry {
    pub timestamp: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreLogContent {
    pub content: String,
    pub position: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub core_path: String,
    pub work_dir: String,
    pub config_api_port: u16,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub struct StartCoreRequest {
    #[serde(default, rename = "isNeedElevate")]
    pub is_need_elevate: bool,
}

impl CoreManager {
    pub fn new(core_path: String, work_dir: PathBuf) -> Self {
        Self::new_with_store(core_path, work_dir, None)
    }

    pub fn new_with_store(
        core_path: String,
        work_dir: PathBuf,
        persist_store: Option<PersistStore>,
    ) -> Self {
        let _ = std::fs::create_dir_all(&work_dir);

        Self {
            inner: Arc::new(CoreManagerInner {
                process: RwLock::new(None),
                core_path: RwLock::new(core_path),
                work_dir,
                config_json: RwLock::new(None),
                config_api_port: RwLock::new(1235),
                config_api_password: RwLock::new(String::new()),
                persist_store,
                shutting_down: AtomicBool::new(false),
                logs: Mutex::new(VecDeque::new()),
                max_log_lines: 500,
            }),
        }
    }

    fn parse_bool_flag(value: Option<String>) -> bool {
        matches!(value.as_deref(), Some("true" | "1"))
    }

    fn should_auto_start(&self) -> bool {
        let Some(ref store) = self.inner.persist_store else {
            return false;
        };
        Self::parse_bool_flag(store.get(PERSIST_KEY_CORE_AUTO_START))
    }

    fn persisted_is_need_elevate(&self) -> bool {
        let Some(ref store) = self.inner.persist_store else {
            return false;
        };
        Self::parse_bool_flag(store.get(PERSIST_KEY_CORE_IS_NEED_ELEVATE))
    }

    fn set_auto_start_state(&self, should_run: bool, is_need_elevate: Option<bool>) {
        let Some(ref store) = self.inner.persist_store else {
            return;
        };
        store.set_and_flush(
            PERSIST_KEY_CORE_AUTO_START.to_string(),
            if should_run { "true" } else { "false" }.to_string(),
        );
        if let Some(elevate) = is_need_elevate {
            store.set_and_flush(
                PERSIST_KEY_CORE_IS_NEED_ELEVATE.to_string(),
                if elevate { "true" } else { "false" }.to_string(),
            );
        }
    }

    async fn load_config_from_disk(&self) -> bool {
        let path = self.config_file_path();
        if !path.exists() {
            return false;
        }
        match std::fs::read_to_string(&path) {
            Ok(raw) => match self.set_config(raw).await {
                Ok(()) => {
                    info!("Loaded existing core config from {}", path.display());
                    true
                }
                Err(e) => {
                    warn!(
                        "Failed to parse existing core config {}: {}",
                        path.display(),
                        e
                    );
                    false
                }
            },
            Err(e) => {
                warn!(
                    "Failed to read existing core config {}: {}",
                    path.display(),
                    e
                );
                false
            }
        }
    }

    /// Reloads `config.json` into memory and auto-starts core when `core_auto_start` is true.
    pub async fn restore_if_needed(&self) {
        let has_config = self.load_config_from_disk().await;
        if !self.should_auto_start() {
            return;
        }
        if !has_config {
            warn!(
                "core_auto_start is enabled, but no valid config.json was found; skipping auto-start"
            );
            return;
        }

        let request = StartCoreRequest {
            is_need_elevate: self.persisted_is_need_elevate(),
        };
        match self.start(request).await {
            Ok(()) => {
                info!("Auto-started core from persisted state");
            }
            Err(e) => {
                warn!("Initial core auto-start failed ({}), scheduling retries", e);
                let manager = self.clone();
                tokio::spawn(async move {
                    for attempt in 1..=RESTORE_RETRY_ATTEMPTS {
                        tokio::time::sleep(RESTORE_RETRY_INTERVAL).await;
                        if manager.inner.shutting_down.load(Ordering::SeqCst)
                            || !manager.should_auto_start()
                            || manager.is_running()
                        {
                            return;
                        }
                        let req = StartCoreRequest {
                            is_need_elevate: manager.persisted_is_need_elevate(),
                        };
                        match manager.start(req).await {
                            Ok(()) => {
                                info!(
                                    "Auto-started core on retry {}/{}",
                                    attempt, RESTORE_RETRY_ATTEMPTS
                                );
                                return;
                            }
                            Err(err) => {
                                if attempt == RESTORE_RETRY_ATTEMPTS {
                                    error!(
                                        "Core auto-start failed after {} retries: {}",
                                        RESTORE_RETRY_ATTEMPTS, err
                                    );
                                } else {
                                    warn!(
                                        "Core auto-start retry {}/{} failed: {}",
                                        attempt, RESTORE_RETRY_ATTEMPTS, err
                                    );
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    pub async fn set_core_path(&self, path: String) {
        *self.inner.core_path.write().await = path;
    }

    pub fn config_file_path(&self) -> PathBuf {
        self.inner.work_dir.join("config.json")
    }

    pub async fn set_config(&self, json: String) -> anyhow::Result<()> {
        let parsed: serde_json::Value = serde_json::from_str(&json)
            .map_err(|e| anyhow::anyhow!("Invalid config JSON: {}", e))?;

        if let Some(port) = parsed["api"]["port"].as_u64() {
            *self.inner.config_api_port.write().await = port as u16;
            info!("Config api.port detected: {}", port);
        }
        if let Some(password) = parsed["api"]["password"].as_str() {
            *self.inner.config_api_password.write().await = password.to_string();
        }

        *self.inner.config_json.write().await = Some(json);
        Ok(())
    }

    pub async fn start(&self, request: StartCoreRequest) -> anyhow::Result<()> {
        if self.is_running() {
            self.stop_process().await?;
        }

        let config_json = self
            .inner
            .config_json
            .read()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("No config set. Use PUT /api/core/config first."))?;

        let config_path = self.config_file_path();
        let core_path = self.inner.core_path.read().await.clone();

        info!("Writing core config to {}", config_path.display());
        std::fs::write(&config_path, &config_json)
            .map_err(|e| anyhow::anyhow!("Failed to write config file: {}", e))?;

        info!(
            "Starting core: {} -c {} --work-dir {} elevate={}",
            core_path,
            config_path.display(),
            self.inner.work_dir.display(),
            request.is_need_elevate
        );

        let mut command = Command::new(&core_path);
        command
            .arg("-c")
            .arg(&config_path)
            .current_dir(&self.inner.work_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);

        if request.is_need_elevate {
            command.arg("--elevate").arg("--elevate-no-show-window");
        }

        let mut child = command
            .spawn()
            .map_err(|e| anyhow::anyhow!("Failed to spawn core process: {}", e))?;

        let pid = child.id();
        info!("Core started with PID: {:?}", pid);

        if let Some(stdout) = child.stdout.take() {
            let cm = self.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let reader = tokio::io::BufReader::new(stdout);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    println!("[core] {}", line);
                    cm.push_log(line);
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let cm = self.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let reader = tokio::io::BufReader::new(stderr);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    eprintln!("[core] {}", line);
                    cm.push_log(line);
                }
            });
        }

        // Probe briefly so immediate config/bind failures are surfaced instead of reporting started.
        for _ in 0..STARTUP_CHECK_STEPS {
            tokio::time::sleep(STARTUP_CHECK_INTERVAL).await;
            match child.try_wait() {
                // With --elevate the launcher exits 0 after spawning the elevated core.
                Ok(Some(status)) if status.success() => break,
                Ok(Some(status)) => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    let tail = self.recent_log_text(5).await;
                    let message = if tail.is_empty() {
                        format!("Core exited right after start ({})", status)
                    } else {
                        format!("Core exited right after start ({}): {}", status, tail)
                    };
                    error!("{}", message);
                    anyhow::bail!(message);
                }
                Ok(None) => {}
                Err(e) => {
                    warn!("Failed to check core process status: {}", e);
                    break;
                }
            }
        }

        *self.inner.process.write().await = Some(child);
        self.set_auto_start_state(true, Some(request.is_need_elevate));
        Ok(())
    }

    pub async fn api_endpoint(&self) -> (u16, String) {
        (
            *self.inner.config_api_port.read().await,
            self.inner.config_api_password.read().await.clone(),
        )
    }

    async fn recent_log_text(&self, lines: usize) -> String {
        let logs = self.inner.logs.lock().await;
        let skip = logs.len().saturating_sub(lines);
        logs.iter()
            .skip(skip)
            .map(|entry| entry.message.trim())
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    fn reap_exited(&self) {
        let Ok(mut guard) = self.inner.process.try_write() else {
            return;
        };
        let exited = match guard.as_mut() {
            // Keep clean exits (e.g. --elevate launcher handing off) treated as running.
            Some(child) => matches!(child.try_wait(), Ok(Some(status)) if !status.success()),
            None => false,
        };
        if exited {
            warn!("Core process has exited");
            *guard = None;
        }
    }

    /// Stops the core process and clears `core_auto_start` so it does not auto-start on restart.
    pub async fn stop(&self) -> anyhow::Result<()> {
        self.set_auto_start_state(false, None);
        self.stop_process().await
    }

    /// Stops the core process during manager shutdown without changing persisted `core_auto_start`.
    pub async fn shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        if let Err(e) = self.stop_process().await {
            warn!("Failed to stop core during shutdown: {}", e);
        }
    }

    async fn stop_process(&self) -> anyhow::Result<()> {
        let mut proc_guard = self.inner.process.write().await;
        let Some(mut child) = proc_guard.take() else {
            info!("Core process not running, skip stop");
            return Ok(());
        };
        drop(proc_guard);

        match child.try_wait() {
            Ok(Some(status)) => {
                info!("Core process already exited: {:?}", status);
                return Ok(());
            }
            Ok(None) => {}
            Err(e) => {
                error!("Failed to check core process status: {}", e);
            }
        }

        let api_port = *self.inner.config_api_port.read().await;
        let api_password = self.inner.config_api_password.read().await.clone();

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        let mut request = client.get(format!("http://127.0.0.1:{}/quit", api_port));
        if !api_password.is_empty() {
            request = request.header("Authorization", api_password);
        }

        match request.send().await {
            Ok(response) if response.status().is_success() => {
                info!("Sent quit signal to core via API port {}", api_port);
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
            Ok(response) => {
                warn!(
                    "Failed to send quit via API (status: {}), will kill process",
                    response.status()
                );
            }
            Err(e) => {
                warn!("Failed to send quit via API ({}), will kill process", e);
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                info!("Core process exited after quit signal: {:?}", status);
            }
            Ok(None) => {
                info!("Killing core process...");
                if let Err(e) = child.kill().await {
                    error!("Failed to kill core process: {}", e);
                    let _ = child.start_kill();
                }
                let _ = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await;
            }
            Err(e) => {
                error!("Failed to check core process status: {}", e);
            }
        }
        Ok(())
    }

    pub async fn restart(&self, request: StartCoreRequest) -> anyhow::Result<()> {
        self.stop_process().await?;
        self.start(request).await
    }

    fn is_running(&self) -> bool {
        self.reap_exited();
        self.inner
            .process
            .try_read()
            .ok()
            .and_then(|g| g.as_ref().map(|_| true))
            .unwrap_or(false)
    }

    pub fn status(&self) -> CoreStatus {
        self.reap_exited();
        let pid = self
            .inner
            .process
            .try_read()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(|c| c.id()));

        let config_api_port = self
            .inner
            .config_api_port
            .try_read()
            .ok()
            .map(|g| *g)
            .unwrap_or(0);

        CoreStatus {
            running: pid.is_some(),
            pid,
            core_path: self
                .inner
                .core_path
                .try_read()
                .map(|v| v.clone())
                .unwrap_or_default(),
            work_dir: self.inner.work_dir.display().to_string(),
            config_api_port,
        }
    }

    pub async fn get_logs(&self, tail: Option<usize>) -> Vec<CoreLogEntry> {
        let logs = self.inner.logs.lock().await;
        let limit = tail.unwrap_or(200);
        let skip = if logs.len() > limit {
            logs.len() - limit
        } else {
            0
        };
        logs.iter().skip(skip).cloned().collect()
    }

    pub async fn read_log(&self, position: u64) -> std::io::Result<CoreLogContent> {
        let log_path = self.log_file_path().await;
        tokio::task::spawn_blocking(move || read_log_from(&log_path, position))
            .await
            .map_err(std::io::Error::other)?
    }

    pub async fn clear_logs(&self) -> std::io::Result<()> {
        let log_path = self.log_file_path().await;
        tokio::task::spawn_blocking(move || truncate_log_file(&log_path))
            .await
            .map_err(std::io::Error::other)??;

        self.inner.logs.lock().await.clear();
        Ok(())
    }

    async fn log_file_path(&self) -> PathBuf {
        let configured_path = self
            .inner
            .config_json
            .read()
            .await
            .as_deref()
            .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
            .and_then(|config| config["log"]["path"].as_str().map(PathBuf::from));

        match configured_path {
            Some(path) if path.is_absolute() => path,
            Some(path) => self.inner.work_dir.join(path),
            None => self.inner.work_dir.join("quicproxy.log"),
        }
    }

    fn push_log(&self, message: String) {
        let timestamp = { format!("{}", crate::utils::ntp::unix_time().as_millis()) };
        if let Ok(mut logs) = self.inner.logs.try_lock() {
            logs.push_back(CoreLogEntry { timestamp, message });
            while logs.len() > self.inner.max_log_lines {
                logs.pop_front();
            }
        }
    }
}

fn read_log_from(path: &std::path::Path, position: u64) -> std::io::Result<CoreLogContent> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CoreLogContent {
                content: String::new(),
                position: 0,
            });
        }
        Err(error) => return Err(error),
    };

    let file_length = file.seek(SeekFrom::End(0))?;
    let read_start = if position > file_length { 0 } else { position };
    file.seek(SeekFrom::Start(read_start))?;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(CoreLogContent {
        position: read_start + bytes.len() as u64,
        content: String::from_utf8_lossy(&bytes).into_owned(),
    })
}

fn truncate_log_file(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[tokio::test]
    async fn read_log_returns_incremental_file_content() {
        let temp_dir = tempfile::tempdir().unwrap();
        let manager = CoreManager::new("quicproxy".into(), temp_dir.path().to_path_buf());
        let log_path = temp_dir.path().join("quicproxy.log");
        std::fs::write(&log_path, "first\n").unwrap();

        let first_read = manager.read_log(0).await.unwrap();
        assert_eq!(first_read.content, "first\n");

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        write!(file, "second\n").unwrap();

        let second_read = manager.read_log(first_read.position).await.unwrap();
        assert_eq!(second_read.content, "second\n");
        assert!(second_read.position > first_read.position);
    }

    #[tokio::test]
    async fn clear_logs_truncates_active_file_and_clears_buffer() {
        let temp_dir = tempfile::tempdir().unwrap();
        let manager = CoreManager::new("quicproxy".into(), temp_dir.path().to_path_buf());
        let log_path = temp_dir.path().join("quicproxy.log");
        std::fs::write(&log_path, "before clear\n").unwrap();

        let mut active_writer = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        manager.push_log("buffered log".into());

        manager.clear_logs().await.unwrap();

        assert_eq!(std::fs::read_to_string(&log_path).unwrap(), "");
        assert!(manager.get_logs(None).await.is_empty());

        write!(active_writer, "after clear\n").unwrap();
        active_writer.flush().unwrap();
        let result = manager.read_log(0).await.unwrap();
        assert_eq!(result.content, "after clear\n");
    }

    #[tokio::test]
    async fn restore_does_not_start_when_flag_absent_or_false() {
        let temp_dir = tempfile::tempdir().unwrap();
        let persist_path = temp_dir.path().join("persist.json");
        let config_path = temp_dir.path().join("config.json");
        std::fs::write(&config_path, r#"{"api":{"port":19999,"password":"pw"}}"#).unwrap();

        let store = PersistStore::new(Some(persist_path.clone()));
        let manager = CoreManager::new_with_store(
            "/nonexistent/quicproxy".into(),
            temp_dir.path().to_path_buf(),
            Some(store.clone()),
        );
        manager.restore_if_needed().await;
        assert!(!manager.status().running);
        assert_eq!(manager.api_endpoint().await, (19999, "pw".to_string()));

        store.set_and_flush(PERSIST_KEY_CORE_AUTO_START.into(), "false".into());
        let manager2 = CoreManager::new_with_store(
            "/nonexistent/quicproxy".into(),
            temp_dir.path().to_path_buf(),
            Some(PersistStore::new(Some(persist_path))),
        );
        manager2.restore_if_needed().await;
        assert!(!manager2.status().running);
    }

    #[tokio::test]
    async fn restore_skips_cleanly_when_config_missing_or_invalid() {
        let temp_dir = tempfile::tempdir().unwrap();
        let persist_path = temp_dir.path().join("persist.json");
        let store = PersistStore::new(Some(persist_path.clone()));
        store.set_and_flush(PERSIST_KEY_CORE_AUTO_START.into(), "true".into());

        let manager = CoreManager::new_with_store(
            "/nonexistent/quicproxy".into(),
            temp_dir.path().to_path_buf(),
            Some(store.clone()),
        );
        manager.restore_if_needed().await;
        assert!(!manager.status().running);

        std::fs::write(temp_dir.path().join("config.json"), "{invalid json").unwrap();
        manager.restore_if_needed().await;
        assert!(!manager.status().running);
    }

    #[tokio::test]
    async fn stop_sets_auto_start_false_even_when_not_running() {
        let temp_dir = tempfile::tempdir().unwrap();
        let persist_path = temp_dir.path().join("persist.json");
        let store = PersistStore::new(Some(persist_path.clone()));
        store.set_and_flush(PERSIST_KEY_CORE_AUTO_START.into(), "true".into());

        let manager = CoreManager::new_with_store(
            "/nonexistent/quicproxy".into(),
            temp_dir.path().to_path_buf(),
            Some(store),
        );
        manager.stop().await.unwrap();

        let reloaded = PersistStore::new(Some(persist_path));
        assert_eq!(
            reloaded.get(PERSIST_KEY_CORE_AUTO_START).as_deref(),
            Some("false")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_shutdown_restore_stop_lifecycle() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let fake_core = temp_dir.path().join("fake_core.sh");
        std::fs::write(&fake_core, "#!/bin/sh\nexec sleep 30\n").unwrap();
        let mut perms = std::fs::metadata(&fake_core).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_core, perms).unwrap();

        let persist_path = temp_dir.path().join("persist.json");
        let core_path = fake_core.to_string_lossy().into_owned();
        let config_json = r#"{"api":{"port":0,"password":"secret"}}"#.to_string();

        let manager = CoreManager::new_with_store(
            core_path.clone(),
            temp_dir.path().to_path_buf(),
            Some(PersistStore::new(Some(persist_path.clone()))),
        );
        manager.set_config(config_json).await.unwrap();
        manager
            .start(StartCoreRequest {
                is_need_elevate: false,
            })
            .await
            .unwrap();
        assert!(manager.status().running);

        let after_start = PersistStore::new(Some(persist_path.clone()));
        assert_eq!(
            after_start.get(PERSIST_KEY_CORE_AUTO_START).as_deref(),
            Some("true")
        );
        assert_eq!(
            after_start.get(PERSIST_KEY_CORE_IS_NEED_ELEVATE).as_deref(),
            Some("false")
        );

        manager.shutdown().await;
        assert!(!manager.status().running);
        let after_shutdown = PersistStore::new(Some(persist_path.clone()));
        assert_eq!(
            after_shutdown.get(PERSIST_KEY_CORE_AUTO_START).as_deref(),
            Some("true")
        );

        let restarted = CoreManager::new_with_store(
            core_path.clone(),
            temp_dir.path().to_path_buf(),
            Some(PersistStore::new(Some(persist_path.clone()))),
        );
        restarted.restore_if_needed().await;
        assert!(restarted.status().running);

        restarted.stop().await.unwrap();
        assert!(!restarted.status().running);
        let after_stop = PersistStore::new(Some(persist_path.clone()));
        assert_eq!(
            after_stop.get(PERSIST_KEY_CORE_AUTO_START).as_deref(),
            Some("false")
        );

        let restarted_after_stop = CoreManager::new_with_store(
            core_path,
            temp_dir.path().to_path_buf(),
            Some(PersistStore::new(Some(persist_path))),
        );
        restarted_after_stop.restore_if_needed().await;
        assert!(!restarted_after_stop.status().running);
    }
}

#[derive(Deserialize)]
pub struct SetConfigRequest {
    pub config: String,
}

#[derive(Deserialize)]
pub struct SetCorePathRequest {
    pub core_path: String,
}
