use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio::time::timeout;
use untethered_protocol::wire::AssistantBlock;
use untethered_protocol::{InferenceRequest, InferenceResult, StopReason, TokenUsage};

const MAX_MODEL_OUTPUT: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum ModelStreamEvent {
    TextDelta(String),
    Done {
        stop_reason: StopReason,
        usage: TokenUsage,
    },
    Error(String),
}

pub trait LocalModel: Send + Sync {
    fn infer<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResult, String>> + Send + 'a>>;

    /// Progressive token-streaming hook. Defaults to running `infer` and emitting the
    /// final text blocks into a channel so non-streaming models stay 100% compatible.
    fn infer_stream<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<mpsc::Receiver<ModelStreamEvent>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let result = self.infer(request, limit).await?;
            let (tx, rx) = mpsc::channel(16);
            for block in result.content {
                if let AssistantBlock::Text(t) = block {
                    if !t.text.is_empty() {
                        let _ = tx.send(ModelStreamEvent::TextDelta(t.text)).await;
                    }
                }
            }
            let _ = tx
                .send(ModelStreamEvent::Done {
                    stop_reason: result.stop_reason,
                    usage: result.usage,
                })
                .await;
            Ok(rx)
        })
    }

    fn count<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;
}

/// Request-isolated executable model runner matching `apps/api/src/process-model.ts`.
/// Spawns the measured executable in its own process group with a minimal environment,
/// caps stdout at 8 MiB, and sends `SIGKILL` to the entire process group on exit or timeout.
pub struct ProcessModel {
    executable: PathBuf,
}

impl ProcessModel {
    pub fn new(executable: impl AsRef<Path>) -> Result<Self, String> {
        let path = executable.as_ref();
        if !path.is_absolute() {
            return Err("Model executable must use an absolute path".into());
        }
        Ok(Self {
            executable: path.to_path_buf(),
        })
    }

    async fn execute<T: DeserializeOwned>(
        &self,
        operation: &str,
        request: &InferenceRequest,
        limit: Duration,
    ) -> Result<T, String> {
        let payload = serde_json::to_vec(&json!({ "operation": operation, "request": request }))
            .map_err(|_| "Failed to serialize model input".to_string())?;

        let mut cmd = Command::new(&self.executable);
        cmd.env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        cmd.kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|_| "Model process could not run".to_string())?;
        let pid = child.id();

        struct ProcessGroupGuard {
            pid: Option<u32>,
            reaped: bool,
        }
        impl ProcessGroupGuard {
            fn kill_now(&self) {
                #[cfg(unix)]
                if !self.reaped {
                    if let Some(id) = self.pid {
                        unsafe {
                            libc::kill(-(id as libc::pid_t), libc::SIGKILL);
                        }
                    }
                }
            }
        }
        impl Drop for ProcessGroupGuard {
            fn drop(&mut self) {
                self.kill_now();
            }
        }

        let mut pg_guard = ProcessGroupGuard { pid, reaped: false };
        let stdin_pipe = child.stdin.take();
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Model stdout unavailable".to_string())?;

        let result = timeout(limit, async {
            let write_fut = async move {
                if let Some(mut stdin) = stdin_pipe {
                    let _ = stdin.write_all(&payload).await;
                    let _ = stdin.shutdown().await;
                }
            };
            let read_fut = async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                loop {
                    let n = stdout
                        .read(&mut chunk)
                        .await
                        .map_err(|_| "Model read failed".to_string())?;
                    if n == 0 {
                        break;
                    }
                    if buf.len().saturating_add(n) > MAX_MODEL_OUTPUT {
                        return Err("Model output exceeded limit".to_string());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Ok(buf)
            };
            let (_, read_res) = tokio::join!(write_fut, read_fut);
            let buf = read_res?;
            let status = child
                .wait()
                .await
                .map_err(|_| "Model process failed".to_string())?;
            pg_guard.reaped = true;
            if !status.success() {
                return Err("Model process failed".into());
            }
            serde_json::from_slice::<T>(&buf).map_err(|_| "Model returned invalid JSON".to_string())
        })
        .await;

        if !pg_guard.reaped {
            pg_guard.kill_now();
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            pg_guard.reaped = true;
        }
        match result {
            Ok(inner) => inner,
            Err(_) => Err("Model process timed out".into()),
        }
    }
}

impl LocalModel for ProcessModel {
    fn infer<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResult, String>> + Send + 'a>> {
        Box::pin(async move { self.execute("infer", request, limit).await })
    }

    fn count<'a>(
        &'a self,
        request: &'a InferenceRequest,
        limit: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move { self.execute("count", request, limit).await })
    }
}
