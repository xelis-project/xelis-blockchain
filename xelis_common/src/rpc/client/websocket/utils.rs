use std::{future::Future, time::Duration};
use crate::rpc::{
    client::{JsonRPCError, JsonRPCResult},
    InternalRpcError
};

#[cfg(not(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown")))]
use crate::tokio::time::timeout;

#[cfg(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown"))]
use crate::tokio::{select, spawn_task, sync::oneshot, time::sleep};

// Check if the error is the expected server error
pub(super) fn is_server_error(error: &JsonRPCError, expected: InternalRpcError) -> bool {
    matches!(error, JsonRPCError::ServerError { code, .. } if *code == expected.get_code())
}

#[cfg(not(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown")))]
pub(super) async fn with_timeout<F: Future, C: ToString>(timeout_after: Duration, future: F, context: C) -> JsonRPCResult<F::Output> {
    timeout(timeout_after, future).await.map_err(|_| JsonRPCError::TimedOut(context.to_string()))
}

#[cfg(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown"))]
pub(super) async fn with_timeout<F: Future, C: ToString>(timeout_after: Duration, future: F, context: C) -> JsonRPCResult<F::Output> {
    let (mut sender, receiver) = oneshot::channel();
    spawn_task("ws-timeout", async move {
        select! {
            _ = sleep(timeout_after) => { let _ = sender.send(()); },
            _ = sender.closed() => (),
        }
    });
    select! {
        result = future => Ok(result),
        _ = receiver => Err(JsonRPCError::TimedOut(context.to_string())),
    }
}