use std::{future::Future, time::Duration};
use serde::de::DeserializeOwned;
use serde_json::Value;
use crate::{
    rpc::client::{JsonRPCError, JsonRPCErrorResponse, JsonRPCResponse, JsonRPCResult},
    tokio::sync::oneshot
};

#[cfg(not(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown")))]
use crate::tokio::time::timeout;

#[cfg(all(target_arch = "wasm32", target_vendor = "unknown", target_os = "unknown"))]
use crate::tokio::{select, spawn_task, time::sleep};

// Check if the response is an event notification
// An event result is always an object containing the event name
pub(super) fn is_event_response(response: &JsonRPCResponse) -> bool {
    response.error.is_none()
        && matches!(&response.result, Some(Value::Object(map)) if map.contains_key("event"))
}

// Error returned when the client is not connected
pub(super) fn offline_error() -> JsonRPCError {
    JsonRPCError::ConnectionError("client is offline".into())
}

// Error returned when the connection task is stopped
pub(super) fn closed_error() -> JsonRPCError {
    JsonRPCError::ConnectionError("connection task is stopped".into())
}

// Error returned by the server
pub(super) fn server_error(error: &JsonRPCErrorResponse) -> JsonRPCError {
    JsonRPCError::ServerError {
        code: error.code,
        message: error.message.clone(),
        data: error.data.as_ref().map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
    }
}

// Result of a response
pub(super) fn response_result<R: DeserializeOwned>(response: JsonRPCResponse) -> JsonRPCResult<R> {
    if let Some(error) = response.error {
        return Err(server_error(&error));
    }

    let result = response.result.unwrap_or(Value::Null);
    Ok(serde_json::from_value(result)?)
}

// Wait for the reply of the connection task
pub(super) async fn wait_reply<T>(receiver: oneshot::Receiver<JsonRPCResult<T>>) -> JsonRPCResult<T> {
    receiver.await.map_err(|_| closed_error())?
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