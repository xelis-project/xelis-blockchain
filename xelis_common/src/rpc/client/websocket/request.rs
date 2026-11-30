use std::{collections::HashMap, fmt::Debug, hash::Hash, sync::Weak, time::Duration};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use log::{debug, trace};
use crate::{
    rpc::client::{JSON_RPC_VERSION, JsonRPCError, JsonRPCResponse, JsonRPCResult},
    time::Instant,
    tokio::{
        sync::{mpsc, oneshot},
        time::sleep,
        spawn_task
    }
};
use super::{InternalMessage, WebSocketJsonRPCClientImpl};

// Maximum interval between two sweeps of the pending requests
const MAX_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
// Minimum interval between two sweeps of the pending requests
const MIN_SWEEP_INTERVAL: Duration = Duration::from_millis(100);

pub(super) type ResponseReceiver = oneshot::Receiver<JsonRPCResult<JsonRPCResponse>>;

// A request waiting for its response
// Its lifetime is fully owned by the client: it is resolved by the response,
// failed by the sweeper once its deadline is reached, or failed when the connection is lost
struct PendingRequest {
    // Channel to send the response to the caller
    sender: oneshot::Sender<JsonRPCResult<JsonRPCResponse>>,
    // Method requested, used as context for the timeout error
    method: String,
    // Time at which the request is considered as timed out
    deadline: Instant,
}

// Requests are bound to the connection they were created for:
// when the connection is lost, all the pending requests are failed and the queue
// of messages to send is emptied, so nothing is sent on the next connection.
// Only the events subscriptions are restored after a reconnection.
pub(super) struct RequestsState {
    pending: HashMap<usize, PendingRequest>,
}

impl RequestsState {
    pub(super) fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    // Number of requests waiting for their response
    #[cfg(test)]
    pub(super) fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn register(&mut self, id: usize, method: &str, timeout_after: Duration) -> ResponseReceiver {
        let (sender, receiver) = oneshot::channel();
        self.pending.insert(id, PendingRequest {
            sender,
            method: method.to_owned(),
            deadline: Instant::now() + timeout_after,
        });

        receiver
    }
}

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Queue a message to send and register the requests it contains
    // Returns the receivers of their responses
    // Fails if the client is offline: requests are never kept for a future connection.
    // The online check, the push in the queue and the registration are done under the requests lock,
    // which is also held when the connection is lost to fail the pending requests and empty the queue.
    // As the client is set offline before, a message is either queued before the connection is lost
    // (and then dropped with its requests failed), or sees the client offline.
    pub(super) async fn queue_requests(&self, requests: &[(usize, &str)], message: &Value) -> JsonRPCResult<Vec<ResponseReceiver>> {
        let text = serde_json::to_string(message)?;
        let mut state = self.requests.lock().await;
        if !self.is_online() {
            return Err(JsonRPCError::ConnectionError("client is offline".into()));
        }

        // The queue is unbounded so we never wait while holding the lock
        // A response can't be processed before its request is registered as we hold the lock
        self.sender.lock().await
            .send(InternalMessage::Send(text))
            .map_err(|e| match e.0 {
                InternalMessage::Send(text) => JsonRPCError::SendError(text, "background task is stopped".into()),
                InternalMessage::Close => JsonRPCError::ConnectionError("background task is stopped".into()),
            })?;

        let receivers = requests.iter()
            .map(|(id, method)| state.register(*id, method, self.timeout_after))
            .collect();

        Ok(receivers)
    }

    // Send the response to its pending request
    // Returns false if no pending request matches this id
    pub(super) async fn resolve_request(&self, id: usize, response: JsonRPCResponse) -> bool {
        let request = self.requests.lock().await.pending.remove(&id);
        match request {
            Some(request) => {
                if request.sender.send(Ok(response)).is_err() {
                    debug!("Caller of request {} is gone", id);
                }
                true
            },
            None => false
        }
    }

    // Fail all pending requests because the connection is lost
    // and empty the queue so nothing is sent on the next connection
    // The client must be set offline before calling this
    pub(super) async fn clear_requests(&self, queue: Option<&mut mpsc::UnboundedReceiver<InternalMessage>>) {
        trace!("Clearing all pending requests");
        let mut state = self.requests.lock().await;
        for (_, request) in state.pending.drain() {
            let _ = request.sender.send(Err(JsonRPCError::ConnectionError("connection lost".into())));
        }

        if let Some(queue) = queue {
            let mut dropped = 0;
            while queue.try_recv().is_ok() {
                dropped += 1;
            }

            if dropped > 0 {
                debug!("Dropped {} messages queued for the lost connection", dropped);
            }
        }
    }

    // Fail the pending requests that reached their deadline
    // and remove the ones whose caller is gone
    async fn expire_requests(&self) {
        let now = Instant::now();
        let mut state = self.requests.lock().await;
        let expired: Vec<usize> = state.pending.iter()
            .filter(|(_, request)| request.deadline <= now || request.sender.is_closed())
            .map(|(id, _)| *id)
            .collect();

        for id in expired {
            if let Some(request) = state.pending.remove(&id) {
                trace!("Request {} for '{}' expired", id, request.method);
                let _ = request.sender.send(Err(JsonRPCError::TimedOut(request.method)));
            }
        }
    }

    // Start the task that expires the pending requests
    // It only keeps a weak reference so it stops once the client is dropped
    pub(super) fn spawn_requests_sweeper(client: Weak<Self>, timeout_after: Duration) {
        let interval = timeout_after.clamp(MIN_SWEEP_INTERVAL, MAX_SWEEP_INTERVAL);
        spawn_task("ws-requests-sweeper", async move {
            loop {
                sleep(interval).await;
                let Some(zelf) = client.upgrade() else {
                    trace!("Client dropped, stopping the requests sweeper");
                    break;
                };

                zelf.expire_requests().await;
            }
        });
    }

    // Wait for the response of a pending request
    pub(super) async fn wait_response(receiver: ResponseReceiver, id: usize) -> JsonRPCResult<JsonRPCResponse> {
        receiver.await
            .map_err(|e| JsonRPCError::NoResponse(id.to_string(), e.to_string()))?
    }

    // Call a method without parameters
    pub async fn call<R: DeserializeOwned>(&self, method: &str) -> JsonRPCResult<R> {
        trace!("Calling method '{}'", method);
        self.send_request(method, None, &Value::Null).await
    }

    // Call a method with parameters
    pub async fn call_with<P: Serialize, R: DeserializeOwned>(&self, method: &str, params: &P) -> JsonRPCResult<R> {
        trace!("Calling method '{}' with params: {}", method, json!(params));
        self.send_request(method, None, params).await
    }

    // Send a request to the server without waiting for the response
    // Fails if the client is offline
    pub async fn notify_with<P: Serialize>(&self, method: &str, params: &P) -> JsonRPCResult<()> {
        trace!("Notifying method '{}' with {}", method, json!(params));
        self.queue_requests(&[], &json!({
            "jsonrpc": JSON_RPC_VERSION,
            "method": method,
            "params": params
        })).await?;

        Ok(())
    }

    // Send a request to the server without waiting for the response
    // Fails if the client is offline
    #[inline]
    pub async fn notify<P: Serialize>(&self, method: &str) -> JsonRPCResult<()> {
        trace!("Notifying method '{}'", method);
        self.notify_with(method, &Value::Null).await
    }

    // Send a request to the server and wait for the response
    // Fails directly if the client is offline
    // The pending entry is never removed here: it is resolved, expired or cleared by the client
    pub(super) async fn send_request<P: Serialize, R: DeserializeOwned>(&self, method: &str, id: Option<usize>, params: &P) -> JsonRPCResult<R> {
        let id = id.unwrap_or_else(|| self.next_id());
        let mut receivers = self.queue_requests(&[(id, method)], &json!({
            "jsonrpc": JSON_RPC_VERSION,
            "method": method,
            "id": id,
            "params": params
        })).await?;
        let receiver = receivers.pop().expect("one receiver per request");

        let response = Self::wait_response(receiver, id).await?;
        if let Some(error) = response.error {
            return Err(JsonRPCError::ServerError {
                code: error.code,
                message: error.message,
                data: error.data.map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
            });
        }

        let result = response.result.unwrap_or(Value::Null);

        serde_json::from_value(result).map_err(|e| e.into())
    }
}