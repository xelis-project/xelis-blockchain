mod batch;
mod connection;
mod events;
mod request;
mod utils;

#[cfg(test)]
mod tests;

use std::{
    fmt::Debug,
    hash::Hash,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc
    },
    time::Duration
};
use serde::{Deserialize, Serialize};
use crate::{
    tokio::{
        sync::{broadcast, Mutex, mpsc, Semaphore},
        task::JoinHandle
    },
    utils::sanitize_ws_address
};
use connection::CONNECTION_PERMITS;
use events::EventsState;
use request::RequestsState;

use super::JsonRPCError;

pub use batch::{BatchRequest, BatchResponse};
pub use events::EventReceiver;

// It is around a Arc to be shareable easily
// it has a tokio task running in background to handle all incoming messages
pub type WebSocketJsonRPCClient<E> = Arc<WebSocketJsonRPCClientImpl<E>>;

#[derive(Debug, Serialize, Deserialize, Hash, PartialEq, Eq, Clone)]
pub struct NoEvent;

pub enum InternalMessage {
    Send(String),
    Close,
}

pub const DEFAULT_AUTO_RECONNECT: Duration = Duration::from_secs(5);

// A JSON-RPC Client over WebSocket protocol to support events
// It can be used in multi-thread safely because each request/response are linked using the id attribute.
pub struct WebSocketJsonRPCClientImpl<E: Serialize + Hash + Eq + Send + Sync + Clone + 'static> {
    // Queue of the messages to send by the background task
    // It is unbounded because it is fed while holding the requests lock,
    // and it is emptied when the connection is lost
    sender: Mutex<mpsc::UnboundedSender<InternalMessage>>,
    // This is the ID for the next request
    count: AtomicUsize,
    // This contains all pending requests
    requests: Mutex<RequestsState>,
    // All events subscribed with their request id and the channel
    // used to propagate the event to the listeners
    // Both directions are kept behind the same lock to always stay consistent
    events: Mutex<EventsState<E>>,
    // Global semaphore for the connection state (reconnect / online / offline)
    // Connection transitions (reconnect + resubscribe, clearing) take all the permits
    // Subscribe / unsubscribe take one permit so they never overlap a transition
    connection: Arc<Semaphore>,
    // websocket server address
    target: String,
    // delay auto reconnect duration
    delay_auto_reconnect: Mutex<Option<Duration>>,
    // is the client online
    online: AtomicBool,
    // This channel is called when the connection is lost
    offline_channel: Mutex<Option<broadcast::Sender<()>>>,
    // This channel is called each time we connect
    online_channel: Mutex<Option<broadcast::Sender<()>>>,
    // This channel is called each time we try to reconnect
    reconnect_channel: Mutex<Option<broadcast::Sender<()>>>,
    // Background task that keep alive WS connection
    background_task: Mutex<Option<JoinHandle<()>>>,
    // Timeout for a request
    timeout_after: Duration,
}

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Create a new WebSocketJsonRPCClient with the target address
    pub async fn new<T: AsRef<str>>(target: T) -> Result<WebSocketJsonRPCClient<E>, JsonRPCError> {
        Self::with(target, Duration::from_secs(15)).await
    }

    // Create a new WebSocketJsonRPCClient with the target address and timeout
    pub async fn with<T: AsRef<str>>(target: T, timeout_after: Duration) -> Result<WebSocketJsonRPCClient<E>, JsonRPCError> {
        let target = sanitize_ws_address(target.as_ref());

        let (sender, receiver) = mpsc::unbounded_channel();
        let client = Arc::new(WebSocketJsonRPCClientImpl {
            sender: Mutex::new(sender),
            count: AtomicUsize::new(0),
            requests: Mutex::new(RequestsState::new()),
            events: Mutex::new(EventsState::new()),
            connection: Arc::new(Semaphore::new(CONNECTION_PERMITS as usize)),
            target,
            delay_auto_reconnect: Mutex::new(Some(DEFAULT_AUTO_RECONNECT)),
            online: AtomicBool::new(false),
            offline_channel: Mutex::new(None),
            online_channel: Mutex::new(None),
            reconnect_channel: Mutex::new(None),
            background_task: Mutex::new(None),
            timeout_after,
        });

        // Start the background task
        Arc::clone(&client).start_background_task(receiver).await?;

        // Start the task expiring the pending requests
        Self::spawn_requests_sweeper(Arc::downgrade(&client), timeout_after);

        Ok(client)
    }

    // Get the target address
    pub fn get_target(&self) -> &str {
        &self.target
    }

    // Is the client online
    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::Relaxed)
    }

    // Generate a new ID for a JSON-RPC request
    fn next_id(&self) -> usize {
        self.count.fetch_add(1, Ordering::Relaxed)
    }
}