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
        atomic::{AtomicBool, Ordering},
        Arc,
        Mutex as StdMutex,
        PoisonError
    },
    time::Duration
};
use anyhow::Error;
use serde::{Deserialize, Serialize};
use tokio_tungstenite_wasm::connect;
use log::debug;
use crate::{
    tokio::{
        sync::{broadcast, mpsc, oneshot},
        spawn_task
    },
    utils::sanitize_ws_address
};
use connection::{Command, Connection};
use utils::{closed_error, wait_reply, with_timeout};

use super::{JsonRPCError, JsonRPCResult};

pub use batch::{BatchRequest, BatchResponse};
pub use events::EventReceiver;

// It is around a Arc to be shareable easily
// it has a task running in background owning the connection
pub type WebSocketJsonRPCClient<E> = Arc<WebSocketJsonRPCClientImpl<E>>;

#[derive(Debug, Serialize, Deserialize, Hash, PartialEq, Eq, Clone)]
pub struct NoEvent;

pub const DEFAULT_AUTO_RECONNECT: Duration = Duration::from_secs(5);

// Capacity of the connection notifications channels
const NOTIFICATIONS_CAPACITY: usize = 8;

// State shared between the client and its connection task
struct Shared {
    // is the client online
    online: AtomicBool,
    // delay auto reconnect duration
    auto_reconnect_delay: StdMutex<Option<Duration>>,
    // Notified each time we connect
    on_connection: broadcast::Sender<()>,
    // Notified when the connection is lost
    on_connection_lost: broadcast::Sender<()>,
    // Notified each time we try to reconnect
    on_reconnect: broadcast::Sender<()>,
}

impl Shared {
    fn auto_reconnect_delay(&self) -> Option<Duration> {
        *self.auto_reconnect_delay.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// A JSON-RPC Client over WebSocket protocol to support events
// A single task owns the connection, the pending requests and the subscriptions:
// the client sends it commands through a channel and awaits their replies.
pub struct WebSocketJsonRPCClientImpl<E: Serialize + Hash + Eq + Send + Sync + Clone + 'static> {
    // Commands to the connection task
    commands: mpsc::UnboundedSender<Command<E>>,
    // State shared with the connection task
    shared: Arc<Shared>,
    // websocket server address
    target: String,
}

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Create a new WebSocketJsonRPCClient with the target address
    pub async fn new<T: AsRef<str>>(target: T) -> Result<WebSocketJsonRPCClient<E>, JsonRPCError> {
        Self::with(target, Duration::from_secs(15)).await
    }

    // Create a new WebSocketJsonRPCClient with the target address and timeout
    pub async fn with<T: AsRef<str>>(target: T, timeout_after: Duration) -> Result<WebSocketJsonRPCClient<E>, JsonRPCError> {
        let target = sanitize_ws_address(target.as_ref());
        let stream = with_timeout(timeout_after, connect(&target), "connecting WebSocket").await??;

        let shared = Arc::new(Shared {
            online: AtomicBool::new(true),
            auto_reconnect_delay: StdMutex::new(Some(DEFAULT_AUTO_RECONNECT)),
            on_connection: broadcast::channel(NOTIFICATIONS_CAPACITY).0,
            on_connection_lost: broadcast::channel(NOTIFICATIONS_CAPACITY).0,
            on_reconnect: broadcast::channel(NOTIFICATIONS_CAPACITY).0,
        });

        let (commands, receiver) = mpsc::unbounded_channel();
        let connection = Connection::new(target.clone(), timeout_after, Arc::clone(&shared), receiver);
        spawn_task("ws-connection", connection.run(stream));

        Ok(Arc::new(Self {
            commands,
            shared,
            target,
        }))
    }

    // Get the target address
    pub fn get_target(&self) -> &str {
        &self.target
    }

    // Is the client online
    pub fn is_online(&self) -> bool {
        self.shared.online.load(Ordering::SeqCst)
    }

    // Call this function to be notified by a channel when we lose the connection
    pub async fn on_connection_lost(&self) -> broadcast::Receiver<()> {
        self.shared.on_connection_lost.subscribe()
    }

    // Call this function to be notified by a channel when we are connected to the server
    pub async fn on_connection(&self) -> broadcast::Receiver<()> {
        self.shared.on_connection.subscribe()
    }

    // Call this function to be notified by a channel when we are trying to reconnect to the server
    pub async fn on_reconnect(&self) -> broadcast::Receiver<()> {
        self.shared.on_reconnect.subscribe()
    }

    // Should the client try to reconnect to the server if the connection is lost
    pub async fn should_auto_reconnect(&self) -> bool {
        self.shared.auto_reconnect_delay().is_some()
    }

    // Set if the client should try to reconnect to the server if the connection is lost
    pub async fn set_auto_reconnect_delay(&self, duration: Option<Duration>) {
        debug!("Setting auto reconnect delay to {:?}", duration);
        *self.shared.auto_reconnect_delay.lock().unwrap_or_else(PoisonError::into_inner) = duration;
    }

    // Close the connection, the subscriptions are forgotten
    // Nothing is done until `reconnect` is called
    pub async fn disconnect(&self) -> Result<(), Error> {
        debug!("Disconnecting from the server '{}'", self.target);
        let (reply, receiver) = oneshot::channel();
        self.send_command(Command::Disconnect { reply })?;
        receiver.await.map_err(|_| closed_error())?;
        Ok(())
    }

    // Connect again to the server if we are not connected
    // Returns false if we were already connected
    pub async fn reconnect(&self) -> Result<bool, Error> {
        debug!("Reconnect requested: server '{}'", self.target);
        let (reply, receiver) = oneshot::channel();
        self.send_command(Command::Reconnect { reply })?;
        Ok(wait_reply(receiver).await?)
    }

    // Send a command to the connection task
    fn send_command(&self, command: Command<E>) -> JsonRPCResult<()> {
        self.commands.send(command)
            .map_err(|_| closed_error())
    }
}