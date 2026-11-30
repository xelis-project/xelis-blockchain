use std::{
    fmt::Debug,
    hash::Hash,
    sync::{atomic::Ordering, Arc},
    time::Duration
};
use anyhow::{Context, Error};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde_json::Value;
use tokio_tungstenite_wasm::{
    WebSocketStream,
    connect,
    Message
};
use log::{debug, error, info, trace, warn};
use crate::{
    rpc::client::{JsonRPCError, JsonRPCResponse, JsonRPCResult},
    tokio::{
        sync::{broadcast, oneshot, Mutex, mpsc, OwnedSemaphorePermit},
        time::sleep,
        spawn_task,
        select
    }
};
use super::{
    events::{is_event_response, EventDispatch},
    utils::with_timeout,
    InternalMessage,
    WebSocketJsonRPCClientImpl
};

// Permits of the connection semaphore
// A connection transition acquires all of them to be exclusive
pub(super) const CONNECTION_PERMITS: u32 = 1 << 16;

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Notify a channel if we lose/gain the connection
    async fn notify_connection_channel(&self, mutex: &Mutex<Option<broadcast::Sender<()>>>) {
        let mut channel = mutex.lock().await;
        if let Some(sender) = channel.as_ref() {
            // Nobody listen anymore, close the channel
            if sender.receiver_count() == 0 {
                *channel = None;
            } else {
                // Notify receivers
                if let Err(e) = sender.send(()) {
                    error!("Error sending event to the request: {:?}", e);
                }
            }
        }
    }

    // Register to a channel
    async fn register_to_connection_channel(&self, mutex: &Mutex<Option<broadcast::Sender<()>>>) -> broadcast::Receiver<()> {
        let mut channel = mutex.lock().await;
        match channel.as_ref() {
            Some(sender) => sender.subscribe(),
            None => {
                let (sender, receiver) = broadcast::channel(1);
                *channel = Some(sender);
                receiver
            }
        }
    }

    // Call this function to be notified by a channel when we lose the connection
    pub async fn on_connection_lost(&self) -> broadcast::Receiver<()> {
        self.register_to_connection_channel(&self.offline_channel).await
    }

    // Call this function to be notified by a channel when we are connected to the server
    pub async fn on_connection(&self) -> broadcast::Receiver<()> {
        self.register_to_connection_channel(&self.online_channel).await
    }

    // Call this function to be notified by a channel when we are trying to reconnect to the server
    pub async fn on_reconnect(&self) -> broadcast::Receiver<()> {
        self.register_to_connection_channel(&self.reconnect_channel).await
    }

    // Should the client try to reconnect to the server if the connection is lost
    pub async fn should_auto_reconnect(&self) -> bool {
        self.delay_auto_reconnect.lock().await.is_some()
    }

    // Set if the client should try to reconnect to the server if the connection is lost
    pub async fn set_auto_reconnect_delay(&self, duration: Option<Duration>) {
        debug!("Setting auto reconnect delay to {:?}", duration);
        let mut reconnect = self.delay_auto_reconnect.lock().await;
        *reconnect = duration;
    }

    // Acquire the connection semaphore exclusively
    // Used for every connection transition (reconnect, resubscribe, clearing)
    pub(super) async fn acquire_connection_exclusive(&self) -> JsonRPCResult<OwnedSemaphorePermit> {
        let permit = Arc::clone(&self.connection)
            .acquire_many_owned(CONNECTION_PERMITS).await
            .context("acquiring connection semaphore exclusively")?;
        Ok(permit)
    }

    // Acquire a shared permit of the connection semaphore
    // Used by subscribe / unsubscribe so they never overlap a connection transition
    pub(super) async fn acquire_connection_shared(&self) -> JsonRPCResult<OwnedSemaphorePermit> {
        let permit = Arc::clone(&self.connection)
            .acquire_owned().await
            .context("acquiring connection semaphore")?;
        Ok(permit)
    }

    // Is the background task still alive
    // If true and we are offline, the subscriptions will be restored once reconnected
    pub(super) async fn has_background_task(&self) -> bool {
        self.background_task.lock().await.is_some()
    }

    // This will stop the task keeping the connection with the node
    pub async fn disconnect(&self) -> Result<(), Error> {
        trace!("disconnect");
        debug!("Disconnecting from the server '{}'", self.target);
        self.set_online(false).await;
        if let Ok(sender) = self.sender.try_lock() {
            let _ = sender.send(InternalMessage::Close);
        }
        let task = self.background_task.lock().await.take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }

        // Clear all data
        // Requests must be cleared first so the pending subscribe / resubscribe
        // fail and release the connection semaphore
        // The queue was dropped with the background task
        self.clear_requests(None).await;
        self.clear_events().await;

        Ok(())
    }

    // Set the online status
    async fn set_online(&self, online: bool) {
        debug!("Setting online status to {}", online);
        let old = self.online.swap(online, Ordering::Relaxed);
        if old != online {
            if online {
                self.notify_connection_channel(&self.online_channel).await;
            } else {
                self.notify_connection_channel(&self.offline_channel).await;
            }
        }
    }

    // Reconnect by starting again the background task
    pub async fn reconnect(self: &Arc<Self>) -> Result<bool, Error> {
        trace!("Reconnect requested: server '{}'", self.target);
        if self.is_online() {
            warn!("Already connected to the server");
            return Ok(false)
        }

        trace!("Reconnecting to the server '{}'", self.target);
        // Hold the connection exclusively until all events are resubscribed
        let permit = self.acquire_connection_exclusive().await?;

        // The auto reconnect may have succeeded while we were waiting
        if self.is_online() {
            debug!("Reconnected by the background task in the meantime");
            return Ok(false)
        }

        {
            let mut lock = self.background_task.lock().await;
            if let Some(handle) = lock.take() {
                trace!("Task was still set while reconnecting, aborting it...");
                handle.abort();
            }
        }
        {
            let (sender, receiver) = mpsc::unbounded_channel();
            let mut lock = self.sender.lock().await;
            *lock = sender;
            drop(lock);

            let zelf = Arc::clone(&self);
            trace!("Starting background task after reconnecting");
            zelf.start_background_task(receiver).await?;
        }

        Arc::clone(&self).spawn_resubscribe_events(permit);

        info!("Reconnected to the server '{}' successfully", self.target);

        Ok(true)
    }

    pub(super) async fn start_background_task(self: Arc<Self>, mut receiver: mpsc::UnboundedReceiver<InternalMessage>) -> Result<(), JsonRPCError> {
        debug!("Starting background task");

        let zelf = Arc::clone(&self);
        let (start_sender, start_receiver) = oneshot::channel();
        let handle = spawn_task("ws-background-task", async move {
            debug!("Starting WS background task");

            let (mut ws, msg) = match with_timeout(zelf.timeout_after, connect(&zelf.target), "connecting WebSocket").await.and_then(|result| result.map_err(JsonRPCError::from)) {
                Ok(ws) => {
                    // Only once connected, so a failed attempt never reports the client online
                    zelf.set_online(true).await;
                    (Some(ws), None)
                },
                Err(e) => {
                    error!("Error while connecting to the server '{}': {:?}", zelf.target, e);
                    (None, Some(e))
                }
            };

            if let Err(e) = start_sender.send(msg) {
                error!("Error while sending the result of the connection attempt to the background task starter: {:?}", e);
                return;
            }

            while let Some(websocket) = ws.take() {
                debug!("Connected to the server '{}'", zelf.target);

                match zelf.background_task(&mut receiver, websocket).await {
                    Ok(()) => {
                        // If we don't have the auto reconnect enabled, we stop here
                        if zelf.delay_auto_reconnect.lock().await.is_none() {
                            debug!("Closing background task because no auto reconnect ");
                            zelf.set_online(false).await;

                            {
                                let mut lock = zelf.background_task.lock().await;
                                *lock = None;
                            }

                            // Do a clean up
                            zelf.clear_requests(Some(&mut receiver)).await;
                            zelf.clear_events().await;

                            return;
                        }
                    },
                    Err(e) => {
                        error!("Error in the WebSocket client background task: {:?}", e);
                    }
                }

                debug!("Connection lost to the server '{}'", zelf.target);
                zelf.set_online(false).await;
                debug!("Connection status set to offline");

                // Clear all pending requests
                zelf.clear_requests(Some(&mut receiver)).await;
                debug!("Requests cleared");

                // retry to connect until we are online or that it got disabled
                loop {
                    let delay = { *zelf.delay_auto_reconnect.lock().await };
                    let Some(auto_reconnect) = delay else {
                        break;
                    };
                    debug!("Reconnecting to the server in {} seconds...", auto_reconnect.as_secs());
                    sleep(auto_reconnect).await;

                    // Notify that we are trying to reconnect
                    zelf.notify_connection_channel(&zelf.reconnect_channel).await;

                    match with_timeout(zelf.timeout_after, connect(&zelf.target), "connecting WebSocket").await.and_then(|result| result.map_err(JsonRPCError::from)) {
                        Ok(websocket) => {
                            // Hold the connection exclusively before going online
                            // so no subscribe can race with the resubscribe below
                            let permit = match zelf.acquire_connection_exclusive().await {
                                Ok(permit) => permit,
                                Err(e) => {
                                    error!("Error while acquiring the connection semaphore: {:?}", e);
                                    break;
                                }
                            };

                            zelf.set_online(true).await;
                            info!("Reconnected to the server '{}'", zelf.target);
                            ws = Some(websocket);

                            // Register all events again
                            Arc::clone(&zelf).spawn_resubscribe_events(permit);

                            break;
                        }
                        Err(e) => {
                            debug!("Error while reconnecting to the server: {:?}", e);
                        }
                    }
                }
            }

            zelf.set_online(false).await;
            {
                let mut lock = zelf.background_task.lock().await;
                *lock = None;
            }
            zelf.clear_requests(Some(&mut receiver)).await;
            zelf.clear_events().await;
            debug!("Events cleared, exiting background task");
        });

        if let Some(e) = start_receiver.await
            .context("waiting on background task to start")? {
                return Err(e.into());
        }

        {
            let mut lock = self.background_task.lock().await;
            if let Some(handle) = lock.take() {
                warn!("Task was still set while starting a new one, aborting it...");
                handle.abort();
            }

            *lock = Some(handle);
        }

        Ok(())
    }

    // Background task that keep alive WS connection
    async fn background_task(self: &Arc<Self>, receiver: &mut mpsc::UnboundedReceiver<InternalMessage>, ws: WebSocketStream) -> Result<(), JsonRPCError> {
        let (mut write, mut read) = ws.split();
        loop {
            select! {
                Some(msg) = receiver.recv() => {
                    match msg {
                        InternalMessage::Send(text) => {
                            with_timeout(self.timeout_after, write.send(Message::Text(text.into())), "writing WebSocket request").await??;
                        },
                        InternalMessage::Close => {
                            debug!("Closing the connection");
                            with_timeout(self.timeout_after, write.close(), "closing WebSocket").await??;
                            break;
                        }
                    }
                },
                res = read.next() => {
                    let Some(res) = res else {
                        debug!("WebSocket receive stream ended");
                        break;
                    };
                    let msg = res?;
                    match msg {
                        Message::Text(text) => {
                            let parsed: Value = serde_json::from_str(&text)?;

                            match parsed {
                                Value::Array(responses) => {
                                    for response in responses {
                                        if let Err(e) = self.process_response_value(response).await {
                                            if matches!(e, JsonRPCError::TimedOut(_) | JsonRPCError::SocketError(_)) {
                                                return Err(e)
                                            }
                                            debug!("Error while processing batch response: {:?}", e);
                                        }
                                    }
                                }
                                value => {
                                    if let Err(e) = self.process_response_value(value).await {
                                        if matches!(e, JsonRPCError::TimedOut(_) | JsonRPCError::SocketError(_)) {
                                            return Err(e)
                                        }
                                        debug!("Error while processing response: {:?}", e);
                                    }
                                }
                            }
                        },
                        Message::Close(_) => {
                            debug!("Received close message from the server");
                            break;
                        },
                        m => {
                            debug!("Received unhandled message: {:?}", m);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    // Route a message received from the server to the event listeners or to the pending request
    async fn process_response_value(self: &Arc<Self>, value: Value) -> JsonRPCResult<()> {
        let mut response: JsonRPCResponse = serde_json::from_value(value)?;
        let Some(id) = response.id else {
            debug!("Received a response without id: {:?}", response);
            return Ok(());
        };

        // Events are notified by the server using the id of the subscribe request.
        // Because the server may notify an event before the subscribe response is received,
        // (or during a resubscribe), we must not consume it as the subscribe response.
        if is_event_response(&response) {
            match self.dispatch_event(id, &mut response).await {
                EventDispatch::Delivered => return Ok(()),
                EventDispatch::NoListeners(event) => {
                    // Nobody is listening anymore, unsubscribe from it
                    debug!("No listener for event {:?} with id {}", event, id);
                    Arc::clone(self).spawn_release_unused_event(event);
                    return Ok(());
                },
                EventDispatch::Unknown => {}
            }
        }

        // send the response to the requester if it matches the ID
        if !self.resolve_request(id, response).await {
            debug!("Received a response with unknown id {}", id);
        }

        Ok(())
    }
}