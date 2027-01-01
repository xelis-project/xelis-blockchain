// The connection task
//
// It owns the WebSocket connection, the pending requests and the events subscriptions.
// The client only sends it commands through a channel and awaits their replies,
// so every state change happens here, one at a time, without any lock.

use std::{
    borrow::Cow,
    collections::HashMap,
    fmt::Debug,
    hash::Hash,
    mem::take,
    sync::{atomic::Ordering, Arc},
    time::Duration
};
use futures_util::{pin_mut, stream::{SplitSink, SplitStream}, SinkExt, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};
use tokio_tungstenite_wasm::{connect, Message, WebSocketStream};
use log::{debug, info, trace, warn};
use crate::{
    api::SubscribeParams,
    rpc::{
        client::{JSON_RPC_VERSION, JsonRPCError, JsonRPCResponse, JsonRPCResult},
        InternalRpcError
    },
    time::Instant,
    tokio::{
        select,
        sync::{broadcast, mpsc, oneshot},
        time::sleep
    }
};
use super::{
    utils::{is_event_response, offline_error, server_error, with_timeout},
    Shared,
    DEFAULT_AUTO_RECONNECT
};

// Maximum interval between two checks of the requests deadlines
const MAX_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
// Minimum interval between two checks of the requests deadlines
const MIN_SWEEP_INTERVAL: Duration = Duration::from_millis(100);

pub(super) type Reply<T> = oneshot::Sender<JsonRPCResult<T>>;

type WebSocketWriter = SplitSink<WebSocketStream, Message>;
type WebSocketReader = SplitStream<WebSocketStream>;

// Commands sent by the client to the connection task
pub(super) enum Command<E> {
    // Send a request and reply with its response
    Request {
        method: String,
        params: Value,
        reply: Reply<JsonRPCResponse>,
    },
    // Send the requests in one batch, each one replied with its response
    Batch {
        requests: Vec<(String, Value, Reply<JsonRPCResponse>)>,
    },
    // Send a request without waiting for its response
    Notify {
        method: String,
        params: Value,
        reply: Reply<()>,
    },
    // Subscribe to an event and reply with a new receiver
    Subscribe {
        event: E,
        capacity: usize,
        reply: Reply<broadcast::Receiver<Value>>,
    },
    // Unsubscribe from the event if it has no receiver anymore
    Release {
        event: E,
        reply: Reply<()>,
    },
    // Is the event subscribed
    HasEvent {
        event: E,
        reply: oneshot::Sender<bool>,
    },
    // Close the connection and forget all the subscriptions
    Disconnect {
        reply: oneshot::Sender<()>,
    },
    // Connect again if we are not connected
    // Replies true once connected, false if we were already connected
    Reconnect {
        reply: Reply<bool>,
    },
}

// A subscribe waiting for the server
struct SubscribeRequest {
    capacity: usize,
    reply: Reply<broadcast::Receiver<Value>>,
}

struct Subscription {
    // ID of the subscribe request, the server notifies the event using it
    id: usize,
    // Channel to propagate the event to its listeners, each one holds a receiver
    sender: broadcast::Sender<Value>,
    // Is the subscribe request waiting for its response
    subscribing: bool,
    // Receivers to give once subscribed
    waiters: Vec<(broadcast::Receiver<Value>, Reply<broadcast::Receiver<Value>>)>,
    // The subscribe failed while it had listeners: subscribe again at this time
    retry_at: Option<Instant>,
}

// A request waiting for its response
enum Pending<E> {
    // Request of a caller
    Call {
        method: String,
        deadline: Instant,
        reply: Reply<JsonRPCResponse>,
    },
    // Subscribe request of an event
    // Replaced once the previous subscription of the server is removed
    Subscribe {
        event: E,
        deadline: Instant,
        replaced: bool,
    },
    // Unsubscribe request of an event
    // When replacing, the event is subscribed again once done
    Unsubscribe {
        event: E,
        deadline: Instant,
        replace: bool,
        reply: Option<Reply<()>>,
    },
}

impl<E> Pending<E> {
    fn deadline(&self) -> Instant {
        match self {
            Self::Call { deadline, .. }
            | Self::Subscribe { deadline, .. }
            | Self::Unsubscribe { deadline, .. } => *deadline,
        }
    }

    // The caller of the request is gone
    fn is_cancelled(&self) -> bool {
        matches!(self, Self::Call { reply, .. } if reply.is_closed())
    }
}

// What to do after handling a command
enum Control {
    Continue,
    Disconnect(oneshot::Sender<()>),
    Reconnect(Reply<bool>),
}

// Why the connection was closed
enum Exit {
    // The connection was lost
    Lost,
    // Disconnect requested
    Disconnect(oneshot::Sender<()>),
    // The client was dropped
    Dropped,
}

pub(super) struct Connection<E> {
    target: String,
    timeout_after: Duration,
    shared: Arc<Shared>,
    commands: mpsc::UnboundedReceiver<Command<E>>,
    // Writer of the current connection, none when offline
    writer: Option<WebSocketWriter>,
    // ID for the next request
    next_id: usize,
    // Requests waiting for their response
    pending: HashMap<usize, Pending<E>>,
    // Events subscribed, also kept while offline to be subscribed again once connected
    subscriptions: HashMap<E, Subscription>,
    // Event of each subscription id
    by_id: HashMap<usize, E>,
    // Events being unsubscribed, with the subscribes received meanwhile
    // They are only sent once the unsubscribe is done, so the server can't process them in the wrong order
    unsubscribing: HashMap<E, Vec<SubscribeRequest>>,
    // Disconnected, or connection lost without auto reconnect:
    // nothing is subscribed until connected again
    stopped: bool,
    // Next check of the requests deadlines
    next_sweep: Instant,
}

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> Connection<E> {
    pub(super) fn new(target: String, timeout_after: Duration, shared: Arc<Shared>, commands: mpsc::UnboundedReceiver<Command<E>>) -> Self {
        Self {
            target,
            timeout_after,
            shared,
            commands,
            writer: None,
            next_id: 0,
            pending: HashMap::new(),
            subscriptions: HashMap::new(),
            by_id: HashMap::new(),
            unsubscribing: HashMap::new(),
            stopped: false,
            next_sweep: Instant::now(),
        }
    }

    // Connect, reply with the result, then run the connection until the client is dropped
    // The WebSocket is created by this task and never leaves it: it is not thread safe in wasm
    pub(super) async fn start(self, ready: Reply<()>) {
        let res = with_timeout(self.timeout_after, connect(&self.target), "connecting WebSocket").await
            .and_then(|res| res.map_err(JsonRPCError::from));
        let stream = match res {
            Ok(stream) => stream,
            Err(e) => {
                ready.send(Err(e)).ok();
                return;
            }
        };

        // Online before replying, so the client is never returned offline
        self.shared.online.store(true, Ordering::SeqCst);
        if ready.send(Ok(())).is_err() {
            debug!("Client dropped while connecting to the server '{}'", self.target);
            return;
        }

        self.run(stream).await
    }

    // Run the connection until the client is dropped
    async fn run(mut self, stream: WebSocketStream) {
        let mut connected = Some((stream, Vec::new()));
        loop {
            if let Some((stream, replies)) = connected.take() {
                match self.run_online(stream, replies).await {
                    Exit::Dropped => return,
                    Exit::Disconnect(reply) => {
                        debug!("Disconnected from the server '{}'", self.target);
                        self.stop();
                        reply.send(()).ok();
                    },
                    Exit::Lost => {
                        debug!("Connection lost to the server '{}'", self.target);
                        if self.shared.auto_reconnect_delay().is_none() {
                            self.stop();
                        }
                    },
                }
            }

            match self.run_offline().await {
                Some(next) => connected = Some(next),
                None => return,
            }
        }
    }

    fn next_id(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn deadline(&self) -> Instant {
        Instant::now() + self.timeout_after
    }

    fn set_online(&self, online: bool) {
        if self.shared.online.swap(online, Ordering::SeqCst) != online {
            let channel = if online { &self.shared.on_connection } else { &self.shared.on_connection_lost };
            // No receiver is not an error
            channel.send(()).ok();
        }
    }

    // Forget all the subscriptions, nothing is subscribed until connected again
    fn stop(&mut self) {
        self.stopped = true;
        self.subscriptions.clear();
        self.by_id.clear();
        for (_, requests) in self.unsubscribing.drain() {
            for request in requests {
                request.reply.send(Err(offline_error())).ok();
            }
        }
    }

    // Connected: handle the commands and the messages of the server until the connection is closed
    async fn run_online(&mut self, stream: WebSocketStream, replies: Vec<Reply<bool>>) -> Exit {
        let (writer, mut reader) = stream.split();
        self.writer = Some(writer);
        self.stopped = false;
        self.set_online(true);
        for reply in replies {
            reply.send(Ok(true)).ok();
        }

        let exit = match self.resubscribe().await {
            Ok(()) => self.online_loop(&mut reader).await,
            Err(e) => {
                debug!("Error while subscribing again to the events: {:?}", e);
                Exit::Lost
            }
        };

        if let Some(mut writer) = self.writer.take() {
            if !matches!(exit, Exit::Lost) {
                if let Err(e) = with_timeout(self.timeout_after, writer.close(), "closing WebSocket").await {
                    debug!("Error while closing the connection: {:?}", e);
                }
            }
        }

        self.set_online(false);
        self.on_connection_closed().await;

        exit
    }

    async fn online_loop(&mut self, reader: &mut WebSocketReader) -> Exit {
        loop {
            let sweep_in = self.next_sweep.saturating_duration_since(Instant::now());
            select! {
                command = self.commands.recv() => {
                    let Some(command) = command else {
                        return Exit::Dropped;
                    };

                    match self.handle_command(command).await {
                        Ok(Control::Continue) => {},
                        Ok(Control::Disconnect(reply)) => return Exit::Disconnect(reply),
                        Ok(Control::Reconnect(reply)) => {
                            reply.send(Ok(false)).ok();
                        },
                        Err(e) => {
                            debug!("Error while sending to the server: {:?}", e);
                            return Exit::Lost;
                        }
                    }
                },
                message = reader.next() => match message {
                    Some(Ok(Message::Text(text))) => {
                        if let Err(e) = self.handle_text(&text).await {
                            debug!("Error while sending to the server: {:?}", e);
                            return Exit::Lost;
                        }
                    },
                    Some(Ok(Message::Close(_))) | None => return Exit::Lost,
                    Some(Err(e)) => {
                        debug!("Error while reading from the server: {:?}", e);
                        return Exit::Lost;
                    },
                    Some(Ok(message)) => trace!("Received unhandled message: {:?}", message),
                },
                _ = sleep(sweep_in) => {
                    if let Err(e) = self.sweep().await {
                        debug!("Error while sending to the server: {:?}", e);
                        return Exit::Lost;
                    }
                },
            }
        }
    }

    // Offline: wait for the next connection attempt while handling the commands
    // Returns the new connection, or none if the client was dropped
    async fn run_offline(&mut self) -> Option<(WebSocketStream, Vec<Reply<bool>>)> {
        let mut replies = Vec::new();
        loop {
            // Wait for the auto reconnect delay or a reconnect request
            let attempt_at = match self.shared.auto_reconnect_delay() {
                Some(delay) if !self.stopped => Some(Instant::now() + delay),
                _ => None,
            };

            while replies.is_empty() {
                let wait = attempt_at.map(|at| at.saturating_duration_since(Instant::now()));
                select! {
                    command = self.commands.recv() => {
                        match self.handle_command(command?).await {
                            Ok(Control::Reconnect(reply)) => replies.push(reply),
                            Ok(Control::Disconnect(reply)) => {
                                self.stop();
                                reply.send(()).ok();
                            },
                            // Nothing is sent while offline
                            Ok(Control::Continue) | Err(_) => {},
                        }
                    },
                    _ = sleep(wait.unwrap_or_default()), if wait.is_some() => break,
                }
            }

            // The auto reconnect may have been disabled meanwhile
            if replies.is_empty() && self.shared.auto_reconnect_delay().is_none() {
                self.stop();
                continue;
            }

            self.shared.on_reconnect.send(()).ok();
            match self.connect(&mut replies).await? {
                Some(Ok(stream)) => {
                    info!("Connected to the server '{}'", self.target);
                    return Some((stream, replies));
                },
                Some(Err(e)) => {
                    debug!("Error while connecting to the server '{}': {:?}", self.target, e);
                    for reply in replies.drain(..) {
                        reply.send(Err(JsonRPCError::ConnectionError(e.to_string()))).ok();
                    }
                },
                // Disconnect requested during the attempt
                None => {},
            }
        }
    }

    // Try to connect while handling the commands
    // Returns none if the client was dropped, or Some(None) if a disconnect cancelled the attempt
    async fn connect(&mut self, replies: &mut Vec<Reply<bool>>) -> Option<Option<JsonRPCResult<WebSocketStream>>> {
        let target = self.target.clone();
        let timeout_after = self.timeout_after;
        let attempt = async move {
            with_timeout(timeout_after, connect(&target), "connecting WebSocket").await
                .and_then(|res| res.map_err(JsonRPCError::from))
        };
        pin_mut!(attempt);

        loop {
            select! {
                res = &mut attempt => return Some(Some(res)),
                command = self.commands.recv() => {
                    match self.handle_command(command?).await {
                        Ok(Control::Reconnect(reply)) => replies.push(reply),
                        Ok(Control::Disconnect(reply)) => {
                            self.stop();
                            reply.send(()).ok();
                            for reply in replies.drain(..) {
                                reply.send(Err(JsonRPCError::ConnectionError("disconnect requested".into()))).ok();
                            }
                            return Some(None);
                        },
                        Ok(Control::Continue) | Err(_) => {},
                    }
                },
            }
        }
    }

    // Handle a command of the client
    // An error means the connection is lost
    async fn handle_command(&mut self, command: Command<E>) -> JsonRPCResult<Control> {
        match command {
            Command::Request { method, params, reply } => {
                if self.writer.is_none() {
                    reply.send(Err(offline_error())).ok();
                    return Ok(Control::Continue);
                }

                let id = self.next_id();
                let deadline = self.deadline();
                let message = request_message(Some(id), &method, &params);
                self.pending.insert(id, Pending::Call { method, deadline, reply });
                self.write(message).await?;
            },
            Command::Batch { requests } => {
                if self.writer.is_none() {
                    for (_, _, reply) in requests {
                        reply.send(Err(offline_error())).ok();
                    }
                    return Ok(Control::Continue);
                }

                let mut messages = Vec::with_capacity(requests.len());
                for (method, params, reply) in requests {
                    let id = self.next_id();
                    let deadline = self.deadline();
                    messages.push(request_message(Some(id), &method, &params));
                    self.pending.insert(id, Pending::Call { method, deadline, reply });
                }
                self.write(Value::Array(messages)).await?;
            },
            Command::Notify { method, params, reply } => {
                if self.writer.is_none() {
                    reply.send(Err(offline_error())).ok();
                    return Ok(Control::Continue);
                }

                if let Err(e) = self.write(request_message(None, &method, &params)).await {
                    reply.send(Err(JsonRPCError::ConnectionError(e.to_string()))).ok();
                    return Err(e);
                }
                reply.send(Ok(())).ok();
            },
            Command::Subscribe { event, capacity, reply } => {
                self.subscribe(event, SubscribeRequest { capacity, reply }).await?;
            },
            Command::Release { event, reply } => {
                self.release(event, Some(reply)).await?;
            },
            Command::HasEvent { event, reply } => {
                reply.send(self.subscriptions.contains_key(&event)).ok();
            },
            Command::Disconnect { reply } => return Ok(Control::Disconnect(reply)),
            Command::Reconnect { reply } => return Ok(Control::Reconnect(reply)),
        }

        Ok(Control::Continue)
    }

    // Handle a text message of the server
    async fn handle_text(&mut self, text: &str) -> JsonRPCResult<()> {
        let value: Value = match serde_json::from_str(text) {
            Ok(value) => value,
            Err(e) => {
                debug!("Invalid JSON received from the server: {:?}", e);
                return Ok(());
            }
        };

        match value {
            Value::Array(responses) => {
                for response in responses {
                    self.handle_response(response).await?;
                }
            },
            response => self.handle_response(response).await?,
        }

        Ok(())
    }

    // Route a message of the server to the event listeners or to its pending request
    async fn handle_response(&mut self, value: Value) -> JsonRPCResult<()> {
        let mut response: JsonRPCResponse = match serde_json::from_value(value) {
            Ok(response) => response,
            Err(e) => {
                debug!("Invalid response received from the server: {:?}", e);
                return Ok(());
            }
        };

        let Some(id) = response.id else {
            debug!("Received a response without id: {:?}", response);
            return Ok(());
        };

        // Events are notified using the id of the subscribe request, even before its response:
        // an event result is always an object containing the event name
        if is_event_response(&response) {
            if let Some(event) = self.by_id.get(&id).cloned() {
                let value = response.result.take().unwrap_or_default();
                return self.dispatch(event, value).await;
            }
        }

        match self.pending.remove(&id) {
            Some(Pending::Call { reply, .. }) => {
                reply.send(Ok(response)).ok();
            },
            Some(Pending::Subscribe { event, replaced, .. }) => self.on_subscribe_response(event, id, replaced, response).await?,
            Some(Pending::Unsubscribe { event, replace, reply, .. }) => self.on_unsubscribe_response(event, replace, reply, response).await?,
            None => debug!("Received a response with unknown id {}", id),
        }

        Ok(())
    }

    // Propagate the event to its listeners
    async fn dispatch(&mut self, event: E, value: Value) -> JsonRPCResult<()> {
        let Some(subscription) = self.subscriptions.get(&event) else {
            return Ok(());
        };

        if subscription.sender.send(value).is_err() {
            debug!("No listener for event {:?}", event);
            self.release(event, None).await?;
        }

        Ok(())
    }

    // Subscribe a listener to the event
    async fn subscribe(&mut self, event: E, request: SubscribeRequest) -> JsonRPCResult<()> {
        if self.stopped {
            request.reply.send(Err(offline_error())).ok();
            return Ok(());
        }

        // Already subscribed or being subscribed: share its channel
        if let Some(subscription) = self.subscriptions.get_mut(&event) {
            let receiver = subscription.sender.subscribe();
            if subscription.subscribing {
                subscription.waiters.push((receiver, request.reply));
            } else {
                request.reply.send(Ok(receiver)).ok();
            }
            return Ok(());
        }

        // Being unsubscribed: subscribe again once done
        if let Some(requests) = self.unsubscribing.get_mut(&event) {
            requests.push(request);
            return Ok(());
        }

        self.new_subscription(event, vec![request]).await
    }

    // Create the subscription of the event for these requests
    // Offline, it is registered and subscribed once connected
    async fn new_subscription(&mut self, event: E, requests: Vec<SubscribeRequest>) -> JsonRPCResult<()> {
        let capacity = requests.iter().map(|request| request.capacity).max().unwrap_or(1).max(1);
        let (sender, _) = broadcast::channel(capacity);
        let id = self.next_id();
        let waiters = requests.into_iter()
            .map(|request| (sender.subscribe(), request.reply))
            .collect();

        self.by_id.insert(id, event.clone());
        self.subscriptions.insert(event.clone(), Subscription { id, sender, subscribing: false, waiters, retry_at: None });

        if self.writer.is_some() {
            self.send_subscribe(event, false).await
        } else {
            debug!("Offline, event {:?} will be subscribed once connected", event);
            self.subscribed(&event);
            Ok(())
        }
    }

    // Send the subscribe request of the event
    async fn send_subscribe(&mut self, event: E, replaced: bool) -> JsonRPCResult<()> {
        let Some(subscription) = self.subscriptions.get_mut(&event) else {
            return Ok(());
        };

        subscription.subscribing = true;
        subscription.retry_at = None;
        let id = subscription.id;
        let message = request_message(Some(id), "subscribe", &json!(SubscribeParams { notify: Cow::Borrowed(&event) }));
        let deadline = self.deadline();
        self.pending.insert(id, Pending::Subscribe { event, deadline, replaced });
        self.write(message).await
    }

    // The event is subscribed: give their receivers to the waiting listeners
    fn subscribed(&mut self, event: &E) {
        if let Some(subscription) = self.subscriptions.get_mut(event) {
            subscription.subscribing = false;
            for (receiver, reply) in take(&mut subscription.waiters) {
                reply.send(Ok(receiver)).ok();
            }
        }
    }

    // The subscribe failed
    // With listeners already holding a receiver, the channel stays open and it is subscribed
    // again later, until the client is stopped or nobody listens to it anymore
    // Otherwise, the subscription is removed and its waiting listeners get the error
    fn subscription_failed(&mut self, event: &E, error: impl Fn() -> JsonRPCError) {
        let Some(subscription) = self.subscriptions.get_mut(event) else {
            return;
        };

        if subscription.sender.receiver_count() > subscription.waiters.len() {
            let delay = self.shared.auto_reconnect_delay().unwrap_or(DEFAULT_AUTO_RECONNECT);
            debug!("Event {:?} will be subscribed again in {:?}", event, delay);
            subscription.retry_at = Some(Instant::now() + delay);
            self.subscribed(event);
            return;
        }

        if let Some(subscription) = self.subscriptions.remove(event) {
            self.by_id.remove(&subscription.id);
            for (_, reply) in subscription.waiters {
                reply.send(Err(error())).ok();
            }
        }
    }

    async fn on_subscribe_response(&mut self, event: E, id: usize, replaced: bool, response: JsonRPCResponse) -> JsonRPCResult<()> {
        // A response of a previous subscription
        if !self.subscriptions.get(&event).is_some_and(|subscription| subscription.id == id) {
            return Ok(());
        }

        match response.error {
            None => self.subscribed(&event),
            // The server still has a previous subscription of this event: replace it, only once
            Some(error) if !replaced && error.code == InternalRpcError::EventAlreadySubscribed.get_code() => {
                debug!("Event {:?} already subscribed on the server, replacing it", event);
                self.send_unsubscribe(event, true, None).await?;
            },
            Some(error) => {
                warn!("Error while subscribing to event {:?}: {}", event, error.message);
                self.subscription_failed(&event, || server_error(&error));
            },
        }

        Ok(())
    }

    // Unsubscribe from the event if it has no receiver anymore
    // A listener of another caller keeps it subscribed
    async fn release(&mut self, event: E, reply: Option<Reply<()>>) -> JsonRPCResult<()> {
        // A subscription waiting for its response is released once subscribed
        let unused = self.subscriptions.get(&event)
            .is_some_and(|subscription| !subscription.subscribing && subscription.sender.receiver_count() == 0);

        if !unused {
            if let Some(reply) = reply {
                reply.send(Ok(())).ok();
            }
            return Ok(());
        }

        if let Some(subscription) = self.subscriptions.remove(&event) {
            self.by_id.remove(&subscription.id);
        }

        debug!("Event {:?} has no listener anymore, unsubscribing", event);
        if self.writer.is_some() {
            self.unsubscribing.insert(event.clone(), Vec::new());
            self.send_unsubscribe(event, false, reply).await
        } else {
            // Offline: the server session is already gone
            if let Some(reply) = reply {
                reply.send(Ok(())).ok();
            }
            Ok(())
        }
    }

    async fn send_unsubscribe(&mut self, event: E, replace: bool, reply: Option<Reply<()>>) -> JsonRPCResult<()> {
        let id = self.next_id();
        let message = request_message(Some(id), "unsubscribe", &json!(SubscribeParams { notify: Cow::Borrowed(&event) }));
        let deadline = self.deadline();
        self.pending.insert(id, Pending::Unsubscribe { event, deadline, replace, reply });
        self.write(message).await
    }

    async fn on_unsubscribe_response(&mut self, event: E, replace: bool, reply: Option<Reply<()>>, response: JsonRPCResponse) -> JsonRPCResult<()> {
        if replace {
            // The previous subscription is removed, subscribe again
            if self.subscriptions.get(&event).is_some_and(|subscription| subscription.subscribing) {
                self.send_subscribe(event, true).await?;
            }
            return Ok(());
        }

        if let Some(reply) = reply {
            let res = match response.error {
                // Not subscribed on the server is fine too
                Some(error) if error.code != InternalRpcError::EventNotSubscribed.get_code() => Err(server_error(&error)),
                _ => Ok(()),
            };
            reply.send(res).ok();
        }

        self.unsubscribed(event).await
    }

    // The event is unsubscribed: subscribe the listeners received meanwhile
    async fn unsubscribed(&mut self, event: E) -> JsonRPCResult<()> {
        match self.unsubscribing.remove(&event) {
            Some(requests) if !requests.is_empty() => self.new_subscription(event, requests).await,
            _ => Ok(()),
        }
    }

    // Connected again: subscribe to all the events kept
    async fn resubscribe(&mut self) -> JsonRPCResult<()> {
        let events: Vec<E> = self.subscriptions.keys().cloned().collect();
        for event in events {
            debug!("Subscribing again to event {:?}", event);
            self.send_subscribe(event, false).await?;
        }

        Ok(())
    }

    // Periodic check of the requests deadlines and of the subscriptions to retry
    async fn sweep(&mut self) -> JsonRPCResult<()> {
        let now = Instant::now();
        self.next_sweep = now + self.timeout_after.clamp(MIN_SWEEP_INTERVAL, MAX_SWEEP_INTERVAL);

        self.expire_requests(now).await?;
        self.retry_subscriptions(now).await
    }

    // Subscribe again to the events whose subscribe failed
    // An event nobody listens to anymore is released instead
    async fn retry_subscriptions(&mut self, now: Instant) -> JsonRPCResult<()> {
        let events: Vec<(E, bool)> = self.subscriptions.iter()
            .filter(|(_, subscription)| subscription.retry_at.is_some_and(|at| at <= now))
            .map(|(event, subscription)| (event.clone(), subscription.sender.receiver_count() > 0))
            .collect();

        for (event, listened) in events {
            if listened {
                debug!("Retrying to subscribe to event {:?}", event);
                self.send_subscribe(event, false).await?;
            } else {
                self.release(event, None).await?;
            }
        }

        Ok(())
    }

    // Fail the requests that reached their deadline and forget the ones whose caller is gone
    async fn expire_requests(&mut self, now: Instant) -> JsonRPCResult<()> {
        let expired: Vec<usize> = self.pending.iter()
            .filter(|(_, pending)| pending.deadline() <= now || pending.is_cancelled())
            .map(|(id, _)| *id)
            .collect();

        for id in expired {
            match self.pending.remove(&id) {
                Some(Pending::Call { method, deadline, reply }) => {
                    if deadline <= now {
                        reply.send(Err(JsonRPCError::TimedOut(method))).ok();
                    }
                },
                Some(Pending::Subscribe { event, .. }) => {
                    warn!("Subscribe to event {:?} timed out", event);
                    self.subscription_failed(&event, || JsonRPCError::TimedOut(format!("subscribe {:?}", event)));
                },
                Some(Pending::Unsubscribe { event, replace, reply, .. }) => {
                    if replace {
                        self.subscription_failed(&event, || JsonRPCError::TimedOut(format!("unsubscribe {:?}", event)));
                    } else {
                        if let Some(reply) = reply {
                            reply.send(Err(JsonRPCError::TimedOut(format!("unsubscribe {:?}", event)))).ok();
                        }
                        self.unsubscribed(event).await?;
                    }
                },
                None => {},
            }
        }

        Ok(())
    }

    // The connection is closed: fail the pending requests and keep the subscriptions for the next one
    async fn on_connection_closed(&mut self) {
        for (_, pending) in self.pending.drain() {
            match pending {
                Pending::Call { reply, .. } => {
                    reply.send(Err(JsonRPCError::ConnectionError("connection lost".into()))).ok();
                },
                // The server session is gone with its subscriptions
                Pending::Unsubscribe { reply: Some(reply), .. } => {
                    reply.send(Ok(())).ok();
                },
                Pending::Unsubscribe { reply: None, .. } | Pending::Subscribe { .. } => {},
            }
        }

        // They are registered and will be subscribed once connected
        let events: Vec<E> = self.subscriptions.keys().cloned().collect();
        for event in events {
            self.subscribed(&event);
        }

        for (event, requests) in take(&mut self.unsubscribing) {
            if !requests.is_empty() {
                // Offline, nothing is sent
                if let Err(e) = self.new_subscription(event, requests).await {
                    debug!("Error while registering a subscription: {:?}", e);
                }
            }
        }
    }

    // Send a message to the server
    async fn write(&mut self, message: Value) -> JsonRPCResult<()> {
        let Some(writer) = self.writer.as_mut() else {
            return Err(offline_error());
        };

        with_timeout(self.timeout_after, writer.send(Message::Text(message.to_string().into())), "writing WebSocket message").await??;
        Ok(())
    }
}

// Build a JSON-RPC request, without id for a notification
fn request_message(id: Option<usize>, method: &str, params: &Value) -> Value {
    match id {
        Some(id) => json!({ "jsonrpc": JSON_RPC_VERSION, "id": id, "method": method, "params": params }),
        None => json!({ "jsonrpc": JSON_RPC_VERSION, "method": method, "params": params }),
    }
}