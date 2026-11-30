use std::{
    borrow::Cow,
    collections::HashMap,
    fmt::Debug,
    future::Future,
    hash::Hash,
    marker::PhantomData,
    sync::Arc
};
use anyhow::{Context, Error};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use log::{debug, error, info, trace, warn};
use crate::{
    api::SubscribeParams,
    rpc::{
        client::{JsonRPCError, JsonRPCResponse, JsonRPCResult},
        InternalRpcError
    },
    tokio::{
        sync::{broadcast, OwnedSemaphorePermit, Semaphore},
        spawn_task
    }
};
use super::{utils::is_server_error, WebSocketJsonRPCClientImpl};

// Number of attempts to resubscribe to an event after a reconnection
const RESUBSCRIBE_ATTEMPTS: usize = 3;

// EventReceiver allows to get the event value parsed directly
pub struct EventReceiver<T: DeserializeOwned> {
    inner: broadcast::Receiver<Value>,
    _phantom: PhantomData<T>
}

impl<T: DeserializeOwned> EventReceiver<T> {
    pub fn new(inner: broadcast::Receiver<Value>) -> Self {
        Self {
            inner,
            _phantom: PhantomData
        }
    }

    // Get the next event
    // if we lagged behind, we will catch up
    // If you don't want to miss any event, you should create a queue to store them
    // or an unbounded channel
    pub async fn next(&mut self) -> Result<T, Error> {
        let mut res = self.inner.recv().await;
        // If we lagged behind, we need to catch up
        while let Err(e) = res {
            match e {
                broadcast::error::RecvError::Lagged(i) => {
                    warn!("EventReceiver lagged {i} behind, catching up...");
                    res = self.inner.recv().await;
                }
                e => return Err(e.into())
            };
        }

        let value = res?;
        Ok(serde_json::from_value(value)?)
    }
}

struct EventSubscription {
    // ID used in the subscribe request, the server notifies the event using it
    id: usize,
    // Channel to propagate the event to all the listeners
    // Each listener holds a receiver, so the subscription is used
    // as long as the channel has receivers
    sender: broadcast::Sender<Value>,
}

// All events subscribed with their request id
// Both directions are kept together to always stay consistent
pub(super) struct EventsState<E> {
    by_event: HashMap<E, EventSubscription>,
    by_id: HashMap<usize, E>,
    // Lock per event, so only one subscribe / unsubscribe request
    // for the same event is in flight at a time
    // Without it, the server could process an unsubscribe before
    // the subscribe it should cancel, and keep an orphan subscription
    operations: HashMap<E, Arc<Semaphore>>,
}

impl<E: Hash + Eq + Clone> EventsState<E> {
    pub(super) fn new() -> Self {
        Self {
            by_event: HashMap::new(),
            by_id: HashMap::new(),
            operations: HashMap::new(),
        }
    }

    // Number of events locks currently kept
    #[cfg(test)]
    pub(super) fn operations_count(&self) -> usize {
        self.operations.len()
    }

    // Number of receivers of the event, zero if not subscribed
    #[cfg(test)]
    pub(super) fn receiver_count(&self, event: &E) -> usize {
        self.by_event.get(event).map_or(0, |sub| sub.sender.receiver_count())
    }

    fn insert(&mut self, event: E, id: usize, sender: broadcast::Sender<Value>) {
        if let Some(old) = self.by_event.insert(event.clone(), EventSubscription { id, sender }) {
            self.by_id.remove(&old.id);
        }
        self.by_id.insert(id, event);
    }

    fn is_registered(&self, event: &E, id: usize) -> bool {
        self.by_event.get(event).is_some_and(|sub| sub.id == id)
    }

    fn remove_by_id(&mut self, id: usize) -> Option<(E, EventSubscription)> {
        let event = self.by_id.remove(&id)?;
        let sub = self.by_event.remove(&event)?;
        Some((event, sub))
    }

    fn remove_by_event(&mut self, event: &E) -> Option<EventSubscription> {
        let sub = self.by_event.remove(event)?;
        self.by_id.remove(&sub.id);
        Some(sub)
    }

    fn clear(&mut self) {
        self.by_event.clear();
        self.by_id.clear();
    }
}

pub(super) enum EventDispatch<E> {
    // The event was propagated to the listeners
    Delivered,
    // Nobody is listening anymore
    NoListeners(E),
    // No subscription is linked to this id
    Unknown,
}

// Check if the response is an event notification
// An event result is always an object containing the event name
pub(super) fn is_event_response(response: &JsonRPCResponse) -> bool {
    response.error.is_none()
        && matches!(&response.result, Some(Value::Object(map)) if map.contains_key("event"))
}

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Verify if we already subscribed to this event or not
    pub async fn has_event(&self, event: &E) -> bool {
        let events = self.events.lock().await;
        events.by_event.contains_key(event)
    }

    // Run an operation on the server for this event while holding its lock
    // The connection permit must be acquired before, otherwise a connection
    // transition waiting for all the permits could deadlock with us
    async fn with_event_lock<T>(&self, event: &E, operation: impl Future<Output = T>) -> JsonRPCResult<T> {
        let lock = {
            let mut events = self.events.lock().await;
            Arc::clone(events.operations.entry(event.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(1))))
        };

        let permit = Arc::clone(&lock).acquire_owned().await
            .context("acquiring event lock")?;
        let res = operation.await;
        drop(permit);

        // Forget the lock if nobody else is using it (the map and us)
        let mut events = self.events.lock().await;
        if Arc::strong_count(&lock) == 2 {
            events.operations.remove(event);
        }

        Ok(res)
    }

    // Subscribe to an event
    // Capacity represents the number of events that can be stored in the channel
    // Each call returns a new receiver: the event stays subscribed as long as a receiver is alive
    // If the event is already subscribed, a new receiver on the same channel is returned
    // If the event is being subscribed, we wait for it and share its channel if it succeeded
    // If the client is offline but will reconnect, the event is subscribed once reconnected
    pub async fn subscribe_event_raw(&self, event: E, capacity: usize) -> JsonRPCResult<broadcast::Receiver<Value>> {
        trace!("Subscribing to event {:?}", event);
        let _permit = self.acquire_connection_shared().await?;
        self.with_event_lock(&event, self.subscribe_event_locked(&event, capacity)).await?
    }

    async fn subscribe_event_locked(&self, event: &E, capacity: usize) -> JsonRPCResult<broadcast::Receiver<Value>> {
        // Returns a Receiver for this event if already registered
        // Otherwise, register the channel before sending the request so we don't lose
        // any event notified before / right after the subscribe response
        let (id, receiver) = {
            let mut events = self.events.lock().await;
            if let Some(sub) = events.by_event.get(event) {
                return Ok(sub.sender.subscribe());
            }

            let id = self.next_id();
            let (sender, receiver) = broadcast::channel(capacity.max(1));
            events.insert(event.clone(), id, sender);
            (id, receiver)
        };

        // Offline: the resubscribe done after the reconnection will register it
        if !self.is_online() {
            if self.has_background_task().await {
                debug!("Client offline, event {:?} will be subscribed once reconnected", event);
                return Ok(receiver);
            }

            self.events.lock().await.remove_by_id(id);
            return Err(JsonRPCError::ConnectionError("client is offline".into()));
        }

        // Send it to the server
        if let Err(e) = self.subscribe_on_server(event, id).await {
            // Connection lost meanwhile, it will be resubscribed once reconnected
            if !self.is_online() && self.has_background_task().await {
                debug!("Connection lost while subscribing to event {:?}, it will be subscribed once reconnected", event);
                return Ok(receiver);
            }

            self.events.lock().await.remove_by_id(id);
            return Err(e);
        }

        Ok(receiver)
    }

    // Subscribe to an event with typed receiver
    pub async fn subscribe_event<T: DeserializeOwned>(&self, event: E, capacity: usize) -> JsonRPCResult<EventReceiver<T>> {
        let receiver = self.subscribe_event_raw(event, capacity).await?;
        Ok(EventReceiver::new(receiver))
    }

    // Unsubscribe from the event if it has no receiver anymore
    // It is safe to call it at any time: an event still listened is kept
    pub async fn release_unused_event(&self, event: &E) -> JsonRPCResult<()> {
        let _permit = self.acquire_connection_shared().await?;
        self.with_event_lock(event, async {
            {
                let mut events = self.events.lock().await;
                let Some(sub) = events.by_event.get(event) else {
                    return Ok(());
                };

                // A new receiver can't be created meanwhile: subscribing requires the event lock
                if sub.sender.receiver_count() > 0 {
                    trace!("Event {:?} is still listened, keeping it", event);
                    return Ok(());
                }

                events.remove_by_event(event);
            }

            debug!("Event {:?} has no listener anymore, unsubscribing", event);
            self.unsubscribe_on_server(event).await
        }).await?
    }

    // Unsubscribe from an event whose notification found no receiver
    // This must be spawned as the requests are processed by the background task
    pub(super) fn spawn_release_unused_event(self: Arc<Self>, event: E) {
        spawn_task("ws-release-unused-event", async move {
            if let Err(e) = self.release_unused_event(&event).await {
                debug!("Error while releasing the unused event {:?}: {:?}", event, e);
            }
        });
    }

    // Send the unsubscribe request to the server
    // Nothing to do if we are offline: the server session is already gone
    async fn unsubscribe_on_server(&self, event: &E) -> JsonRPCResult<()> {
        if !self.is_online() {
            return Ok(());
        }

        match self.send_request::<_, bool>("unsubscribe", None, &SubscribeParams { notify: Cow::Borrowed(event) }).await {
            Ok(_) => Ok(()),
            Err(e) if is_server_error(&e, InternalRpcError::EventNotSubscribed) => Ok(()),
            // Connection lost meanwhile, the server session is gone
            Err(_) if !self.is_online() => Ok(()),
            Err(e) => Err(e)
        }
    }

    // resubscribe to all events because of a reconnection
    // This must be spawned as the requests are processed by the background task
    // The exclusive permit is held until all events are restored, so no subscribe / unsubscribe
    // can be done concurrently
    pub(super) fn spawn_resubscribe_events(self: Arc<Self>, permit: OwnedSemaphorePermit) {
        trace!("Resubscribe events requested");
        spawn_task("resubscribe-events", async move {
            let _permit = permit;

            let events: Vec<(E, usize)> = {
                let state = self.events.lock().await;
                state.by_event.iter()
                    .map(|(event, sub)| (event.clone(), sub.id))
                    .collect()
            };

            for (event, id) in events {
                // It may have been removed because nobody listen anymore
                if !self.events.lock().await.is_registered(&event, id) {
                    continue;
                }

                debug!("Resubscribing to event {:?} with id {}", event, id);
                let mut attempt = 0;
                loop {
                    // Connection lost again, the next reconnection will resubscribe everything
                    if !self.is_online() {
                        debug!("Connection lost while resubscribing to events, stopping");
                        return;
                    }

                    attempt += 1;
                    match self.subscribe_on_server(&event, id).await {
                        Ok(()) => break,
                        Err(e) if attempt < RESUBSCRIBE_ATTEMPTS => {
                            warn!("Error while resubscribing to event {:?} with id {} (attempt {}/{}): {:?}", event, id, attempt, RESUBSCRIBE_ATTEMPTS, e);
                        },
                        Err(e) => {
                            error!("Failed to resubscribe to event {:?} with id {}: {:?}", event, id, e);
                            if self.is_online() {
                                // Close the channel so the listeners are notified
                                // instead of waiting forever for an event that will never come
                                self.events.lock().await.remove_by_id(id);
                            }
                            break;
                        }
                    }
                }
            }

            info!("Resubscribed to all events");
        });
    }

    // Send the subscribe request to the server for the given event and id
    // If the server still has a previous subscription for it, it is replaced
    async fn subscribe_on_server(&self, event: &E, id: usize) -> JsonRPCResult<()> {
        let params = SubscribeParams {
            notify: Cow::Borrowed(event)
        };

        match self.send_request::<_, bool>("subscribe", Some(id), &params).await {
            Ok(_) => Ok(()),
            Err(e) if is_server_error(&e, InternalRpcError::EventAlreadySubscribed) => {
                debug!("Event {:?} already subscribed on the server, replacing it", event);
                if let Err(e) = self.send_request::<_, bool>("unsubscribe", None, &params).await {
                    if !is_server_error(&e, InternalRpcError::EventNotSubscribed) {
                        return Err(e);
                    }
                }

                self.send_request::<_, bool>("subscribe", Some(id), &params).await
                    .map(|_| ())
            },
            Err(e) => Err(e)
        }
    }

    // Propagate the event to its listeners
    pub(super) async fn dispatch_event(&self, id: usize, response: &mut JsonRPCResponse) -> EventDispatch<E> {
        let events = self.events.lock().await;
        let Some(event) = events.by_id.get(&id) else {
            return EventDispatch::Unknown;
        };

        let Some(sub) = events.by_event.get(event) else {
            return EventDispatch::Unknown;
        };

        let value = response.result.take().unwrap_or_default();
        if sub.sender.send(value).is_ok() {
            return EventDispatch::Delivered;
        }

        // No receiver left, it is unsubscribed unless a listener subscribes again meanwhile
        EventDispatch::NoListeners(event.clone())
    }

    // Clear all events
    // Because they are all channels, they will returns error to the caller
    // Pending requests must be cleared before, otherwise we may wait on
    // a subscribe holding the connection semaphore until it times out
    pub(super) async fn clear_events(&self) {
        trace!("Clearing all events");
        let _permit = match self.acquire_connection_exclusive().await {
            Ok(permit) => Some(permit),
            Err(e) => {
                error!("Error while acquiring the connection semaphore to clear events: {:?}", e);
                None
            }
        };

        let mut events = self.events.lock().await;
        events.clear();
    }
}