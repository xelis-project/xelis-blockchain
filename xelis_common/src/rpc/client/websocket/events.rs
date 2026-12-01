use std::{fmt::Debug, hash::Hash, marker::PhantomData};
use anyhow::Error;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use log::{trace, warn};
use crate::{
    rpc::client::JsonRPCResult,
    tokio::sync::{broadcast, oneshot}
};
use super::{
    connection::Command,
    utils::wait_reply,
    WebSocketJsonRPCClientImpl
};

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

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Verify if we already subscribed to this event or not
    pub async fn has_event(&self, event: &E) -> bool {
        let (reply, receiver) = oneshot::channel();
        if self.send_command(Command::HasEvent { event: event.clone(), reply }).is_err() {
            return false;
        }

        receiver.await.unwrap_or(false)
    }

    // Subscribe to an event
    // Capacity represents the number of events that can be stored in the channel
    // Each call returns a new receiver: the event stays subscribed as long as a receiver is alive
    // If the event is already subscribed (or being subscribed), a receiver on the same channel is returned
    // If the client is offline but will reconnect, the event is subscribed once reconnected
    // The receiver stays open until the client is stopped (disconnected, or connection lost without auto reconnect):
    // if subscribing again after a reconnection fails, it is retried meanwhile, as long as someone listens to it
    pub async fn subscribe_event_raw(&self, event: E, capacity: usize) -> JsonRPCResult<broadcast::Receiver<Value>> {
        trace!("Subscribing to event {:?}", event);
        let (reply, receiver) = oneshot::channel();
        self.send_command(Command::Subscribe { event, capacity, reply })?;
        wait_reply(receiver).await
    }

    // Subscribe to an event with typed receiver
    pub async fn subscribe_event<T: DeserializeOwned>(&self, event: E, capacity: usize) -> JsonRPCResult<EventReceiver<T>> {
        let receiver = self.subscribe_event_raw(event, capacity).await?;
        Ok(EventReceiver::new(receiver))
    }

    // Unsubscribe a listener from an event by giving back its receiver
    // The event is only unsubscribed from the server once it has no receiver anymore,
    // so the other listeners keep receiving it
    // Dropping the receiver without calling this is fine too: the event is then
    // unsubscribed once its next notification finds no receiver
    pub async fn unsubscribe_event(&self, event: &E, receiver: broadcast::Receiver<Value>) -> JsonRPCResult<()> {
        trace!("Unsubscribing from event {:?}", event);
        drop(receiver);
        self.release_unused_event(event).await
    }

    // Unsubscribe from the event if it has no receiver anymore
    // It is safe to call it at any time: an event still listened is kept
    pub async fn release_unused_event(&self, event: &E) -> JsonRPCResult<()> {
        let (reply, receiver) = oneshot::channel();
        self.send_command(Command::Release { event: event.clone(), reply })?;
        wait_reply(receiver).await
    }
}