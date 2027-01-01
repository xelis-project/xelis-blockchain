// Tests of the daemon events subscriptions done through XSWD
//
// A fake wallet keeps a broadcast channel per daemon event, like the daemon connection does:
// each listener holds a receiver, and the event is unsubscribed from the daemon
// once it has no receiver anymore.
// A test sink records the messages sent to each application.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
        Mutex as StdMutex
    },
    time::Duration
};
use anyhow::Error;
use async_trait::async_trait;
use serde_json::{json, Value};
use xelis_common::{
    api::daemon::NotifyEvent as DaemonNotifyEvent,
    error::ErrorWithKind,
    rpc::{tid, InternalRpcError, RPCHandler, RpcRequest, RpcResponseError},
    tokio::{
        self,
        sync::{broadcast, Semaphore},
        time::{sleep, timeout}
    }
};
use super::{
    AppState,
    AppStateShared,
    ApplicationData,
    PermissionRequest,
    PermissionResult,
    XSWDHandler,
    XSWDProvider,
    XSWDSink,
    XSWD
};

// Maximum time to wait for a message
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct FakeWallet {
    // Channel per daemon event subscribed
    channels: StdMutex<HashMap<DaemonNotifyEvent, broadcast::Sender<Value>>>,
    // Capacity of the channels, 16 if not set
    capacity: AtomicUsize,
    // Events unsubscribed from the daemon
    released: StdMutex<Vec<DaemonNotifyEvent>>,
    // Number of subscribe calls
    subscribe_calls: AtomicUsize,
    // Delay each subscription
    slow: AtomicBool,
    // Fail each subscription
    failing: AtomicBool,
}

tid!(FakeWallet);

impl FakeWallet {
    // Number of listeners of the event
    fn listeners(&self, event: &DaemonNotifyEvent) -> usize {
        self.channels.lock().unwrap().get(event).map_or(0, |sender| sender.receiver_count())
    }

    fn is_released(&self, event: &DaemonNotifyEvent) -> bool {
        self.released.lock().unwrap().contains(event)
    }

    // Notify the event like the daemon does
    fn emit(&self, event: &DaemonNotifyEvent, value: Value) {
        let channels = self.channels.lock().unwrap();
        let sender = channels.get(event).expect("event subscribed");
        sender.send(value).expect("at least one listener");
    }
}

#[async_trait]
impl XSWDHandler for Arc<FakeWallet> {
    async fn request_permission(&self, _: &AppStateShared, _: PermissionRequest<'_>) -> Result<PermissionResult, ErrorWithKind> {
        Ok(PermissionResult::Accept)
    }

    async fn cancel_request_permission(&self, _: &AppStateShared) -> Result<(), ErrorWithKind> {
        Ok(())
    }

    async fn call_node_with(&self, _: &AppStateShared, _: RpcRequest) -> Result<Option<Value>, RpcResponseError> {
        unimplemented!("not used by these tests")
    }

    async fn subscribe_node_event(&self, _: &AppStateShared, event: DaemonNotifyEvent) -> Result<broadcast::Receiver<Value>, InternalRpcError> {
        self.subscribe_calls.fetch_add(1, Ordering::SeqCst);
        if self.slow.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(50)).await;
        }

        if self.failing.load(Ordering::SeqCst) {
            return Err(InternalRpcError::InternalError("daemon unavailable".into()));
        }

        let capacity = match self.capacity.load(Ordering::SeqCst) {
            0 => 16,
            capacity => capacity,
        };

        let mut channels = self.channels.lock().unwrap();
        let sender = channels.entry(event)
            .or_insert_with(|| broadcast::channel(capacity).0);

        Ok(sender.subscribe())
    }

    async fn release_node_event(&self, event: &DaemonNotifyEvent) -> Result<(), InternalRpcError> {
        let mut channels = self.channels.lock().unwrap();
        if channels.get(event).is_some_and(|sender| sender.receiver_count() == 0) {
            channels.remove(event);
            self.released.lock().unwrap().push(event.clone());
        }

        Ok(())
    }

    async fn on_app_disconnect(&self, _: AppStateShared) -> Result<(), Error> {
        Ok(())
    }
}

struct NoProvider;

#[async_trait]
impl XSWDProvider for NoProvider {
    async fn has_app_with_id(&self, _: &str) -> bool {
        false
    }
}

// Records the messages sent to an application
#[derive(Clone, Default)]
struct TestSink {
    messages: Arc<StdMutex<Vec<Value>>>,
    // When set, each message waits for a permit before being sent
    gate: Option<Arc<Semaphore>>,
}

impl TestSink {
    fn messages(&self) -> Vec<Value> {
        self.messages.lock().unwrap().clone()
    }

    // Wait until a message satisfies the condition
    async fn wait_for(&self, condition: impl Fn(&Value) -> bool) -> Value {
        timeout(WAIT_TIMEOUT, async {
            loop {
                if let Some(message) = self.messages().into_iter().find(|message| condition(message)) {
                    return message;
                }
                sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("message not received in time")
    }
}

#[async_trait]
impl XSWDSink for TestSink {
    async fn send(&self, message: Value) {
        if let Some(gate) = &self.gate {
            gate.acquire().await.expect("gate open").forget();
        }

        self.messages.lock().unwrap().push(message);
    }
}

fn setup() -> (XSWD<Arc<FakeWallet>>, Arc<FakeWallet>) {
    let wallet = Arc::new(FakeWallet::default());
    let xswd = XSWD::new(RPCHandler::new(Arc::clone(&wallet), None));
    (xswd, wallet)
}

fn app(id: u8) -> AppStateShared {
    let data: ApplicationData = serde_json::from_value(json!({
        "id": hex::encode([id; 32]),
        "name": format!("app #{}", id),
        "description": "test application",
        "url": null,
        "permissions": []
    })).unwrap();

    Arc::new(AppState::new(data))
}

// Send the request and returns the response, or the error code
async fn send(xswd: &XSWD<Arc<FakeWallet>>, app: &AppStateShared, sink: &TestSink, method: &str, event: &DaemonNotifyEvent) -> Result<Value, i64> {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": { "notify": event }
    });

    match xswd.on_request(&NoProvider, app, request.to_string().as_bytes(), sink).await {
        Ok(response) => {
            let response = response.expect("a response for a request with an id");
            assert_eq!(response["result"], true);
            Ok(response)
        },
        Err(e) => Err(e.to_json()["error"]["code"].as_i64().expect("error code")),
    }
}

async fn tracked_events(app: &AppStateShared) -> usize {
    app.node_events().lock().await.len()
}

#[tokio::test]
async fn subscribed_events_are_forwarded_with_the_request_id() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    send(&xswd, &app, &sink, "node.subscribe", &event).await.unwrap();
    assert_eq!(wallet.listeners(&event), 1);

    wallet.emit(&event, json!({ "height": 1 }));
    let message = sink.wait_for(|message| message["result"]["height"] == 1).await;
    assert_eq!(message["id"], 1);
}

#[tokio::test]
async fn unsubscribe_stops_forwarding_and_releases_the_event() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    send(&xswd, &app, &sink, "node.subscribe", &event).await.unwrap();
    send(&xswd, &app, &sink, "node.unsubscribe", &event).await.unwrap();

    assert_eq!(tracked_events(&app).await, 0);
    assert_eq!(wallet.listeners(&event), 0);
    assert!(wallet.is_released(&event));
}

#[tokio::test]
async fn unsubscribing_keeps_the_event_for_the_others() {
    let (xswd, wallet) = setup();
    let first = app(1);
    let second = app(2);
    let first_sink = TestSink::default();
    let second_sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    send(&xswd, &first, &first_sink, "node.subscribe", &event).await.unwrap();
    send(&xswd, &second, &second_sink, "node.subscribe", &event).await.unwrap();
    assert_eq!(wallet.listeners(&event), 2);

    send(&xswd, &first, &first_sink, "node.unsubscribe", &event).await.unwrap();
    assert_eq!(wallet.listeners(&event), 1);
    assert!(!wallet.is_released(&event), "still used by the second application");

    wallet.emit(&event, json!({ "height": 2 }));
    second_sink.wait_for(|message| message["result"]["height"] == 2).await;
    assert!(first_sink.messages().is_empty());
}

#[tokio::test]
async fn closing_an_application_only_releases_its_events() {
    let (xswd, wallet) = setup();
    let first = app(1);
    let second = app(2);
    let first_sink = TestSink::default();
    let second_sink = TestSink::default();
    let block = DaemonNotifyEvent::NewBlock;
    let mempool = DaemonNotifyEvent::TransactionAddedInMempool;

    send(&xswd, &first, &first_sink, "node.subscribe", &block).await.unwrap();
    send(&xswd, &first, &first_sink, "node.subscribe", &mempool).await.unwrap();
    send(&xswd, &second, &second_sink, "node.subscribe", &block).await.unwrap();

    xswd.on_close(Arc::clone(&first)).await.unwrap();

    assert_eq!(tracked_events(&first).await, 0);
    assert!(wallet.is_released(&mempool));
    assert!(!wallet.is_released(&block), "still used by the second application");
    assert_eq!(wallet.listeners(&block), 1);

    // The same application can subscribe again once reconnected
    send(&xswd, &first, &first_sink, "node.subscribe", &block).await.unwrap();
}

#[tokio::test]
async fn subscribing_twice_to_the_same_event_is_rejected() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    send(&xswd, &app, &sink, "node.subscribe", &event).await.unwrap();
    let code = send(&xswd, &app, &sink, "node.subscribe", &event).await.unwrap_err();
    assert_eq!(code, InternalRpcError::EventAlreadySubscribed.get_code() as i64);

    assert_eq!(wallet.subscribe_calls.load(Ordering::SeqCst), 1);
    assert_eq!(wallet.listeners(&event), 1);
}

#[tokio::test]
async fn unsubscribing_an_event_not_subscribed_is_rejected() {
    let (xswd, wallet) = setup();
    let first = app(1);
    let other = app(2);
    let sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    // Another application holds the event
    send(&xswd, &first, &sink, "node.subscribe", &event).await.unwrap();

    let code = send(&xswd, &other, &sink, "node.unsubscribe", &event).await.unwrap_err();
    assert_eq!(code, InternalRpcError::EventNotSubscribed.get_code() as i64);
    assert_eq!(wallet.listeners(&event), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_subscribes_of_an_application_register_once() {
    let (xswd, wallet) = setup();
    wallet.slow.store(true, Ordering::SeqCst);
    let app = app(1);
    let sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    let (first, second) = tokio::join!(
        send(&xswd, &app, &sink, "node.subscribe", &event),
        send(&xswd, &app, &sink, "node.subscribe", &event)
    );

    assert!(first.is_ok() != second.is_ok(), "exactly one subscribe must succeed");
    assert_eq!(wallet.subscribe_calls.load(Ordering::SeqCst), 1);
    assert_eq!(wallet.listeners(&event), 1);
}

#[tokio::test]
async fn failed_subscribe_is_not_tracked() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let sink = TestSink::default();
    let event = DaemonNotifyEvent::NewBlock;

    wallet.failing.store(true, Ordering::SeqCst);
    assert!(send(&xswd, &app, &sink, "node.subscribe", &event).await.is_err());
    assert_eq!(tracked_events(&app).await, 0);

    // It can be subscribed once the daemon is available again
    wallet.failing.store(false, Ordering::SeqCst);
    send(&xswd, &app, &sink, "node.subscribe", &event).await.unwrap();
    assert_eq!(wallet.listeners(&event), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_application_keeps_receiving_after_lagging() {
    let (xswd, wallet) = setup();
    wallet.capacity.store(2, Ordering::SeqCst);
    let app = app(1);
    let gate = Arc::new(Semaphore::new(0));
    let sink = TestSink { gate: Some(Arc::clone(&gate)), ..Default::default() };
    let event = DaemonNotifyEvent::NewBlock;

    send(&xswd, &app, &sink, "node.subscribe", &event).await.unwrap();

    // The application is stuck while more events than the channel can hold are notified
    for height in 0..10 {
        wallet.emit(&event, json!({ "height": height }));
    }

    gate.add_permits(100);
    sink.wait_for(|message| message["result"]["height"] == 9).await;
    assert!(sink.messages().len() < 10, "some events must have been skipped");

    // It still receives the next ones
    wallet.emit(&event, json!({ "height": 10 }));
    sink.wait_for(|message| message["result"]["height"] == 10).await;
}