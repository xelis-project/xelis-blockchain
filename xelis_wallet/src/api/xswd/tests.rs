// Tests of the daemon events subscriptions done through XSWD
//
// A fake wallet keeps a broadcast channel per daemon event, like the daemon connection does:
// each listener holds a receiver, and the event is unsubscribed from the daemon
// once it has no receiver anymore.
// The tests play the role of the transport: they run the listener tasks
// holding the receivers and stop them with `stop_node_event_listener`.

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
    crypto::elgamal::PublicKey as DecompressedPublicKey,
    error::ErrorWithKind,
    rpc::{tid, InternalRpcError, RPCHandler, RpcRequest, RpcResponseError},
    tokio::{
        self,
        sync::broadcast,
        task::JoinHandle,
        time::sleep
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
    XSWDResponse,
    XSWD
};

#[derive(Default)]
struct FakeWallet {
    // Channel per daemon event subscribed
    channels: StdMutex<HashMap<DaemonNotifyEvent, broadcast::Sender<Value>>>,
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
}

#[async_trait]
impl XSWDHandler for Arc<FakeWallet> {
    async fn request_permission(&self, _: &AppStateShared, _: PermissionRequest<'_>) -> Result<PermissionResult, ErrorWithKind> {
        Ok(PermissionResult::Accept)
    }

    async fn cancel_request_permission(&self, _: &AppStateShared) -> Result<(), ErrorWithKind> {
        Ok(())
    }

    async fn get_public_key(&self) -> Result<&DecompressedPublicKey, ErrorWithKind> {
        unimplemented!("not used by these tests")
    }

    async fn call_node_with(&self, _: &AppStateShared, _: RpcRequest) -> Result<XSWDResponse, RpcResponseError> {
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

        let mut channels = self.channels.lock().unwrap();
        let sender = channels.entry(event)
            .or_insert_with(|| broadcast::channel(16).0);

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

fn request(method: &str, event: &DaemonNotifyEvent) -> Vec<u8> {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": { "notify": event }
    }).to_string().into_bytes()
}

// Send the request and returns the receiver to listen (on subscribe), or the error code
async fn send(xswd: &XSWD<Arc<FakeWallet>>, app: &AppStateShared, method: &str, event: &DaemonNotifyEvent) -> Result<Option<broadcast::Receiver<Value>>, i64> {
    match xswd.on_request(&NoProvider, app, &request(method, event)).await {
        Ok(XSWDResponse::Event(received, stream, response)) => {
            assert_eq!(&received, event);
            assert_eq!(stream.is_some(), method == "node.subscribe", "a stream is only returned on subscribe");
            let response = response.expect("a response for a request with an id");
            assert_eq!(response["result"], true);
            Ok(stream.map(|(receiver, _)| receiver))
        },
        Ok(XSWDResponse::Request(_)) => panic!("expected an event response"),
        Err(e) => Err(e.to_json()["error"]["code"].as_i64().expect("error code")),
    }
}

// Subscribe the application and start its listener, like a transport does
async fn subscribe(xswd: &XSWD<Arc<FakeWallet>>, app: &AppStateShared, event: &DaemonNotifyEvent) -> JoinHandle<()> {
    let mut receiver = send(xswd, app, "node.subscribe", event).await
        .expect("subscribe")
        .expect("a receiver to listen");

    tokio::spawn(async move {
        while receiver.recv().await.is_ok() {}
    })
}

async fn tracked_events(app: &AppStateShared) -> usize {
    app.node_events().lock().await.len()
}

#[tokio::test]
async fn unsubscribe_then_stopping_the_listener_releases_the_event() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let event = DaemonNotifyEvent::NewBlock;

    let listener = subscribe(&xswd, &app, &event).await;
    assert_eq!(wallet.listeners(&event), 1);
    assert_eq!(tracked_events(&app).await, 1);

    send(&xswd, &app, "node.unsubscribe", &event).await.unwrap();
    assert_eq!(tracked_events(&app).await, 0);

    xswd.stop_node_event_listener(&event, listener).await;
    assert_eq!(wallet.listeners(&event), 0);
    assert!(wallet.is_released(&event));
}

#[tokio::test]
async fn stopping_a_listener_keeps_the_event_for_the_others() {
    let (xswd, wallet) = setup();
    let first = app(1);
    let second = app(2);
    let event = DaemonNotifyEvent::NewBlock;

    let first_listener = subscribe(&xswd, &first, &event).await;
    let second_listener = subscribe(&xswd, &second, &event).await;
    assert_eq!(wallet.listeners(&event), 2);

    send(&xswd, &first, "node.unsubscribe", &event).await.unwrap();
    xswd.stop_node_event_listener(&event, first_listener).await;
    assert_eq!(wallet.listeners(&event), 1);
    assert!(!wallet.is_released(&event), "still used by the second application");

    // The second application disconnects
    xswd.stop_node_event_listener(&event, second_listener).await;
    xswd.on_close(second).await.unwrap();
    assert!(wallet.is_released(&event));
}

#[tokio::test]
async fn subscribing_twice_to_the_same_event_is_rejected() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let event = DaemonNotifyEvent::NewBlock;

    let _listener = subscribe(&xswd, &app, &event).await;
    let code = send(&xswd, &app, "node.subscribe", &event).await.unwrap_err();
    assert_eq!(code, InternalRpcError::EventAlreadySubscribed.get_code() as i64);

    assert_eq!(wallet.subscribe_calls.load(Ordering::SeqCst), 1);
    assert_eq!(wallet.listeners(&event), 1);
}

#[tokio::test]
async fn unsubscribing_an_event_not_subscribed_is_rejected() {
    let (xswd, wallet) = setup();
    let first = app(1);
    let other = app(2);
    let event = DaemonNotifyEvent::NewBlock;

    // Another application holds the event
    let _listener = subscribe(&xswd, &first, &event).await;

    let code = send(&xswd, &other, "node.unsubscribe", &event).await.unwrap_err();
    assert_eq!(code, InternalRpcError::EventNotSubscribed.get_code() as i64);
    assert_eq!(wallet.listeners(&event), 1);
    assert_eq!(tracked_events(&first).await, 1);
}

#[tokio::test]
async fn closing_an_application_forgets_its_events() {
    let (xswd, _) = setup();
    let app = app(1);
    let event = DaemonNotifyEvent::NewBlock;

    let _listener = subscribe(&xswd, &app, &event).await;
    xswd.on_close(Arc::clone(&app)).await.unwrap();
    assert_eq!(tracked_events(&app).await, 0);

    // The same application can subscribe again once reconnected
    let _listener = subscribe(&xswd, &app, &event).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_subscribes_of_an_application_register_once() {
    let (xswd, wallet) = setup();
    wallet.slow.store(true, Ordering::SeqCst);
    let app = app(1);
    let event = DaemonNotifyEvent::NewBlock;

    let (first, second) = tokio::join!(
        send(&xswd, &app, "node.subscribe", &event),
        send(&xswd, &app, "node.subscribe", &event)
    );

    assert!(first.is_ok() != second.is_ok(), "exactly one subscribe must succeed");
    assert_eq!(wallet.subscribe_calls.load(Ordering::SeqCst), 1);
    assert_eq!(tracked_events(&app).await, 1);
}

#[tokio::test]
async fn failed_subscribe_is_not_tracked() {
    let (xswd, wallet) = setup();
    let app = app(1);
    let event = DaemonNotifyEvent::NewBlock;

    wallet.failing.store(true, Ordering::SeqCst);
    assert!(send(&xswd, &app, "node.subscribe", &event).await.is_err());
    assert_eq!(tracked_events(&app).await, 0);

    // It can be subscribed once the daemon is available again
    wallet.failing.store(false, Ordering::SeqCst);
    let _listener = subscribe(&xswd, &app, &event).await;
    assert_eq!(wallet.listeners(&event), 1);
}