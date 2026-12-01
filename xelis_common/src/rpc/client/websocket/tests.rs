// Integration tests of the WebSocket JSON-RPC client against a scripted mock server
//
// The mock server mimics the daemon behavior:
// - "echo" returns its params
// - "silent" never answers
// - "subscribe" / "unsubscribe" manage the subscriptions of the session,
//   with the same errors as the real server (-2 already subscribed, -1 not subscribed)
// - events are notified using the id of the subscribe request
// - any other method returns a "method not found" error
//
// It can also be scripted to kill the connections, refuse new ones,
// notify an event before the subscribe response, start each session
// with a stale subscription, or fail the next subscribes / unsubscribes.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc
    },
    time::Duration
};
use futures_util::{future::join_all, SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ::tokio::{
    net::{TcpListener, TcpStream},
    sync::{broadcast, mpsc, Mutex},
    time::{sleep, timeout, Instant}
};
use tokio_tungstenite::{accept_async, tungstenite::Message};
use crate::rpc::client::JsonRPCError;
use super::{
    BatchRequest,
    EventReceiver,
    WebSocketJsonRPCClient,
    WebSocketJsonRPCClientImpl
};

// Maximum time to wait for a condition before failing the test
const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
// Auto reconnect delay used by the clients in the tests
const RECONNECT_DELAY: Duration = Duration::from_millis(50);
// Default request timeout used by the clients in the tests
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

// Wait until the condition is true or panic after WAIT_TIMEOUT
macro_rules! wait_until {
    ($what:expr, $cond:expr) => {{
        let deadline = Instant::now() + WAIT_TIMEOUT;
        loop {
            if $cond {
                break;
            }

            if Instant::now() > deadline {
                panic!("timed out waiting for {}", $what);
            }

            sleep(Duration::from_millis(10)).await;
        }
    }};
}

#[derive(Debug, Clone, Serialize, Deserialize, Hash, PartialEq, Eq)]
enum TestEvent {
    NewBlock,
    NewTransaction,
    Other(u64),
}

// Key used by the mock server to identify an event, like the real server does
fn event_key(event: &Value) -> String {
    event.to_string()
}

struct Session {
    // Push messages to this session
    sender: mpsc::UnboundedSender<Message>,
    // Subscriptions of the session: event key -> id of the subscribe request
    subscriptions: HashMap<String, Value>,
}

struct ServerState {
    // Every request received with its session, including each request of a batch
    received: Mutex<Vec<(usize, Value)>>,
    // All the live sessions
    sessions: Mutex<HashMap<usize, Session>>,
    // Total of WebSocket sessions accepted
    connections: AtomicUsize,
    // Are the new connections accepted
    accepting: AtomicBool,
    // Notify the event before answering to its subscribe request
    event_before_ack: AtomicBool,
    // Are the messages of the clients read
    reading: AtomicBool,
    // Delay in milliseconds before processing a subscribe request (0 = none)
    // The other requests of the session are processed meanwhile,
    // like a server processing the requests concurrently
    subscribe_delay_ms: AtomicU64,
    // Delay in milliseconds before processing an unsubscribe request (0 = none)
    unsubscribe_delay_ms: AtomicU64,
    // Number of the next subscribe requests to fail with an internal error
    failing_subscribes: AtomicUsize,
    // Number of the next unsubscribe requests to fail with an internal error
    failing_unsubscribes: AtomicUsize,
    // Event already subscribed (with an unknown id) when a session starts
    stale_subscription: Mutex<Option<Value>>,
    // Kill all the live sessions without a close frame
    kill: broadcast::Sender<()>,
}

impl ServerState {
    // Process a message and returns the messages to send back, in order
    async fn handle_message(self: &Arc<Self>, session_id: usize, value: Value) -> Vec<Value> {
        match value {
            Value::Array(requests) => {
                let mut responses = Vec::new();
                for request in requests {
                    let (_, response) = self.handle_request(session_id, request).await;
                    responses.extend(response);
                }

                if responses.is_empty() {
                    Vec::new()
                } else {
                    vec![Value::Array(responses)]
                }
            },
            request => {
                let (mut messages, response) = self.handle_request(session_id, request).await;
                messages.extend(response);
                messages
            }
        }
    }

    // Process a request and returns the messages to send before its response, and its response
    async fn handle_request(self: &Arc<Self>, session_id: usize, request: Value) -> (Vec<Value>, Option<Value>) {
        self.received.lock().await.push((session_id, request.clone()));

        let id = request.get("id").cloned().filter(|id| !id.is_null());
        let method = request["method"].as_str().unwrap_or_default().to_owned();
        let params = request.get("params").cloned().unwrap_or(Value::Null);

        let result: Result<Value, (i64, &str)> = match method.as_str() {
            "echo" => Ok(params),
            "silent" => return (Vec::new(), None),
            "subscribe" if take_failure(&self.failing_subscribes) => Err((-32603, "Internal error")),
            "unsubscribe" if take_failure(&self.failing_unsubscribes) => Err((-32603, "Internal error")),
            "subscribe" => {
                let delay = self.subscribe_delay_ms.load(Ordering::SeqCst);
                if delay == 0 {
                    return self.subscribe(session_id, id, &params).await;
                }

                // Answer later, while the next requests are processed
                let state = Arc::clone(self);
                ::tokio::spawn(async move {
                    sleep(Duration::from_millis(delay)).await;
                    let (messages, response) = state.subscribe(session_id, id, &params).await;
                    let sessions = state.sessions.lock().await;
                    if let Some(session) = sessions.get(&session_id) {
                        for message in messages.into_iter().chain(response) {
                            let _ = session.sender.send(Message::text(message.to_string()));
                        }
                    }
                });

                return (Vec::new(), None);
            },
            "unsubscribe" => {
                let delay = self.unsubscribe_delay_ms.load(Ordering::SeqCst);
                if delay == 0 {
                    return (Vec::new(), self.unsubscribe(session_id, id, &params).await);
                }

                // Answer later, while the next requests are processed
                let state = Arc::clone(self);
                ::tokio::spawn(async move {
                    sleep(Duration::from_millis(delay)).await;
                    let response = state.unsubscribe(session_id, id, &params).await;
                    let sessions = state.sessions.lock().await;
                    if let (Some(session), Some(response)) = (sessions.get(&session_id), response) {
                        let _ = session.sender.send(Message::text(response.to_string()));
                    }
                });

                return (Vec::new(), None);
            },
            _ => Err((-32601, "Method not found")),
        };

        (Vec::new(), rpc_response(id, result))
    }

    // Unsubscribe the session from the event and returns the response
    async fn unsubscribe(&self, session_id: usize, id: Option<Value>, params: &Value) -> Option<Value> {
        let event = params["notify"].clone();
        let mut sessions = self.sessions.lock().await;
        let session = sessions.get_mut(&session_id)?;
        let result = if session.subscriptions.remove(&event_key(&event)).is_some() {
            Ok(json!(true))
        } else {
            Err((-1, "Event not subscribed"))
        };

        rpc_response(id, result)
    }

    // Subscribe the session to the event
    // Returns the messages to send before the response, and the response
    async fn subscribe(&self, session_id: usize, id: Option<Value>, params: &Value) -> (Vec<Value>, Option<Value>) {
        let event = params["notify"].clone();
        let mut before = Vec::new();
        let mut sessions = self.sessions.lock().await;
        let Some(session) = sessions.get_mut(&session_id) else {
            return (before, None);
        };

        let result = if session.subscriptions.contains_key(&event_key(&event)) {
            Err((-2, "Event already subscribed"))
        } else {
            let sub_id = id.clone().unwrap_or(Value::Null);
            session.subscriptions.insert(event_key(&event), sub_id.clone());
            if self.event_before_ack.load(Ordering::SeqCst) {
                before.push(event_notification(&sub_id, &event, json!({ "early": true })));
            }
            Ok(json!(true))
        };

        (before, rpc_response(id, result))
    }
}

// Consume one of the failures to script, returns false if there is none left
fn take_failure(failures: &AtomicUsize) -> bool {
    failures.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| count.checked_sub(1)).is_ok()
}

// Build the JSON-RPC response of a request, if it has an id
fn rpc_response(id: Option<Value>, result: Result<Value, (i64, &str)>) -> Option<Value> {
    id.map(|id| match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    })
}

// Build an event notification like the real server does
fn event_notification(id: &Value, event: &Value, value: Value) -> Value {
    let mut result = match value {
        Value::Object(map) => map,
        _ => panic!("event value must be an object"),
    };
    result.insert("event".to_owned(), event.clone());

    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

struct MockServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
}

impl MockServer {
    async fn start() -> Self {
        Self::start_with_stale_subscription(None).await
    }

    // Start a server where each session starts with the given event already subscribed
    async fn start_with_stale_subscription(stale: Option<TestEvent>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let (kill, _) = broadcast::channel(4);
        let state = Arc::new(ServerState {
            received: Mutex::new(Vec::new()),
            sessions: Mutex::new(HashMap::new()),
            connections: AtomicUsize::new(0),
            accepting: AtomicBool::new(true),
            event_before_ack: AtomicBool::new(false),
            subscribe_delay_ms: AtomicU64::new(0),
            unsubscribe_delay_ms: AtomicU64::new(0),
            failing_subscribes: AtomicUsize::new(0),
            failing_unsubscribes: AtomicUsize::new(0),
            reading: AtomicBool::new(true),
            stale_subscription: Mutex::new(stale.map(|event| json!(event))),
            kill,
        });

        let accept_state = Arc::clone(&state);
        ::tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };

                // Refuse the connection by closing it before the handshake
                if !accept_state.accepting.load(Ordering::SeqCst) {
                    drop(stream);
                    continue;
                }

                ::tokio::spawn(handle_connection(Arc::clone(&accept_state), stream));
            }
        });

        Self { addr, state }
    }

    fn url(&self) -> String {
        format!("ws://{}", self.addr)
    }

    async fn client(&self) -> WebSocketJsonRPCClient<TestEvent> {
        self.client_with_timeout(REQUEST_TIMEOUT).await
    }

    async fn client_with_timeout(&self, timeout_after: Duration) -> WebSocketJsonRPCClient<TestEvent> {
        let client = WebSocketJsonRPCClientImpl::<TestEvent>::with(self.url(), timeout_after).await
            .expect("client should connect");
        client.set_auto_reconnect_delay(Some(RECONNECT_DELAY)).await;
        client
    }

    // Close all the live connections without a close frame
    fn kill_connections(&self) {
        let _ = self.state.kill.send(());
    }

    fn set_accepting(&self, accepting: bool) {
        self.state.accepting.store(accepting, Ordering::SeqCst);
    }

    // Stop or resume reading the messages of the clients
    // A message already being read when reading is stopped is ignored
    fn set_reading(&self, reading: bool) {
        self.state.reading.store(reading, Ordering::SeqCst);
    }

    fn set_subscribe_delay(&self, delay: Duration) {
        self.state.subscribe_delay_ms.store(delay.as_millis() as u64, Ordering::SeqCst);
    }

    fn set_unsubscribe_delay(&self, delay: Duration) {
        self.state.unsubscribe_delay_ms.store(delay.as_millis() as u64, Ordering::SeqCst);
    }

    // Fail the next subscribe requests
    fn fail_subscribes(&self, count: usize) {
        self.state.failing_subscribes.store(count, Ordering::SeqCst);
    }

    // Fail the next unsubscribe requests
    fn fail_unsubscribes(&self, count: usize) {
        self.state.failing_unsubscribes.store(count, Ordering::SeqCst);
    }

    fn set_event_before_ack(&self, enabled: bool) {
        self.state.event_before_ack.store(enabled, Ordering::SeqCst);
    }

    fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    async fn live_sessions(&self) -> usize {
        self.state.sessions.lock().await.len()
    }

    async fn subscription_count(&self) -> usize {
        self.state.sessions.lock().await
            .values()
            .map(|session| session.subscriptions.len())
            .sum()
    }

    async fn is_subscribed(&self, event: &TestEvent) -> bool {
        let key = event_key(&json!(event));
        self.state.sessions.lock().await
            .values()
            .any(|session| session.subscriptions.contains_key(&key))
    }

    async fn count_requests(&self, method: &str) -> usize {
        self.state.received.lock().await
            .iter()
            .filter(|(_, request)| request["method"] == method)
            .count()
    }

    // Params of the requests received for this method from the given session onward
    async fn params_received_since(&self, session: usize, method: &str) -> Vec<Value> {
        self.state.received.lock().await
            .iter()
            .filter(|(id, request)| *id >= session && request["method"] == method)
            .map(|(_, request)| request["params"].clone())
            .collect()
    }

    // Notify the event to all the sessions subscribed to it
    // Returns the number of sessions notified
    async fn emit(&self, event: &TestEvent, value: Value) -> usize {
        let event = json!(event);
        let key = event_key(&event);
        let sessions = self.state.sessions.lock().await;
        let mut notified = 0;
        for session in sessions.values() {
            if let Some(id) = session.subscriptions.get(&key) {
                let notification = event_notification(id, &event, value.clone());
                if session.sender.send(Message::text(notification.to_string())).is_ok() {
                    notified += 1;
                }
            }
        }

        notified
    }
}

async fn handle_connection(state: Arc<ServerState>, stream: TcpStream) {
    // Listen to the kill signal before the handshake completes,
    // otherwise a kill sent right after the client is connected could be missed
    let mut kill = state.kill.subscribe();
    let Ok(ws) = accept_async(stream).await else {
        return;
    };

    let session_id = state.connections.fetch_add(1, Ordering::SeqCst);
    let (sender, mut receiver) = mpsc::unbounded_channel();
    {
        let mut subscriptions = HashMap::new();
        if let Some(event) = state.stale_subscription.lock().await.as_ref() {
            subscriptions.insert(event_key(event), json!(u32::MAX));
        }
        state.sessions.lock().await.insert(session_id, Session { sender, subscriptions });
    }

    let (mut write, mut read) = ws.split();
    'session: loop {
        ::tokio::select! {
            _ = kill.recv() => break,
            Some(message) = receiver.recv() => {
                if write.send(message).await.is_err() {
                    break;
                }
            },
            message = read.next(), if state.reading.load(Ordering::SeqCst) => match message {
                Some(Ok(Message::Text(text))) => {
                    // Reading was paused while we were already waiting for this message:
                    // ignore it like it was never read
                    if !state.reading.load(Ordering::SeqCst) {
                        continue 'session;
                    }

                    let value: Value = serde_json::from_str(text.as_str()).expect("valid JSON from the client");
                    for out in state.handle_message(session_id, value).await {
                        if write.send(Message::text(out.to_string())).await.is_err() {
                            break 'session;
                        }
                    }
                },
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            }
        }
    }

    // The session is over, like the real server we forget its subscriptions
    state.sessions.lock().await.remove(&session_id);
}

async fn recv_event(receiver: &mut EventReceiver<Value>) -> Value {
    timeout(WAIT_TIMEOUT, receiver.next()).await
        .expect("no event received in time")
        .expect("event channel closed")
}

async fn recv_raw(receiver: &mut broadcast::Receiver<Value>) -> Value {
    timeout(WAIT_TIMEOUT, receiver.recv()).await
        .expect("no event received in time")
        .expect("event channel closed")
}

// Requests

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn call_returns_result_and_server_errors() {
    let server = MockServer::start().await;
    let client = server.client().await;
    assert!(client.is_online());

    let result: Value = client.call_with("echo", &json!({ "hello": "world" })).await.unwrap();
    assert_eq!(result, json!({ "hello": "world" }));

    let result: Value = client.call("echo").await.unwrap();
    assert_eq!(result, Value::Null);

    let err = client.call::<Value>("unknown_method").await.unwrap_err();
    assert!(matches!(err, JsonRPCError::ServerError { code: -32601, .. }), "unexpected error: {:?}", err);

}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_calls_get_their_own_response() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let calls = (0..64).map(|i| {
        let client = Arc::clone(&client);
        async move {
            let result: Value = client.call_with("echo", &json!({ "i": i })).await.unwrap();
            (i, result)
        }
    });

    for (i, result) in join_all(calls).await {
        assert_eq!(result, json!({ "i": i }));
    }

}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_maps_each_response_to_its_request() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let [first, second, third] = client.batch([
        BatchRequest::new("echo", json!({ "x": 1 })).unwrap(),
        BatchRequest::without_params("unknown_method"),
        BatchRequest::new("echo", json!([1, 2, 3])).unwrap(),
    ]).await.unwrap();

    assert!(first.id() != second.id() && second.id() != third.id());
    assert_eq!(first.into_result::<Value>().unwrap(), json!({ "x": 1 }));
    assert!(second.is_error());
    assert!(matches!(second.into_result::<Value>(), Err(JsonRPCError::ServerError { code: -32601, .. })));
    assert_eq!(third.into_result::<Vec<u64>>().unwrap(), vec![1, 2, 3]);

}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_without_response_times_out_and_is_removed() {
    let server = MockServer::start().await;
    let client = server.client_with_timeout(Duration::from_millis(300)).await;

    let start = Instant::now();
    let err = client.call::<Value>("silent").await.unwrap_err();
    assert!(matches!(err, JsonRPCError::TimedOut(_)), "unexpected error: {:?}", err);
    assert!(start.elapsed() < Duration::from_secs(2), "timed out too late: {:?}", start.elapsed());


    // The client is still usable
    let result: Value = client.call_with("echo", &json!(1)).await.unwrap();
    assert_eq!(result, json!(1));
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_requests_fail_when_connection_is_lost() {
    let server = MockServer::start().await;
    let client = server.client_with_timeout(Duration::from_secs(30)).await;

    let call = {
        let client = Arc::clone(&client);
        ::tokio::spawn(async move { client.call::<Value>("silent").await })
    };

    wait_until!("the silent request to reach the server", server.count_requests("silent").await == 1);
    server.kill_connections();

    let res = timeout(WAIT_TIMEOUT, call).await
        .expect("the request should fail quickly")
        .expect("task");
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res);
}

// Connection

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_to_an_unreachable_server_fails() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let res = WebSocketJsonRPCClientImpl::<TestEvent>::with(format!("ws://{}", addr), Duration::from_secs(2)).await;
    assert!(res.is_err());
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auto_reconnect_notifies_the_connection_channels() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut lost = client.on_connection_lost().await;
    let mut reconnecting = client.on_reconnect().await;
    let mut connected = client.on_connection().await;

    server.kill_connections();

    timeout(WAIT_TIMEOUT, lost.recv()).await.expect("connection lost notification").unwrap();
    timeout(WAIT_TIMEOUT, reconnecting.recv()).await.expect("reconnect notification").unwrap();
    timeout(WAIT_TIMEOUT, connected.recv()).await.expect("connection notification").unwrap();

    assert!(client.is_online());
    // The server counts the session once its side of the handshake is done
    wait_until!("the server to count the new session", server.connections() == 2);

    let result: Value = client.call_with("echo", &json!("after reconnect")).await.unwrap();
    assert_eq!(result, json!("after reconnect"));
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_then_manual_reconnect() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    client.disconnect().await.unwrap();
    assert!(!client.is_online());
    assert!(!client.has_event(&TestEvent::NewBlock).await);
    assert!(timeout(WAIT_TIMEOUT, receiver.next()).await.expect("receiver should be closed").is_err());

    // Nothing will restore it, so it must fail
    let res = client.subscribe_event_raw(TestEvent::NewBlock, 16).await;
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res.map(|_| ()));
    assert!(client.call::<Value>("echo").await.is_err());

    wait_until!("the server to close the session", server.live_sessions().await == 0);

    assert!(client.reconnect().await.unwrap());
    assert!(client.is_online());
    assert!(!client.reconnect().await.unwrap(), "already connected");

    let result: Value = client.call_with("echo", &json!(42)).await.unwrap();
    assert_eq!(result, json!(42));

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_auto_reconnect_the_client_stops() {
    let server = MockServer::start().await;
    let client = server.client().await;
    client.set_auto_reconnect_delay(None).await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    server.kill_connections();

    wait_until!("the client to stop", !client.is_online());
    assert!(timeout(WAIT_TIMEOUT, receiver.next()).await.expect("receiver should be closed").is_err());
    assert!(client.subscribe_event_raw(TestEvent::NewBlock, 16).await.is_err());

    sleep(RECONNECT_DELAY * 4).await;
    assert_eq!(server.connections(), 1, "the client should not reconnect");
}

// Events

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_and_receive_events() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();
    assert!(client.has_event(&TestEvent::NewBlock).await);
    assert!(!client.has_event(&TestEvent::NewTransaction).await);
    assert!(server.is_subscribed(&TestEvent::NewBlock).await);

    for height in 0..5 {
        assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": height })).await, 1);
    }

    for height in 0..5 {
        let event = recv_event(&mut receiver).await;
        assert_eq!(event["event"], json!(TestEvent::NewBlock));
        assert_eq!(event["height"], height);
    }

    // Requests keep working alongside the events
    let result: Value = client.call_with("echo", &json!("still working")).await.unwrap();
    assert_eq!(result, json!("still working"));
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_sent_before_the_subscribe_response_is_not_lost() {
    let server = MockServer::start().await;
    server.set_event_before_ack(true);
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await
        .expect("the early event must not be taken as the subscribe response");

    let event = recv_event(&mut receiver).await;
    assert_eq!(event["early"], true);

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_subscriptions_to_the_same_event_are_shared() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let subscriptions = (0..10).map(|_| client.subscribe_event_raw(TestEvent::NewBlock, 16));
    let mut receivers = join_all(subscriptions).await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    assert_eq!(server.count_requests("subscribe").await, 1, "only one subscription on the server");

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 7 })).await, 1);
    for receiver in receivers.iter_mut() {
        assert_eq!(recv_raw(receiver).await["height"], 7);
    }
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsubscribing_the_last_receiver_unsubscribes_the_event() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let receiver = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    let _other = client.subscribe_event_raw(TestEvent::NewTransaction, 16).await.unwrap();

    drop(receiver);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();

    assert!(!client.has_event(&TestEvent::NewBlock).await);
    assert!(!server.is_subscribed(&TestEvent::NewBlock).await, "unsubscribe must reach the server");
    assert!(server.is_subscribed(&TestEvent::NewTransaction).await);

    // Releasing it again is harmless
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert_eq!(server.count_requests("unsubscribe").await, 1);

    // It can be subscribed again
    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 3 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 3);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_without_listener_is_unsubscribed() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let receiver = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    drop(receiver);

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);

    wait_until!("the client to unsubscribe", !server.is_subscribed(&TestEvent::NewBlock).await);
    assert!(!client.has_event(&TestEvent::NewBlock).await);
    assert_eq!(server.count_requests("unsubscribe").await, 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_are_resubscribed_after_reconnection() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut blocks = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();
    let mut others = client.subscribe_event::<Value>(TestEvent::Other(7), 16).await.unwrap();

    server.kill_connections();

    wait_until!(
        "the client to reconnect and resubscribe",
        server.connections() == 2 && client.is_online() && server.subscription_count().await == 2
    );

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 10 })).await, 1);
    assert_eq!(server.emit(&TestEvent::Other(7), json!({ "value": "x" })).await, 1);

    assert_eq!(recv_event(&mut blocks).await["height"], 10);
    assert_eq!(recv_event(&mut others).await["value"], "x");
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_while_offline_is_done_once_reconnected() {
    let server = MockServer::start().await;
    let client = server.client().await;

    server.set_accepting(false);
    server.kill_connections();
    wait_until!("the client to be offline", !client.is_online());

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await
        .expect("subscribing while reconnecting should be accepted");
    assert!(client.has_event(&TestEvent::NewBlock).await);
    assert_eq!(server.subscription_count().await, 0);

    server.set_accepting(true);
    wait_until!("the pending subscription to be sent", server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.count_requests("subscribe").await, 1, "subscribed only once");

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 5 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 5);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_server_subscription_is_replaced() {
    let server = MockServer::start_with_stale_subscription(Some(TestEvent::NewBlock)).await;
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await
        .expect("an already subscribed event should be replaced");

    assert_eq!(server.count_requests("subscribe").await, 2);
    assert_eq!(server.count_requests("unsubscribe").await, 1);

    // The server now uses the id of the client subscription
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 9 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 9);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_server_subscription_is_replaced_only_once() {
    let server = MockServer::start_with_stale_subscription(Some(TestEvent::NewBlock)).await;
    // The stale subscription can't be removed
    server.fail_unsubscribes(usize::MAX);
    let client = server.client().await;

    let res = timeout(WAIT_TIMEOUT, client.subscribe_event::<Value>(TestEvent::NewBlock, 16)).await
        .expect("the subscribe should fail instead of replacing forever");
    assert!(matches!(res, Err(JsonRPCError::ServerError { code: -2, .. })), "unexpected result: {:?}", res.err());
    assert!(!client.has_event(&TestEvent::NewBlock).await);

    assert_eq!(server.count_requests("subscribe").await, 2);
    assert_eq!(server.count_requests("unsubscribe").await, 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_first_subscribe_returns_the_error() {
    let server = MockServer::start().await;
    let client = server.client().await;

    server.fail_subscribes(1);
    let res = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await;
    assert!(matches!(res, Err(JsonRPCError::ServerError { code: -32603, .. })), "unexpected result: {:?}", res.err());
    assert!(!client.has_event(&TestEvent::NewBlock).await);

    // Nothing is retried for it
    sleep(RECONNECT_DELAY * 4 + Duration::from_secs(1)).await;
    assert_eq!(server.count_requests("subscribe").await, 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_resubscribe_keeps_the_receivers_and_retries() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    // Subscribing again fails twice after the reconnection
    server.fail_subscribes(2);
    server.kill_connections();
    wait_until!("the client to reconnect", server.connections() == 2 && client.is_online());

    wait_until!("the event to be subscribed again", server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.count_requests("subscribe").await, 4, "initial subscribe, two failures, then success");
    assert!(client.has_event(&TestEvent::NewBlock).await);

    // The receiver was kept open the whole time
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 3 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 3);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_while_retrying_shares_the_subscription() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut first = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    server.fail_subscribes(1);
    server.kill_connections();
    wait_until!("the resubscribe to fail", server.connections() == 2 && server.count_requests("subscribe").await == 2);

    // A new listener gets the same channel right away
    let mut second = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    wait_until!("the event to be subscribed again", server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.count_requests("subscribe").await, 3);

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 4 })).await, 1);
    assert_eq!(recv_event(&mut first).await["height"], 4);
    assert_eq!(recv_event(&mut second).await["height"], 4);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_stops_once_nobody_listens() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    server.fail_subscribes(usize::MAX);
    server.kill_connections();
    wait_until!("the resubscribe to fail", server.connections() == 2 && server.count_requests("subscribe").await >= 2);

    // The last listener leaves without releasing the event, and the server would now accept it
    drop(receiver);
    server.fail_subscribes(0);
    wait_until!("the event to be forgotten", !client.has_event(&TestEvent::NewBlock).await);

    // No more retry, and nothing subscribed for nobody
    let subscribes = server.count_requests("subscribe").await;
    sleep(RECONNECT_DELAY * 4 + Duration::from_secs(1)).await;
    assert_eq!(server.count_requests("subscribe").await, subscribes);
    assert!(!server.is_subscribed(&TestEvent::NewBlock).await);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receivers_are_closed_once_the_client_is_stopped() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    // Retrying in the background
    server.fail_subscribes(usize::MAX);
    server.kill_connections();
    wait_until!("the resubscribe to fail", server.connections() == 2 && server.count_requests("subscribe").await >= 2);

    client.disconnect().await.unwrap();
    assert!(timeout(WAIT_TIMEOUT, receiver.next()).await.expect("receiver should be closed").is_err());
}

// Requests are bound to their connection

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_fail_immediately_while_offline() {
    let server = MockServer::start().await;
    let client = server.client_with_timeout(Duration::from_secs(30)).await;

    server.set_accepting(false);
    server.kill_connections();
    wait_until!("the client to be offline", !client.is_online());

    let start = Instant::now();
    let res = client.call::<Value>("offline_call").await;
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res);
    let res = client.call_with::<_, Value>("offline_call", &json!(1)).await;
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res);
    let res = client.notify::<Value>("offline_call").await;
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res);
    let res = client.batch::<1, _>([BatchRequest::without_params("offline_call")]).await;
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res.map(|_| ()));
    assert!(start.elapsed() < Duration::from_millis(500), "should fail without waiting: {:?}", start.elapsed());

    server.set_accepting(true);
    wait_until!("the client to reconnect", client.is_online());

    let result: Value = client.call_with("echo", &json!("online again")).await.unwrap();
    assert_eq!(result, json!("online again"));
    assert_eq!(server.count_requests("offline_call").await, 0, "offline requests must never be sent");
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_queued_for_a_lost_connection_are_dropped() {
    let server = MockServer::start().await;
    let client = server.client_with_timeout(Duration::from_secs(30)).await;

    // The server stops reading: once the socket buffers are full, the client
    // is stuck writing a big request and the next ones stay in its queue
    server.set_reading(false);
    let big = "x".repeat(4 * 1024 * 1024);
    let mut calls = Vec::new();
    for _ in 0..8 {
        let client = Arc::clone(&client);
        let big = big.clone();
        calls.push(::tokio::spawn(async move { client.call_with::<_, Value>("big_request", &big).await }));
    }
    sleep(Duration::from_millis(300)).await;

    for i in 0..20 {
        let client = Arc::clone(&client);
        calls.push(::tokio::spawn(async move { client.call_with::<_, Value>("queued_request", &json!(i)).await }));
    }
    sleep(Duration::from_millis(200)).await;

    // Lose the connection while the requests are still queued
    server.set_accepting(false);
    server.kill_connections();
    for call in calls {
        let res = timeout(WAIT_TIMEOUT, call).await.expect("the request should fail quickly").expect("task");
        assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res);
    }

    server.set_reading(true);
    server.set_accepting(true);
    wait_until!("the client to reconnect", client.is_online());

    // The queue is ordered: once this one is received, the previous messages were handled
    let result: Value = client.call_with("echo", &json!("after reconnect")).await.unwrap();
    assert_eq!(result, json!("after reconnect"));
    assert_eq!(server.count_requests("queued_request").await, 0, "queued requests must not be sent on the new connection");
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_requests_are_never_sent_on_the_new_connection() {
    let server = MockServer::start().await;
    let client = server.client_with_timeout(Duration::from_secs(10)).await;

    let calls = (0..300u64).map(|i| {
        let client = Arc::clone(&client);
        ::tokio::spawn(async move {
            sleep(Duration::from_millis(i)).await;
            (i, client.call_with::<_, Value>("echo", &json!({ "i": i })).await)
        })
    });
    let calls = ::tokio::spawn(join_all(calls));

    sleep(Duration::from_millis(100)).await;
    server.kill_connections();

    let results = timeout(Duration::from_secs(10), calls).await
        .expect("all the calls should complete")
        .expect("task");
    wait_until!("the client to reconnect", server.connections() == 2 && client.is_online());

    let sent_after: HashSet<u64> = server.params_received_since(1, "echo").await
        .iter()
        .map(|params| params["i"].as_u64().expect("i"))
        .collect();

    let mut failed = 0;
    for result in results {
        let (i, res) = result.expect("task");
        match res {
            Ok(value) => assert_eq!(value, json!({ "i": i })),
            Err(JsonRPCError::ConnectionError(_)) => {
                failed += 1;
                assert!(!sent_after.contains(&i), "request {} failed but was sent on the new connection", i);
            },
            Err(e) => panic!("unexpected error for request {}: {:?}", i, e),
        }
    }

    assert!(failed > 0, "some requests should have been made while the connection was lost");
}

// Failed connection

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_reconnect_never_reports_the_client_online() {
    let server = MockServer::start().await;
    let client = server.client().await;

    client.disconnect().await.unwrap();
    wait_until!("the server to close the session", server.live_sessions().await == 0);

    let mut connected = client.on_connection().await;
    server.set_accepting(false);

    assert!(client.reconnect().await.is_err());
    assert!(!client.is_online());
    assert!(
        matches!(connected.try_recv(), Err(broadcast::error::TryRecvError::Empty)),
        "a failed connection must not notify the client as connected"
    );

    // Calls fail immediately instead of being queued
    let res = client.call::<Value>("echo").await;
    assert!(matches!(res, Err(JsonRPCError::ConnectionError(_))), "unexpected result: {:?}", res);

    server.set_accepting(true);
    assert!(client.reconnect().await.unwrap());
    assert!(client.is_online());
    timeout(WAIT_TIMEOUT, connected.recv()).await.expect("connection notification").unwrap();

    let result: Value = client.call_with("echo", &json!("connected")).await.unwrap();
    assert_eq!(result, json!("connected"));
}

// Only one subscribe / unsubscribe per event in flight

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_while_subscribing_keeps_the_subscription() {
    let server = MockServer::start().await;
    let client = server.client().await;
    server.set_subscribe_delay(Duration::from_millis(200));

    let subscribe = {
        let client = Arc::clone(&client);
        ::tokio::spawn(async move { client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await })
    };
    wait_until!("the subscribe to reach the server", server.count_requests("subscribe").await == 1);

    // The pending subscriber already holds its receiver
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();

    let mut receiver = subscribe.await.expect("task").expect("subscribe should succeed");
    server.set_subscribe_delay(Duration::ZERO);
    assert!(server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.count_requests("unsubscribe").await, 0);

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_waits_for_the_pending_unsubscribe() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let receiver = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    drop(receiver);

    server.set_unsubscribe_delay(Duration::from_millis(200));
    let release = {
        let client = Arc::clone(&client);
        ::tokio::spawn(async move { client.release_unused_event(&TestEvent::NewBlock).await })
    };
    wait_until!("the unsubscribe to reach the server", server.count_requests("unsubscribe").await == 1);

    // Without waiting for the unsubscribe, the server would process this subscribe first
    // and then remove it when processing the delayed unsubscribe
    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();
    release.await.expect("task").unwrap();

    server.set_unsubscribe_delay(Duration::ZERO);
    assert!(server.is_subscribed(&TestEvent::NewBlock).await, "the new subscription was removed");
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 2 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 2);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscribe_waiting_for_a_pending_subscribe_shares_it() {
    let server = MockServer::start().await;
    let client = server.client().await;
    server.set_subscribe_delay(Duration::from_millis(100));

    let subscriptions = (0..5).map(|_| client.subscribe_event_raw(TestEvent::NewBlock, 16));
    let mut receivers = join_all(subscriptions).await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

    assert_eq!(server.count_requests("subscribe").await, 1, "only one subscription on the server");
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 2 })).await, 1);
    for receiver in receivers.iter_mut() {
        assert_eq!(recv_raw(receiver).await["height"], 2);
    }
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unused_event_subscribed_again_right_away_keeps_working() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let receiver = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    drop(receiver);

    // The notification finds no receiver and starts releasing the event,
    // while a listener subscribes again
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);
    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    // Whatever the order, the event must end up subscribed
    sleep(Duration::from_millis(200)).await;
    assert!(server.is_subscribed(&TestEvent::NewBlock).await, "the new subscription was removed");
    assert!(client.has_event(&TestEvent::NewBlock).await);

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 2 })).await, 1);
    // The first notification may still be in flight when subscribing again
    let mut event = recv_event(&mut receiver).await;
    if event["height"] == 1 {
        event = recv_event(&mut receiver).await;
    }
    assert_eq!(event["height"], 2);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_keeps_an_event_still_listened() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert_eq!(server.count_requests("unsubscribe").await, 0);
    assert!(server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 4 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 4);

    drop(receiver);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert!(!server.is_subscribed(&TestEvent::NewBlock).await);
}

// Subscribers counter

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsubscribe_only_releases_its_receiver() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut first = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    let mut second = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    let third = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    assert_eq!(server.count_requests("subscribe").await, 1);

    // The third listener leaves
    drop(third);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert_eq!(server.count_requests("unsubscribe").await, 0, "still used by other listeners");

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);
    assert_eq!(recv_raw(&mut first).await["height"], 1);
    assert_eq!(recv_raw(&mut second).await["height"], 1);

    // The second one leaves, the first one still receives the events
    drop(second);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert!(server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 2 })).await, 1);
    assert_eq!(recv_raw(&mut first).await["height"], 2);

    // The last one leaves: the event is unsubscribed from the server
    drop(first);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert!(!client.has_event(&TestEvent::NewBlock).await);
    assert!(!server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.count_requests("unsubscribe").await, 1);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wallet_subscription_survives_an_app_leaving() {
    let server = MockServer::start().await;
    let client = server.client().await;

    // The wallet subscribes for itself and never unsubscribes
    let mut wallet = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    // Two apps subscribe to the same event, and the first one to another one
    let app_a = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    let app_b = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();
    let app_a_tx = client.subscribe_event_raw(TestEvent::NewTransaction, 16).await.unwrap();

    // The apps leave and give back their receivers
    drop(app_a);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();

    drop(app_a_tx);
    client.release_unused_event(&TestEvent::NewTransaction).await.unwrap();

    drop(app_b);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();

    // Only the event used by nobody anymore is unsubscribed
    assert!(!server.is_subscribed(&TestEvent::NewTransaction).await);
    assert!(server.is_subscribed(&TestEvent::NewBlock).await);

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 8 })).await, 1);
    assert_eq!(recv_event(&mut wallet).await["height"], 8);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receivers_are_kept_across_reconnection() {
    let server = MockServer::start().await;
    let client = server.client().await;

    let mut first = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();
    let second = client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap();

    server.kill_connections();
    wait_until!(
        "the client to reconnect and resubscribe",
        server.connections() == 2 && client.is_online() && server.is_subscribed(&TestEvent::NewBlock).await
    );

    assert_eq!(server.count_requests("subscribe").await, 2, "subscribed once per connection");

    drop(second);
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert!(server.is_subscribed(&TestEvent::NewBlock).await, "still used by the first listener");

    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 6 })).await, 1);
    assert_eq!(recv_event(&mut first).await["height"], 6);
}

#[::tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_release_of_a_dropped_receiver_keeps_the_new_listeners() {
    let server = MockServer::start().await;
    let client = server.client().await;

    // A listener drops its receiver without unsubscribing (it stopped reading)
    drop(client.subscribe_event_raw(TestEvent::NewBlock, 16).await.unwrap());
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 1 })).await, 1);
    wait_until!("the unused event to be unsubscribed", !server.is_subscribed(&TestEvent::NewBlock).await);

    // Another listener subscribes again
    let mut receiver = client.subscribe_event::<Value>(TestEvent::NewBlock, 16).await.unwrap();

    // A late release from the first listener must not remove it
    client.release_unused_event(&TestEvent::NewBlock).await.unwrap();
    assert!(server.is_subscribed(&TestEvent::NewBlock).await);
    assert_eq!(server.emit(&TestEvent::NewBlock, json!({ "height": 2 })).await, 1);
    assert_eq!(recv_event(&mut receiver).await["height"], 2);
}
