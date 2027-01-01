use std::sync::Arc;

use actix_web_httpauth::{
    middleware::HttpAuthentication,
    extractors::basic::BasicAuth
};
use anyhow::Result;
use log::{info, warn};
use xelis_common::{
    tokio::{
        spawn_task,
        sync::Mutex
    },
    api::wallet::NotifyEvent,
    config,
    crypto::{hash, Hash},
    rpc::{
        server::{
            json_rpc,
            websocket,
            websocket::{
                EventWebSocketHandler,
                WebSocketServer,
                WebSocketServerShared
            },
            RPCServerHandler,
            WebSocketServerHandler
        },
        RPCHandler,
        ShareableTid,
    }
};
use actix_web::{
    get,
    HttpResponse,
    Responder,
    HttpServer,
    web::{Data, self},
    App,
    dev::{ServerHandle, ServiceRequest},
    Error,
    error::{ErrorUnauthorized, ErrorBadGateway, ErrorBadRequest}
};

pub type WalletRpcServerShared<W> = Arc<WalletRpcServer<W>>;

pub struct AuthConfig {
    pub username: String,
    pub password: String
}

struct AuthDigests {
    username: Hash,
    password: Hash,
}

impl AuthDigests {
    fn new(config: AuthConfig) -> Self {
        Self {
            username: hash(config.username.as_bytes()),
            password: hash(config.password.as_bytes()),
        }
    }

    fn constant_time_eq_32(a: &[u8], b: &[u8]) -> bool {
        if a.len() != 32 || b.len() != 32 {
            return false;
        }
        let mut result = 0u8;
        for i in 0..32 {
            result |= a[i] ^ b[i];
        }
        result == 0
    }

    fn matches(&self, user: &str, password: &str) -> bool {
        let username_ok = Self::constant_time_eq_32(self.username.as_bytes(), hash(user.as_bytes()).as_bytes());
        let password_ok = Self::constant_time_eq_32(self.password.as_bytes(), hash(password.as_bytes()).as_bytes());
        username_ok & password_ok
    }
}

pub struct WalletRpcServer<W>
where
    W: ShareableTid<'static>,
{
    handle: Mutex<Option<ServerHandle>>,
    websocket: WebSocketServerShared<EventWebSocketHandler<W, NotifyEvent>>,
    auth_config: Option<AuthDigests>
}

impl<W> WalletRpcServer<W>
where
    W: ShareableTid<'static>,
{
    pub async fn new(bind_address: String, rpc_handler: RPCHandler<W>, auth_config: Option<AuthConfig>, threads: usize, notify_events_concurrency: usize) -> Result<WalletRpcServerShared<W>> {
        let server = Arc::new(Self {
            handle: Mutex::new(None),
            websocket: WebSocketServer::new(EventWebSocketHandler::new(rpc_handler, notify_events_concurrency)),
            auth_config: auth_config.map(AuthDigests::new)
        });

        {
            let clone = Arc::clone(&server);
            let builder = HttpServer::new(move || {
                let server = Arc::clone(&clone);
                let auth = HttpAuthentication::basic(auth::<W>);
                App::new()
                    .app_data(Data::from(server))
                    .wrap(auth)
                    // WebSocket support
                    .route("/json_rpc", web::get().to(websocket::<EventWebSocketHandler<W, NotifyEvent>, Self>))
                    // HTTP support
                    .route("/json_rpc", web::post().to(json_rpc::<W, WalletRpcServer<W>>))
                    .service(index)
            })
            .disable_signals()
            .bind(&bind_address)?
            .workers(threads);

            let http_server = builder.run();
            { // save the server handle to be able to stop it later
                let handle = http_server.handle();
                let mut lock = server.handle.lock().await;
                *lock = Some(handle);

            }
            spawn_task("rpc-server", http_server);
        }

        Ok(server)
    }

    async fn authenticate(&self, credentials: BasicAuth) -> Result<(), Error> {
        if let Some(config) = &self.auth_config {
            let user = credentials.user_id();
            let password = credentials.password().ok_or(ErrorBadRequest("Missing password"))?;

            if !config.matches(user, password) {
                return Err(ErrorUnauthorized("Username/password are invalid"))
            }
        }

        Ok(())
    }

    pub async fn stop(&self) {
        info!("Stopping RPC Server...");
        let mut handle = self.handle.lock().await;
        if let Some(handle) = handle.take() {
            handle.stop(false).await;
            info!("RPC Server is now stopped!");
        } else {
            warn!("RPC Server is not running!");
        }
    }
}

impl<W> WebSocketServerHandler<EventWebSocketHandler<W, NotifyEvent>> for WalletRpcServer<W>
where
    W: ShareableTid<'static>,
{
    fn get_websocket(&self) -> &WebSocketServerShared<EventWebSocketHandler<W, NotifyEvent>> {
        &self.websocket
    }
}

impl<W> RPCServerHandler<W> for WalletRpcServer<W>
where
    W: ShareableTid<'static>,
{
    fn get_rpc_handler(&self) -> &RPCHandler<W> {
        &self.get_websocket().get_handler().get_rpc_handler()
    }
}

async fn auth<W>(request: ServiceRequest, credentials: BasicAuth) -> Result<ServiceRequest, (Error, ServiceRequest)>
where
    W: ShareableTid<'static>,
{
    let data: Option<&Data<WalletRpcServer<W>>> = request.app_data();
    match data {
        Some(server) => match server.authenticate(credentials).await {
            Ok(_) => Ok(request),
            Err(e) => Err((e, request))
        },
        None => Err((ErrorBadGateway("RPC Server was not found"), request))
    }
}

#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().body(format!("Hello, world!\nRunning on: {}", config::VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_requires_both_credentials() {
        let auth = AuthDigests::new(AuthConfig { username: "alice".into(), password: "example".into() });
        assert!(auth.matches("alice", "example"));
        assert!(!auth.matches("alice", "exampl"));
        assert!(!auth.matches("bob", "example"));
        assert!(!auth.matches("", ""));
    }
}
