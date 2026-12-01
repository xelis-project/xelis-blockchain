mod error;
mod types;
mod relayer;

#[cfg(test)]
mod tests;

use std::{borrow::Cow, mem::take};
use anyhow::{Context as _, Error};
use async_trait::async_trait;
use indexmap::IndexMap;
use serde_json::{
    Value,
    json
};
use xelis_common::{
    error::ErrorWithKind,
    api::{
        wallet::{NotifyEvent, XSWDPrefetchPermissions},
        daemon::NotifyEvent as DaemonNotifyEvent,
        SubscribeParams
    },
    async_handler,
    rpc::*,
    tokio::{
        sync::{Semaphore, broadcast::{self, error::RecvError}},
        task::JoinHandle,
        spawn_task
    }
};
use log::{debug, info, warn};

pub use error::XSWDError;
pub use types::*;
pub use relayer::{XSWDRelayer, XSWDRelayerShared};

// XSWD Protocol (XELIS Secure WebSocket DApp)
// is a way to communicate with the XELIS Wallet
// from a web browser through a websocket.
// XSWD is exactly as the JSON RPC api
// but an application must authenticate itself first
// by providing all the required permissions
// Also, each permission will be re-asked to the user
// to ensure he is validating each action.
pub struct XSWD<W>
where
    W: ShareableTid<'static> + XSWDHandler
{
    // Event manager per application
    events: Events<AppStateShared, NotifyEvent>,
    handler: RPCHandler<W>,
    // This is used to limit to one at a time a permission request
    semaphore: Semaphore
}

// Connection of an application, used to send it the daemon events it subscribed to
// Once the application is closed, its forwarding stops
#[async_trait]
pub trait XSWDSink: Clone + Send + Sync + 'static {
    async fn send(&self, message: Value);
}

#[async_trait]
pub trait XSWDHandler {
    // Handler function to request permission to user
    async fn request_permission(&self, app_state: &AppStateShared, request: PermissionRequest<'_>) -> Result<PermissionResult, ErrorWithKind>;

    // Handler function to cancel the request permission from app (app has disconnected)
    async fn cancel_request_permission(&self, app_state: &AppStateShared) -> Result<(), ErrorWithKind>;

    // Call a node RPC method through the wallet current connection
    // The subscribe / unsubscribe methods are handled by `subscribe_node_event`
    async fn call_node_with(&self, app_state: &AppStateShared, request: RpcRequest) -> Result<Option<Value>, RpcResponseError>;

    // Subscribe to a daemon event for an application through the wallet current connection
    // The subscription is shared with the wallet and the other applications:
    // the returned receiver is the listener of the application
    async fn subscribe_node_event(&self, app_state: &AppStateShared, event: DaemonNotifyEvent) -> Result<broadcast::Receiver<Value>, InternalRpcError>;

    // Unsubscribe from the daemon event if nobody listens to it anymore
    async fn release_node_event(&self, event: &DaemonNotifyEvent) -> Result<(), InternalRpcError>;

    // When an application has disconnected
    async fn on_app_disconnect(&self, app_state: AppStateShared) -> Result<(), Error>;

    // On grouped permissions request
    // This is optional and can be ignored by default
    async fn on_prefetch_permissions_request(&self, _: &AppStateShared, _: XSWDPrefetchPermissions) -> Result<IndexMap<String, Permission>, Error> {
        Ok(IndexMap::new())
    }
}

#[async_trait]
pub trait XSWDProvider {
    async fn has_app_with_id(&self, id: &str) -> bool;
}

impl<W> XSWD<W>
where
    W: ShareableTid<'static> + XSWDHandler
{
    /// Create a new XSWD instance with the given RPC handler
    pub fn new(mut handler: RPCHandler<W>) -> Self {
        // Register internal methods
        handler.register_method_with_params("xswd.prefetch_permissions", async_handler!(prefetch_permissions::<W>));

        Self {
            events: Events::new(&mut handler),
            handler,
            semaphore: Semaphore::new(1)
        }
    }

    /// Get the RPC handler
    #[inline(always)]
    pub fn handler(&self) -> &RPCHandler<W> {
        &self.handler
    }

    /// Events manager
    #[inline(always)]
    pub fn events(&self) -> &Events<AppStateShared, NotifyEvent> {
        &self.events
    }

    /// Verify the application data
    pub async fn verify_application<P>(&self, provider: &P, app_data: &ApplicationData) -> Result<(), XSWDError>
    where
        P: XSWDProvider,
    {
        if app_data.get_id().len() != 64 {
            return Err(XSWDError::InvalidApplicationId)
        }

        hex::decode(&app_data.get_id())
            .map_err(|_| XSWDError::InvalidHexaApplicationId)?;

        if app_data.get_name().len() > 32 {
            return Err(XSWDError::ApplicationNameTooLong)
        }

        if app_data.get_description().len() > 255 {
            return Err(XSWDError::ApplicationDescriptionTooLong)
        }

        if let Some(url) = &app_data.get_url() {
            if url.len() > 255 {
                return Err(XSWDError::InvalidURLFormat)
            }

            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(XSWDError::InvalidURLFormat)
            }
        }

        if app_data.get_permissions().len() > 255 {
            return Err(XSWDError::TooManyPermissions)
        }

        for perm in app_data.get_permissions() {
            if !self.handler.has_method(trim_wallet_prefix(perm)) {
                debug!("Permission '{}' is unknown", perm);
                return Err(XSWDError::UnknownMethodInPermissionsList(perm.clone()))
            }
        }

        // Verify that this app ID is not already in use
        if provider.has_app_with_id(&app_data.get_id()).await {
            return Err(XSWDError::ApplicationIdAlreadyUsed)
        }

        Ok(())
    }

    pub async fn add_application(&self, state: &AppStateShared) -> Result<Value, XSWDError> {
        debug!("Adding application {} with id {}", state.get_name(), state.get_id());
        // Request permission to user
        let _permit = self.semaphore.acquire().await
            .map_err(|_| XSWDError::SemaphoreError)?;

        debug!("Requesting permission for application {}", state.get_name());

        let wallet = self.handler.get_data();
        state.set_requesting(true);
        let permission = match wallet.request_permission(&state, PermissionRequest::Application).await {
            Ok(v) => v,
            Err(e) => {
                debug!("Error while requesting permission: {}", e.error);
                PermissionResult::Reject
            }
        };
        state.set_requesting(false);

        debug!("Permission result acquired for application {}", state.get_name());

        if !permission.is_positive() {
            return Err(XSWDError::PermissionDenied)
        }

        info!("Application {} is now connected", state.get_name());

        Ok(json!({
            "jsonrpc": "2.0",
            "id": state.get_id(),
            "result": {
                "message": "Application has been registered",
                "success": true
            }
        }))
    }

    // Handle a request of the application
    // The sink is used to send it the daemon events it subscribes to
    pub async fn on_request<P, S>(&self, provider: &P, app: &AppStateShared, message: &[u8], sink: &S) -> Result<Option<Value>, RpcResponseError>
    where
        P: XSWDProvider,
        S: XSWDSink
    {
        let mut request = parse_request_from_bytes(message)?;
        // Redirect all node methods to the node method handler
        if request.method.starts_with("node.") {
            // Remove the 5 first chars (node.)
            request.method = request.method[5..].into();
            if matches!(request.method.as_str(), "subscribe" | "unsubscribe") {
                return self.on_node_subscription(app, request, sink).await
            }

            let wallet = self.handler.get_data();
            return wallet.call_node_with(app, request).await
        }

        // Verify that the method start with "wallet."
        if request.method.starts_with("wallet.") {
            request.method = request.method[7..].into();
        }

        if !self.handler.has_method(&request.method) {
            return Err(RpcResponseError::new(request.id, InternalRpcError::MethodNotFound(request.method)))
        }

        // let's check the permission set by user for this method
        // Special case: internal xswd methods are always allowed
        if !request.method.starts_with("xswd.") {
            app.set_requesting(true);
            self.verify_permission_for_request(provider, &app, &request).await
                .map_err(|e| RpcResponseError::new(request.id.clone(), e))?;
            app.set_requesting(false);
        }

        Ok(self.execute_method(app, request).await)
    }

    pub async fn on_close(&self, app: AppStateShared) -> Result<(), Error> {
        info!("Application {} has disconnected", app.get_name());
        if app.is_requesting() {
            debug!("Application {} is requesting a permission, aborting...", app.get_name());
            self.handler.get_data()
                .cancel_request_permission(&app).await?;
            debug!("Permission request for application {} has been cancelled", app.get_name());
        }

        self.events.on_close(&app).await;

        let node_events = take(&mut *app.node_events().lock().await);
        for (event, listener) in node_events {
            self.stop_node_event(&event, listener).await;
        }

        self.handler.get_data()
            .on_app_disconnect(app).await
    }

    // Subscribe / unsubscribe the application to a daemon event
    // Like the daemon, an application can't subscribe twice to the same event
    // and can only unsubscribe from an event it subscribed to
    async fn on_node_subscription<S: XSWDSink>(&self, app: &AppStateShared, mut request: RpcRequest, sink: &S) -> Result<Option<Value>, RpcResponseError> {
        let id = request.id.take();
        let params: SubscribeParams<DaemonNotifyEvent> = serde_json::from_value(
            request.params.take()
                .ok_or_else(|| RpcResponseError::new(id.clone(), InternalRpcError::ExpectedParams))?
        ).map_err(|e| RpcResponseError::new(id.clone(), InternalRpcError::InvalidJSONParams(e)))?;
        let event = params.notify.into_owned();

        let response = id.as_ref()
            .map(|_| json!(RpcResponse::new(Cow::Borrowed(&id), Cow::Owned(json!(true)))));

        // Locked for the whole operation so concurrent requests of the application
        // can't subscribe twice to the same event
        let mut node_events = app.node_events().lock().await;
        if request.method == "subscribe" {
            if node_events.contains_key(&event) {
                return Err(RpcResponseError::new(id, InternalRpcError::EventAlreadySubscribed))
            }

            let receiver = self.handler.get_data()
                .subscribe_node_event(app, event.clone()).await
                .map_err(|e| RpcResponseError::new(id.clone(), e))?;

            debug!("Application {} subscribed to daemon event {:?}", app.get_name(), event);
            let listener = spawn_task("xswd-node-event", forward_node_events(receiver, id, sink.clone()));
            node_events.insert(event, listener);
        } else {
            let listener = node_events.remove(&event)
                .ok_or_else(|| RpcResponseError::new(id.clone(), InternalRpcError::EventNotSubscribed))?;

            debug!("Application {} unsubscribed from daemon event {:?}", app.get_name(), event);
            self.stop_node_event(&event, listener).await;
        }

        Ok(response)
    }

    // Stop forwarding a daemon event to an application
    // The listener task owns the receiver of the application: once it is dropped,
    // the daemon event is unsubscribed if nobody else listens to it
    async fn stop_node_event(&self, event: &DaemonNotifyEvent, listener: JoinHandle<()>) {
        listener.abort();
        // Wait for the task to be dropped, so its receiver is released
        let _ = listener.await;

        if let Err(e) = self.handler.get_data().release_node_event(event).await {
            debug!("Error while releasing the daemon event {:?}: {}", event, e);
        }
    }

    pub async fn execute_method(&self, app: &AppStateShared, request: RpcRequest) -> Option<Value> {
        // Call the method
        let mut context = Context::default();
        context.insert_ref(&self.handler);
        // Store the app id
        context.insert_ref(app);
        // store the events manager
        context.insert_ref(&self.events);

        self.handler.execute_method(&mut context, request).await
    }

    // verify the permission for a request
    // if the permission is not set, it will request it to the user
    async fn verify_permission_for_request<P>(&self, provider: &P, app: &AppStateShared, request: &RpcRequest) -> Result<(), InternalRpcError>
    where
        P: XSWDProvider,
    {
        let _permit = self.semaphore.acquire().await
            .map_err(|_| InternalRpcError::InternalError("Permission handler semaphore error".into()))?;

        // We acquired the lock, lets check that the app is still registered
        if !provider.has_app_with_id(app.get_id()).await {
            return Err(XSWDError::ApplicationNotFound.into())
        }

        let permission = {
            let permissions = app.get_permissions().lock().await;
            permissions.get(&request.method)
                .copied()
        };

        debug!("permission for method '{}' is '{:?}'", request.method, permission);
        match permission {
            // If the permission wasn't mentionned at AppState creation
            // It is directly rejected
            None =>  Err(XSWDError::PermissionUnknown.into()),
            // User has already accepted this method
            Some(Permission::Allow) => Ok(()),
            // User has denied access to this method
            Some(Permission::Reject) => Err(XSWDError::PermissionDenied.into()),
            // Request permission from user
            Some(Permission::Ask) => {
                let result = self.handler.get_data()
                    .request_permission(app, PermissionRequest::Request(request)).await?;

                debug!("Permission request result for method '{}' is '{:?}'", request.method, result);

                match result {
                    PermissionResult::Accept => Ok(()),
                    PermissionResult::Reject => Err(XSWDError::PermissionDenied.into()),
                    PermissionResult::AlwaysAccept => {
                        let mut permissions = app.get_permissions().lock().await;
                        permissions.insert(request.method.clone(), Permission::Allow);
                        Ok(())
                    },
                    PermissionResult::AlwaysReject => {
                        let mut permissions = app.get_permissions().lock().await;
                        permissions.insert(request.method.clone(), Permission::Reject);
                        Err(XSWDError::PermissionDenied.into())
                    }   
                }
            }
        }
    }
}

// Forward the daemon events to the application until the listener is stopped
// The results are mapped to the id of its subscribe request
async fn forward_node_events<S: XSWDSink>(mut receiver: broadcast::Receiver<Value>, id: Option<Id>, sink: S) {
    loop {
        let value = match receiver.recv().await {
            Ok(value) => value,
            // The application is too slow, skip the missed events and continue
            Err(RecvError::Lagged(skipped)) => {
                warn!("Application lagged behind, {} daemon events skipped", skipped);
                continue;
            },
            Err(RecvError::Closed) => break,
        };

        sink.send(json!(RpcResponse::new(Cow::Borrowed(&id), Cow::Owned(value)))).await;
    }
}

/// Internal RPC method used by XSWD
/// To request in one time the permissions
pub async fn prefetch_permissions<W: ShareableTid<'static> + XSWDHandler>(context: &Context<'_, '_>, params: XSWDPrefetchPermissions) -> Result<bool, InternalRpcError> {
    if params.permissions.is_empty() {
        return Err(InternalRpcError::InvalidParams("Permissions list cannot be empty".into()))
    }

    let handler: &RPCHandler<W> = context.get()
        .context("XSWD RPC Handler not found in context")?;
    let app: &AppStateShared = context.get()
        .context("XSWD App State not found in context")?;

    if params.permissions.is_empty() {
        return Err(InternalRpcError::InvalidParams("No permissions requested".into()))
    }

    if params.permissions.len() > 255 {
        return Err(InternalRpcError::InvalidParams("Too many permissions requested".into()))
    }

    {
        let lock = app.get_permissions().lock().await;
        for perm in params.permissions.iter() {
            if !lock.contains_key(perm) {
                debug!("Permission '{}' is unknown", perm);
                return Err(InternalRpcError::InvalidParams("Unknown method in permissions list".into()))
            }
        }
    }

    let wallet = handler.get_data();

    app.set_requesting(true);
    let res = wallet.on_prefetch_permissions_request(app, params).await?;

    if !res.is_empty() {
        let mut permissions = app.get_permissions().lock().await;
        for (method, perm) in res {
            permissions.insert(method, perm);
        }
    }
    app.set_requesting(false);

    Ok(true)
}

/// Trim the "wallet." prefix from a method name if it exists
pub fn trim_wallet_prefix(method: &str) -> &str {
    if method.starts_with("wallet.") {
        &method[7..]
    } else {
        method
    }
}