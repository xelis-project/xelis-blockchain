use std::{fmt::Debug, hash::Hash};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use log::trace;
use crate::{
    rpc::client::JsonRPCResult,
    tokio::sync::oneshot
};
use super::{
    connection::Command,
    utils::{response_result, wait_reply},
    WebSocketJsonRPCClientImpl
};

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Call a method without parameters
    pub async fn call<R: DeserializeOwned>(&self, method: &str) -> JsonRPCResult<R> {
        trace!("Calling method '{}'", method);
        self.request(method, Value::Null).await
    }

    // Call a method with parameters
    pub async fn call_with<P: Serialize, R: DeserializeOwned>(&self, method: &str, params: &P) -> JsonRPCResult<R> {
        let params = serde_json::to_value(params)?;
        trace!("Calling method '{}' with params: {}", method, params);
        self.request(method, params).await
    }

    // Send a request to the server without waiting for the response
    pub async fn notify_with<P: Serialize>(&self, method: &str, params: &P) -> JsonRPCResult<()> {
        let params = serde_json::to_value(params)?;
        trace!("Notifying method '{}' with {}", method, params);
        let (reply, receiver) = oneshot::channel();
        self.send_command(Command::Notify { method: method.to_owned(), params, reply })?;
        wait_reply(receiver).await
    }

    // Send a request to the server without waiting for the response
    #[inline]
    pub async fn notify<P: Serialize>(&self, method: &str) -> JsonRPCResult<()> {
        trace!("Notifying method '{}'", method);
        self.notify_with(method, &Value::Null).await
    }

    // Send a request to the server and wait for its response
    // It fails directly if the client is offline
    async fn request<R: DeserializeOwned>(&self, method: &str, params: Value) -> JsonRPCResult<R> {
        let (reply, receiver) = oneshot::channel();
        self.send_command(Command::Request { method: method.to_owned(), params, reply })?;
        let response = wait_reply(receiver).await?;
        response_result(response)
    }
}