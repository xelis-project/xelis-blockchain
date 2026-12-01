use std::{borrow::Cow, fmt::Debug, hash::Hash};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use crate::{
    rpc::client::{JsonRPCError, JsonRPCErrorResponse, JsonRPCResult},
    tokio::sync::oneshot
};
use super::{
    connection::Command,
    utils::{server_error, wait_reply},
    WebSocketJsonRPCClientImpl
};

#[derive(Debug, Clone)]
pub struct BatchRequest<'a> {
    pub method: Cow<'a, str>,
    pub params: Value,
}

impl<'a> BatchRequest<'a> {
    pub fn new<P: Serialize>(method: impl Into<Cow<'a, str>>, params: P) -> JsonRPCResult<Self> {
        Ok(Self {
            method: method.into(),
            params: serde_json::to_value(params)?,
        })
    }

    pub fn without_params(method: impl Into<Cow<'a, str>>) -> Self {
        Self {
            method: method.into(),
            params: Value::Null,
        }
    }
}

#[derive(Debug)]
pub struct BatchResponse {
    id: usize,
    result: Option<Value>,
    error: Option<JsonRPCErrorResponse>,
}

impl BatchResponse {
    pub fn id(&self) -> usize {
        self.id
    }

    pub fn is_error(&self) -> bool {
        self.error.is_some()
    }

    pub fn into_result<T: DeserializeOwned>(self) -> JsonRPCResult<T> {
        if let Some(error) = self.error {
            return Err(server_error(&error));
        }

        let result = self.result.unwrap_or(Value::Null);
        Ok(serde_json::from_value(result)?)
    }
}

impl<E: Serialize + Hash + Eq + Send + Sync + Clone + Debug + 'static> WebSocketJsonRPCClientImpl<E> {
    // Send a batch of requests with heterogeneous params/results
    pub async fn batch<'a, const N: usize, I>(&self, requests: I) -> JsonRPCResult<[BatchResponse; N]>
    where
        I: IntoIterator<Item = BatchRequest<'a>>,
    {
        let mut receivers = Vec::new();
        let requests = requests.into_iter()
            .map(|request| {
                let (reply, receiver) = oneshot::channel();
                receivers.push(receiver);
                (request.method.into_owned(), request.params, reply)
            })
            .collect();

        self.send_command(Command::Batch { requests })?;

        // Each request is expired on its own deadline, so we can wait for them one after the other
        let mut results = Vec::with_capacity(receivers.len());
        for receiver in receivers {
            let response = wait_reply(receiver).await?;
            results.push(BatchResponse {
                id: response.id.unwrap_or_default(),
                result: response.result,
                error: response.error
            });
        }

        results.try_into().map_err(|_| JsonRPCError::InvalidBatch)
    }
}