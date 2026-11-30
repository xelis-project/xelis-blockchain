use std::{borrow::Cow, fmt::Debug, hash::Hash};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use crate::rpc::client::{JSON_RPC_VERSION, JsonRPCError, JsonRPCErrorResponse, JsonRPCResult};
use super::WebSocketJsonRPCClientImpl;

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
            return Err(JsonRPCError::ServerError {
                code: error.code,
                message: error.message,
                data: error
                    .data
                    .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default()),
            });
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
        let requests: Vec<(usize, BatchRequest<'a>)> = requests.into_iter()
            .map(|request| (self.next_id(), request))
            .collect();

        let ids: Vec<(usize, &str)> = requests.iter()
            .map(|(id, request)| (*id, request.method.as_ref()))
            .collect();

        let payload = requests.iter()
            .map(|(id, request)| json!({
                "jsonrpc": JSON_RPC_VERSION,
                "method": request.method,
                "id": id,
                "params": request.params
            }))
            .collect();

        let receivers = self.queue_requests(&ids, &Value::Array(payload)).await?;

        // Each request is expired by the client on its own deadline,
        // so we can wait for them one after the other
        let mut results = Vec::with_capacity(receivers.len());
        for ((id, _), receiver) in ids.into_iter().zip(receivers) {
            let response = Self::wait_response(receiver, id).await?;
            results.push(BatchResponse { id, result: response.result, error: response.error });
        }

        results.try_into().map_err(|_| JsonRPCError::InvalidBatch)
    }
}