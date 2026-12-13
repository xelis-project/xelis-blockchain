use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use crate::{
    contract::{ContractLog, Source},
    crypto::PublicKey,
    serializer::{DecodeError, Error as SerializationError, Readable, Reader, ReaderError, Serializer, Writable, Writer},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GasRefundKind {
    Execution,
    Injection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GasRefund {
    pub kind: GasRefundKind,
    /// Amount returned to the account in atomic XELIS units.
    pub amount: u64,
}

impl GasRefund {
    // Live notifications and historical queries must select the same credits.
    pub fn from_log(log: &ContractLog) -> Option<(&PublicKey, Self)> {
        let (source, amount, kind) = match log {
            ContractLog::RefundGas { source, amount } => (source, *amount, GasRefundKind::Execution),
            ContractLog::GasInjectionRefund { source, amount } => (source, *amount, GasRefundKind::Injection),
            _ => return None,
        };
        match source {
            Source::Account(key) | Source::AccountBalance(key) if amount > 0 => Some((key, Self { kind, amount })),
            _ => None,
        }
    }
}

impl Serializer for GasRefund {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let kind = match u8::read(reader)? {
                0 => GasRefundKind::Execution,
                1 => GasRefundKind::Injection,
                tag => return Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown gas refund kind {tag}"))),
            };
            Ok(Self { kind, amount: u64::read(reader)? })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            match self.kind {
                GasRefundKind::Execution => 0u8.write(writer)?,
                GasRefundKind::Injection => 1u8.write(writer)?,
            }
            self.amount.write(writer)
        })
    }

    fn size(&self) -> usize {
        1 + self.amount.size()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{from_value, json, to_value};
    use crate::{
        api::daemon::{ContractTransfersEvent, GetContractsOutputsResult},
        crypto::{Hash, KeyPair},
    };
    use super::*;

    #[test]
    fn only_account_credits_are_wallet_refunds() {
        let key = KeyPair::new().get_public_key().compress();
        for source in [Source::Account(key.clone()), Source::AccountBalance(key.clone())] {
            let execution = ContractLog::RefundGas { amount: 40, source: source.clone() };
            let injection = ContractLog::GasInjectionRefund { amount: 12, source: source.clone() };
            assert_eq!(GasRefund::from_log(&execution), Some((&key, GasRefund { kind: GasRefundKind::Execution, amount: 40 })));
            assert_eq!(GasRefund::from_log(&injection), Some((&key, GasRefund { kind: GasRefundKind::Injection, amount: 12 })));
            assert!(GasRefund::from_log(&ContractLog::RefundGas { amount: 0, source }).is_none());
        }
        for source in [Source::Contract(Hash::zero()), Source::ContractBalance(Hash::zero())] {
            assert!(GasRefund::from_log(&ContractLog::RefundGas { amount: 5, source: source.clone() }).is_none());
            assert!(GasRefund::from_log(&ContractLog::GasInjectionRefund { amount: 5, source }).is_none());
        }
    }

    #[test]
    fn refund_only_event_and_history_share_the_same_json() {
        let caller = Hash::new([1; 32]);
        let mut event = json!({
            "executions": [], "topoheight": 42, "block_timestamp": 7, "block_hash": Hash::zero()
        });
        let legacy: ContractTransfersEvent = from_value(event.clone()).unwrap();
        assert!(legacy.refunds.is_empty());
        event["refunds"] = json!({ (caller.to_string()): [
            {"kind": "execution", "amount": 10}, {"kind": "injection", "amount": 3}
        ] });
        let live: ContractTransfersEvent = from_value(event.clone()).unwrap();
        let history: GetContractsOutputsResult = from_value(event.clone()).unwrap();
        assert_eq!(live.refunds, history.refunds);
        assert_eq!(history.refunds[&caller].len(), 2);
        assert_eq!(to_value(history).unwrap()["refunds"], event["refunds"]);
    }
}
