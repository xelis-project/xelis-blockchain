use xelis_vm::{Opaque, ValueError};
use std::{
    fmt::{Display, Formatter},
    hash::{Hash, Hasher},
    mem,
    str::FromStr
};
use crate::{
    api::{DataElement, ValueType, DataValue},
    config::{PREFIX_ADDRESS, TESTNET_PREFIX_ADDRESS},
    contract::{v2_opaque_cost, HASH_32_BYTES_GAS, EQ_32_BYTES_GAS},
    serializer::{
        DecodeError,
        Error as SerializationError,
        Readable,
        Reader,
        ReaderError,
        Serializer,
        Writable,
        Writer,
    },
    transaction::EXTRA_DATA_LIMIT_SIZE
};
use super::{
    bech32::{Bech32Error, encode, convert_bits, decode},
    PublicKey
};
use core::fmt;
use log::debug;
use schemars::JsonSchema;
use serde::de::Error as SerdeError;
use anyhow::Error;

pub const NORMAL_ADDRESS_LEN: usize = 63;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum AddressType {
    #[default]
    Normal,
    // Data variant allow to integrate data in address for easier communication / data transfered
    // those data are directly integrated in the data part and can be transfered in the transaction directly
    Data(DataElement)
}

/// A XELIS address represented as a Bech32 encoded string.
/// It contains a public key and an address type (normal or data).
#[derive(Clone, Debug, PartialEq, Eq, JsonSchema, Opaque)]
#[schemars(with = "String")]
#[opaque(
    name = "Address",
    eq_cost = v2_opaque_cost(context, EQ_32_BYTES_GAS),
    hash_cost = v2_opaque_cost(context, HASH_32_BYTES_GAS),
    serializable,
    json,
    validate = self.is_normal().then_some(()).ok_or(ValueError::InvalidOpaqueTypeMismatch),
)]
pub struct Address {
    mainnet: bool,
    addr_type: AddressType,
    key: PublicKey
}

impl Hash for Address {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key.hash(state);
    }
}

impl Address {
    pub fn new(mainnet: bool, addr_type: AddressType, key: PublicKey) -> Self {
        Self {
            mainnet,
            addr_type,
            key
        }
    }

    // Get the public key from the address
    pub fn get_public_key(&self) -> &PublicKey {
        &self.key
    }

    // Take the public key from the address
    pub fn to_public_key(self) -> PublicKey {
        self.key
    }

    // Get the address type
    pub fn get_type(&self) -> &AddressType {
        &self.addr_type
    }

    // Split the address into its components
    pub fn split(self) -> (PublicKey, AddressType) {
        (self.key, self.addr_type)
    }

    // Change internally the address type to extract the data
    pub fn extract_data_only(&mut self) -> Option<DataElement> {
        let mut addr_type = AddressType::Normal;
        mem::swap(&mut addr_type, &mut self.addr_type);

        match addr_type {
            AddressType::Data(data) => Some(data),
            AddressType::Normal => None
        }
    }

    // Recreate a new address struct without the integrated data
    pub fn extract_data(self) -> (Option<DataElement>, Self) {
        match self.addr_type {
            AddressType::Data(data) => {
                (Some(data), Self::new(self.mainnet, AddressType::Normal, self.key))
            },
            AddressType::Normal => (None, self)
        }
    }

    // Get the extra data in the address if present
    pub fn get_extra_data(&self) -> Option<&DataElement> {
        match &self.addr_type {
            AddressType::Data(data) => Some(data),
            _ => None
        }
    }

    // Check if the address is a normal address (no data integrated)
    pub fn is_normal(&self) -> bool {
        match self.addr_type {
            AddressType::Normal => true,
            _=> false
        }
    }

    // Check if the address is a mainnet address
    pub fn is_mainnet(&self) -> bool {
        self.mainnet
    }

    // Compress the address to a byte array
    // We don't use Serializer trait to avoid storing mainnet bool
    fn compress(&self) -> Result<Vec<u8>, SerializationError> {
        let mut buffer = Vec::new();
        let mut writer = Writer::new(&mut buffer);
        self.key.write(&mut writer)?;
        self.addr_type.write(&mut writer)?;
        Ok(buffer)
    }

    // Read the address from a byte array
    // Hrp validity isn't checked here, it should be done before calling this function
    fn decompress(bytes: &[u8], hrp: &str) -> Result<Self, ReaderError> {
        let mut reader = Reader::new(bytes);
        let mainnet = hrp == PREFIX_ADDRESS;
        let key = PublicKey::read(&mut reader)?;
        let addr_type = AddressType::read(&mut reader)?;
        Ok(Self::new(mainnet, addr_type, key))
    }

    // Search for a data value in the address
    pub fn get_data(&self, name: String, value_type: ValueType) -> Option<&DataValue> {
        match &self.addr_type {
            AddressType::Normal => None,
            AddressType::Data(data) => data.get_value_by_string_key(name, value_type)
        }
    }

    // Returns the address as a string (human readable format)
    pub fn as_string(&self) -> Result<String, Bech32Error> {
        let bits = convert_bits(&self.compress()?, 8, 5, true)?;
        let hrp = if self.is_mainnet() {
            PREFIX_ADDRESS
        } else {
            TESTNET_PREFIX_ADDRESS
        };

        let result = encode(hrp.to_owned(), &bits)?;
        Ok(result)
    }

    // Parse an address from a string (human readable format)
    pub fn from_string(address: &str) -> Result<Self, Error> {
        let (hrp, decoded) = decode(address)?;
        // check that hrp is valid one
        if hrp != PREFIX_ADDRESS && hrp != TESTNET_PREFIX_ADDRESS {
            return Err(Bech32Error::InvalidPrefix(hrp, format!("{} or {}", PREFIX_ADDRESS, TESTNET_PREFIX_ADDRESS)).into())
        }

        let bits = convert_bits(&decoded, 5, 8, false)?;
        let addr = Address::decompress(&bits, hrp.as_str())?;

        // now check that the hrp decoded is the one for the network state
        if (addr.is_mainnet() && hrp != PREFIX_ADDRESS) || (!addr.is_mainnet() && hrp != TESTNET_PREFIX_ADDRESS) {
            let expected = if addr.is_mainnet() {
                PREFIX_ADDRESS
            } else {
                TESTNET_PREFIX_ADDRESS
            };
            return Err(Bech32Error::InvalidPrefix(hrp, expected.to_owned()).into())
        }

        Ok(addr)
    }
}

impl Serializer for Address {
    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.mainnet.write(writer)?;
            self.key.write(writer)?;
            self.addr_type.write(writer)
        })
    }

    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Address, ReaderError> {
        reader.read_with_context(|reader| {
            let mainnet = bool::read(reader)?;
            let key = PublicKey::read(reader)?;
            let addr_type = AddressType::read(reader)?;
            let addr = Address::new(mainnet, addr_type, key);
            Ok(addr)
        })
    }

    fn size(&self) -> usize {
        1 + self.key.size() + self.addr_type.size()
    }
}

impl FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Address::from_string(&s.to_owned())
    }
}

impl Into<PublicKey> for Address {
    fn into(self) -> PublicKey {
        self.to_public_key()
    }
}

impl Into<AddressType> for Address {
    fn into(self) -> AddressType {
        self.addr_type
    }
}

impl Serializer for AddressType {
    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            match self {
                AddressType::Normal => 0u8.write(writer),
                AddressType::Data(data) => {
                    1u8.write(writer)?;
                    data.write(writer)
                }
            }
        })
    }

    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<AddressType, ReaderError> {
        reader.read_with_context(|reader| {
            let _type = match u8::read(reader)? {
                0 => AddressType::Normal,
                1 => {
                    let read = reader.total_read();
                    let addr_type = AddressType::Data(DataElement::read(reader)?);
                    if reader.total_read() - read > EXTRA_DATA_LIMIT_SIZE {
                        debug!("Invalid data in integrated address, maximum size reached");
                        return Err(SerializationError::new(DecodeError::InvalidSize).context(format!("integrated address data occupies {} bytes; maximum is {EXTRA_DATA_LIMIT_SIZE}", reader.total_read() - read)))
                    }

                    addr_type
                },
                tag => return Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown address type tag {tag}")))
            };
            Ok(_type)
        })
    }

    fn size(&self) -> usize {
        match self {
            AddressType::Normal => 1,
            AddressType::Data(data) => 1 + data.size()
        }
    }
}

impl serde::Serialize for Address {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'a> serde::Deserialize<'a> for Address {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where D: serde::Deserializer<'a> {
        let hex = String::deserialize(deserializer)?;
        Address::from_string(&hex).map_err(SerdeError::custom)
    }
}

impl Display for Address {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_string().map_err(|_| fmt::Error)?)
    }
}

#[cfg(test)]
mod tests {
    use crate::contract::{ContractVersion, HASH_32_BYTES_GAS, EQ_32_BYTES_GAS};
    use crate::crypto::{KeyPair, NORMAL_ADDRESS_LEN};
    use xelis_vm::{OpaqueValue, VMContext};

    use super::{Address, AddressType};

    #[test]
    fn address_opaque_costs_are_charged_only_in_v2() {
        let (pub_key, _) = KeyPair::new().split();
        let address = Address::new(false, AddressType::Normal, pub_key.compress());
        for (version, hash_cost, eq_cost) in [
            (None, 0, 0),
            (Some(ContractVersion::V0), 0, 0),
            (Some(ContractVersion::V1), 0, 0),
            (Some(ContractVersion::V2), HASH_32_BYTES_GAS, EQ_32_BYTES_GAS),
        ] {
            let mut context = VMContext::with_gas_limit(1_000);
            if let Some(version) = version {
                context.insert(version);
            }

            address.pre_hash_cost(&mut context).unwrap();
            assert_eq!(context.current_gas_usage(), hash_cost);
            address.pre_eq_cost(&mut context).unwrap();
            assert_eq!(context.current_gas_usage(), hash_cost + eq_cost);
        }
    }

    #[test]
    fn test_serde() {
        let (pub_key, _) = KeyPair::new().split();
        let addr = Address::new(false, AddressType::Normal, pub_key.compress());
        let v = addr.to_string();
        let addr2: Address = Address::from_string(&v).unwrap();
        assert_eq!(addr, addr2);
    }

    #[test]
    fn test_max_size() {
        let (pub_key, _) = KeyPair::new().split();
        let addr = Address::new(false, AddressType::Normal, pub_key.compress());

        let str = addr.to_string();
        assert_eq!(str.len(), NORMAL_ADDRESS_LEN);
    }
}
