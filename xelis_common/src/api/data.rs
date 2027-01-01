use indexmap::IndexMap;
use schemars::JsonSchema;
use serde::{Serialize, Deserialize};
use thiserror::Error;

use crate::{
    config::MAX_VALUE_DEPTH,
    crypto::Hash,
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
};

#[derive(Debug, Error)]
pub enum DataConversionError {
    #[error("Expected a value")]
    ExpectedValue,
    #[error("Expected an array")]
    ExpectedArray,
    #[error("Expected an element")]
    ExpectedElement,
    #[error("Expected a map")]
    ExpectedMap,
    #[error("Unexpected value type {:?}", _0)]
    UnexpectedValue(ValueType),
}

// All types availables
#[derive(Debug, Serialize, Deserialize, JsonSchema, Eq, PartialEq, Hash, Clone, Copy)]
pub enum ValueType {
    Bool,
    String,
    U8,
    U16,
    U32,
    U64,
    U128,
    Hash,
    Blob,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema, Eq, PartialEq, Hash, Clone)]
pub enum ElementType {
    // Single value
    Value(ValueType),
    // Array of elements
    Array,
    // Map<K, V> of elements
    Fields,
}

impl ValueType {
    pub fn is_number(&self) -> bool {
        match self {
            Self::U128 |
            Self::U64 |
            Self::U32 |
            Self::U16 |
            Self::U8 => true,
            _ => false
        }
    }
}

impl Serializer for ValueType {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            Ok(match u8::read(reader)? {
                0 => Self::Bool,
                1 => Self::String,
                2 => Self::U8,
                3 => Self::U16,
                4 => Self::U32,
                5 => Self::U64,
                6 => Self::U128,
                7 => Self::Hash,
                8 => Self::Blob,
                tag => return Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown data value type tag {tag}")))
            })
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            match self {
                Self::Bool => 0u8.write(writer),
                Self::String => 1u8.write(writer),
                Self::U8 => 2u8.write(writer),
                Self::U16 => 3u8.write(writer),
                Self::U32 => 4u8.write(writer),
                Self::U64 => 5u8.write(writer),
                Self::U128 => 6u8.write(writer),
                Self::Hash => 7u8.write(writer),
                Self::Blob => 8u8.write(writer)
            }
        })
    }

    fn size(&self) -> usize {
        1
    }

}

// This enum allows complex structures with multi depth if necessary
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(untagged)]
pub enum DataElement {
    Value(DataValue),
    // For two next variants, we support up to 255 (u8::MAX) elements maximum
    Array(Vec<DataElement>),
    // Key-Value map with key as DataValue and value as DataElement
    Fields(IndexMap<DataValue, DataElement>),
}

impl DataElement {
    pub fn has_key(&self, key: &DataValue) -> bool {
        let Self::Fields(fields) = &self else {
            return false
        };

        fields.contains_key(key)
    }

    pub fn get_value_by_key(&self, key: &DataValue, value_type: Option<ValueType>) -> Option<&DataValue> {
        let Self::Fields(data) = &self else {
            return None
        };

        let Self::Value(value) = data.get(key)? else {
            return None;
        };

        if let Some(data_type) = value_type {
            if value.kind() != data_type {
                return None
            }
        }

        Some(value)
    }

    pub fn get_value_by_string_key(&self, name: String, value_type: ValueType) -> Option<&DataValue> {
        self.get_value_by_key(&DataValue::String(name), Some(value_type))
    }

    pub fn kind(&self) -> ElementType {
        match self {
            Self::Array(_) => ElementType::Array,
            Self::Fields(_) => ElementType::Fields,
            Self::Value(value) => ElementType::Value(value.kind()),
        }
    }

    pub fn to_value(self) -> Result<DataValue, DataConversionError> {
        match self {
            Self::Value(v) => Ok(v),
            _ => Err(DataConversionError::ExpectedValue)
        }
    }

    pub fn to_array(self) -> Result<Vec<DataElement>, DataConversionError> {
        match self {
            Self::Array(v) => Ok(v),
            _ => Err(DataConversionError::ExpectedArray)
        }
    }

    pub fn to_map(self) -> Result<IndexMap<DataValue, DataElement>, DataConversionError> {
        match self {
            Self::Fields(v) => Ok(v),
            _ => Err(DataConversionError::ExpectedMap)
        }
    }

    pub fn as_value(&self) -> Result<&DataValue, DataConversionError> {
        match self {
            Self::Value(v) => Ok(v),
            _ => Err(DataConversionError::ExpectedValue)
        }
    }

    pub fn as_array(&self) -> Result<&Vec<DataElement>, DataConversionError> {
        match self {
            Self::Array(v) => Ok(v),
            _ => Err(DataConversionError::ExpectedArray)
        }
    }

    pub fn as_map(&self) -> Result<&IndexMap<DataValue, DataElement>, DataConversionError> {
        match self {
            Self::Fields(v) => Ok(v),
            _ => Err(DataConversionError::ExpectedMap)
        }
    }
} 

impl Serializer for DataElement {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            enum Pending {
                Array { remaining: u8, values: Vec<DataElement> },
                Fields { remaining: u8, fields: IndexMap<DataValue, DataElement>, key: DataValue },
            }

            let mut stack = Vec::new();

            'read: loop {
                let mut value = match u8::read(reader)? {
                    0 => Self::Value(DataValue::read(reader)?),
                    tag @ (1 | 2) => {
                        let remaining = u8::read(reader)?;
                        if remaining == 0 {
                            if tag == 1 {
                                Self::Array(Vec::new())
                            } else {
                                Self::Fields(IndexMap::new())
                            }
                        } else {
                            if stack.len() >= MAX_VALUE_DEPTH {
                                return Err(SerializationError::new(DecodeError::InvalidValue).context(format!("data element nesting exceeds the maximum depth of {MAX_VALUE_DEPTH}")));
                            }

                            let pending = if tag == 1 {
                                Pending::Array { remaining, values: Vec::new() }
                            } else {
                                let key = DataValue::read(reader)?;
                                Pending::Fields { remaining, fields: IndexMap::new(), key }
                            };
                            stack.push(pending);
                            continue;
                        }
                    },
                    tag => return Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown data element tag {tag}")))
                };

                // Attach the decoded value and propagate each completed container to its parent.
                while let Some(pending) = stack.pop() {
                    value = match pending {
                        Pending::Array { remaining, mut values } => {
                            values.push(value);
                            if remaining > 1 {
                                stack.push(Pending::Array { remaining: remaining - 1, values });
                                continue 'read;
                            }
                            Self::Array(values)
                        },
                        Pending::Fields { remaining, mut fields, key } => {
                            fields.insert(key, value);
                            if remaining > 1 {
                                let key = DataValue::read(reader)?;
                                stack.push(Pending::Fields { remaining: remaining - 1, fields, key });
                                continue 'read;
                            }
                            Self::Fields(fields)
                        }
                    };
                }

                return Ok(value);
            }
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            match self {
                Self::Value(value) => {
                    0u8.write(writer)?;
                    value.write(writer)
                }
                Self::Array(values) => {
                    1u8.write(writer)?;
                    (values.len() as u8).write(writer)?; // we accept up to 255 values
                    for value in values {
                        value.write(writer)?;    
                    }
                    Ok(())
                }
                Self::Fields(fields) => {
                    2u8.write(writer)?;
                    (fields.len() as u8).write(writer)?;
                    for (key, value) in fields {
                        key.write(writer)?;
                        value.write(writer)?;
                    }
                    Ok(())
                }
            }
        })
    }

    fn size(&self) -> usize {
        1 + match self {
            Self::Value(value) => value.size(),
            Self::Array(values) => {
                let mut size = 1;
                for value in values {
                    size += value.size();
                }
                size
            },
            Self::Fields(fields) => {
                let mut size = 1;
                for (key, value) in fields {
                    size += key.size() + value.size();
                }
                size
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq, Hash, Clone, JsonSchema)]
#[serde(untagged)]
pub enum DataValue {
    Bool(bool),
    String(String),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Hash(Hash),
    // This is a specific type for optimized size of binary data
    // Because above variants rewrite for each element the byte of the element and of each value
    // It supports up to 65535 bytes (u16::MAX)
    Blob(Vec<u8>),
}

impl DataValue {
    pub fn kind(&self) -> ValueType {
        match self {
            Self::Bool(_) => ValueType::Bool,
            Self::String(_) => ValueType::String,
            Self::U8(_) => ValueType::U8,
            Self::U16(_) => ValueType::U16,
            Self::U32(_) => ValueType::U32,
            Self::U64(_) => ValueType::U64,
            Self::U128(_) => ValueType::U128,
            Self::Hash(_) => ValueType::Hash,
            Self::Blob(_) => ValueType::Blob
        }
    }

    pub fn to_bool(self) -> Result<bool, DataConversionError> {
        match self {
            Self::Bool(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_string(self) -> Result<String, DataConversionError> {
        match self {
            Self::String(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_u8(self) -> Result<u8, DataConversionError> {
        match self {
            Self::U8(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_u16(self) -> Result<u16, DataConversionError> {
        match self {
            Self::U16(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_u32(self) -> Result<u32, DataConversionError> {
        match self {
            Self::U32(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_u64(self) -> Result<u64, DataConversionError> {
        match self {
            Self::U64(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_u128(self) -> Result<u128, DataConversionError> {
        match self {
            Self::U128(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_hash(self) -> Result<Hash, DataConversionError> {
        match self {
            Self::Hash(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_blob(self) -> Result<Vec<u8>, DataConversionError> {
        match self {
            Self::Blob(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn to_type<T: Serializer>(self) -> Result<T, DataConversionError> {
        match &self {
            Self::Blob(v) => T::from_bytes(&v).map_err(|_| DataConversionError::UnexpectedValue(self.kind())),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_bool(&self) -> Result<bool, DataConversionError> {
        match self {
            Self::Bool(v) => Ok(*v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_string(&self) -> Result<&String, DataConversionError> {
        match self {
            Self::String(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_u8(&self) -> Result<u8, DataConversionError> {
        match self {
            Self::U8(v) => Ok(*v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_u16(&self) -> Result<u16, DataConversionError> {
        match self {
            Self::U16(v) => Ok(*v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_u32(&self) -> Result<u32, DataConversionError> {
        match self {
            Self::U32(v) => Ok(*v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_u64(&self) -> Result<u64, DataConversionError> {
        match self {
            Self::U64(v) => Ok(*v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_u128(&self) -> Result<u128, DataConversionError> {
        match self {
            Self::U128(v) => Ok(*v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_hash(&self) -> Result<&Hash, DataConversionError> {
        match self {
            Self::Hash(v) => Ok(v),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    pub fn as_type<T: Serializer>(&self) -> Result<T, DataConversionError> {
        match self {
            Self::Blob(v) => T::from_bytes(&v).map_err(|_| DataConversionError::UnexpectedValue(self.kind())),
            _ => Err(DataConversionError::UnexpectedValue(self.kind()))
        }
    }

    fn read_with_type<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>, value_type: ValueType) -> Result<Self, ReaderError> {
        Ok(match value_type {
            ValueType::Bool => Self::Bool(bool::read(reader)?),
            ValueType::String => Self::String(String::read(reader)?),
            ValueType::U8 => Self::U8(u8::read(reader)?),
            ValueType::U16 => Self::U16(u16::read(reader)?),
            ValueType::U32 => Self::U32(u32::read(reader)?),
            ValueType::U64 => Self::U64(u64::read(reader)?),
            ValueType::U128 => Self::U128(u128::read(reader)?),
            ValueType::Hash => Self::Hash(Hash::read(reader)?),
            ValueType::Blob => Self::Blob(Vec::read(reader)?)
        })
    }

    fn write_no_type<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        match self {
            Self::Bool(bool) => bool.write(writer),
            Self::String(string) => string.write(writer),
            Self::U8(value) => value.write(writer),
            Self::U16(value) => value.write(writer),
            Self::U32(value) => value.write(writer),
            Self::U64(value) => value.write(writer),
            Self::U128(value) => value.write(writer),
            Self::Hash(hash) => hash.write(writer),
            Self::Blob(blob) => blob.write(writer),
        }
    }
}

impl ToString for DataValue {
    fn to_string(&self) -> String {
        match self {
            Self::Bool(v) => format!("{}", v),
            Self::String(v) => format!("{}", v),
            Self::U8(v) => format!("{}", v),
            Self::U16(v) => format!("{}", v),
            Self::U32(v) => format!("{}", v),
            Self::U64(v) => format!("{}", v),
            Self::U128(v) => format!("{}", v),
            Self::Hash(v) => format!("{}", v),
            Self::Blob(v) => format!("{:?}", v)
        }
    }
}

impl Serializer for DataValue {
    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            let value_type = ValueType::read(reader)?;
            Self::read_with_type(reader, value_type)
        })
    }

    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.kind().write(writer)?;
            self.write_no_type(writer)
        })
    }

    fn size(&self) -> usize {
        let size = match self {
            Self::Bool(v) => v.size(),
            Self::String(v) => v.size(),
            Self::U8(v) => v.size(),
            Self::U16(v) => v.size(),
            Self::U32(v) => v.size(),
            Self::U64(v) => v.size(),
            Self::U128(v) => v.size(),
            Self::Hash(hash) => hash.size(),
            Self::Blob(blob) => blob.size()
        };
        // 1 byte for the type
        size + 1
    }
}

macro_rules! impl_data_value_vec {
    ($(($type:ident, $type2:ident)),*) => {
        $(
            impl From<Vec<$type2>> for DataElement {
                fn from(value: Vec<$type2>) -> Self {
                    Self::Array(value.into_iter().map(|v| v.into()).collect())
                }
            }

            impl TryInto<Vec<$type2>> for DataElement {
                type Error = DataConversionError;

                fn try_into(self) -> Result<Vec<$type2>, Self::Error> {
                    match self {
                        Self::Array(v) => v.into_iter().map(|v| v.try_into()).collect(),
                        _ => Err(DataConversionError::ExpectedArray)
                    }
                }
            }
        )*
    };

}
macro_rules! impl_data_value {
    ($(($type:ident, $type2:ident)),*) => {
        $(
            impl From<$type2> for DataValue {
                fn from(value: $type2) -> Self {
                    Self::$type(value)
                }
            }

            impl From<$type2> for DataElement {
                fn from(value: $type2) -> Self {
                    DataElement::Value(value.into())
                }
            }

            impl TryInto<$type2> for DataValue {
                type Error = DataConversionError;

                fn try_into(self) -> Result<$type2, Self::Error> {
                    match self {
                        Self::$type(v) => Ok(v),
                        _ => Err(DataConversionError::UnexpectedValue(self.kind()))
                    }
                }
            }

            impl TryInto<$type2> for DataElement {
                type Error = DataConversionError;

                fn try_into(self) -> Result<$type2, Self::Error> {
                    match self {
                        DataElement::Value(v) => v.try_into(),
                        _ => Err(DataConversionError::ExpectedValue)
                    }
                }
            }
        )*
    };
}

type Blob = Vec<u8>;

impl_data_value!(
    (String, String),
    (Hash, Hash),
    (U8, u8),
    (U16, u16),
    (U32, u32),
    (U64, u64),
    (U128, u128),
    (Bool, bool),
    (Blob, Blob)
);

// u8 is missing because it's already implemented by Blob type
impl_data_value_vec!(
    (String, String),
    (Hash, Hash),
    (U16, u16),
    (U32, u32),
    (U64, u64),
    (U128, u128),
    (Bool, bool),
    (Blob, Blob)
);

// Special case
impl From<&str> for DataValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

impl From<&str> for DataElement {
    fn from(value: &str) -> Self {
        DataElement::Value(value.into())
    }
}

impl From<Vec<&str>> for DataElement {
    fn from(value: Vec<&str>) -> Self {
        Self::Array(value.into_iter().map(|v| v.into()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_into() {
        let value = DataValue::U8(10);
        let element = DataElement::Value(value.clone());
        assert_eq!(element.size(), element.to_bytes().unwrap().len());
        let value2: u8 = element.try_into().unwrap();
        assert_eq!(value2, 10);

        let array: DataElement = vec![0u64, 24u64, 37u64, 55u64].into();
        let array2: Vec<u64> = array.try_into().unwrap();
        assert_eq!(array2, vec![0, 24, 37, 55]);
    }

    #[test]
    fn test_serialize_vec_u64() {
        let val = vec![0u64; 5];
        let data: DataElement = val.clone().into();
        let elem = DataElement::from_bytes(&data.to_bytes().unwrap()).unwrap();
        assert_eq!(data, elem);
        assert_eq!(data.size(), elem.to_bytes().unwrap().len());

        let val2: Vec<u64> = elem.try_into().unwrap();
        assert_eq!(val, val2);
    }

    #[test]
    fn test_blob() {
        let data = vec![0u8; 1000];
        let element: DataElement = data.clone().into();
        let element2: Vec<u8> = element.try_into().unwrap();
        assert_eq!(data, element2);

        let json = "[0, 55, 77, 99, 88, 77]";
        let element: DataElement = serde_json::from_str(json).unwrap();
        assert_eq!(element.kind(), ElementType::Value(ValueType::Blob));
    }

    #[test]
    fn test_array() {
        // Mixed types
        let json = "[0, 55, 77, 99, 88, 77, false]";
        let element: DataElement = serde_json::from_str(json).unwrap();
        assert_eq!(element.kind(), ElementType::Array);

        // Using integer types
        let json = "[0, 55, 77, 99, 88, 777777]";
        let element: DataElement = serde_json::from_str(json).unwrap();
        assert_eq!(element.kind(), ElementType::Array);
    }

    #[test]
    fn test_map() {
        let json = r#"{"name": "John", "age": 25, "is_active": true}"#;
        let element: DataElement = serde_json::from_str(json).unwrap();
        assert_eq!(element.kind(), ElementType::Fields);

        let bytes = element.to_bytes().unwrap();
        let element2 = DataElement::from_bytes(&bytes).unwrap();
        assert_eq!(element, element2);
    }

    #[test]
    fn test_map_array() {
        let json = r#"{"name": "John", "age": 25, "is_active": true, "friends": [0, 1, 2, 3, 4]}"#;
        let element: DataElement = serde_json::from_str(json).unwrap();
        assert_eq!(element.kind(), ElementType::Fields);

        let bytes = element.to_bytes().unwrap();
        let element2 = DataElement::from_bytes(&bytes).unwrap();
        assert_eq!(element, element2);
    }

    #[test]
    fn test_binary_nesting_depth() {
        let mut element = DataElement::Array(Vec::new());
        for depth in 0..MAX_VALUE_DEPTH {
            element = if depth % 2 == 0 {
                DataElement::Array(vec![element])
            } else {
                DataElement::Fields(IndexMap::from([(DataValue::Bool(true), element)]))
            };
        }

        let bytes = element.to_bytes().unwrap();
        assert_eq!(DataElement::from_bytes(&bytes).unwrap(), element);

        let array = DataElement::Array(vec![element.clone()]);
        let map = DataElement::Fields(IndexMap::from([(DataValue::Bool(true), element)]));
        assert!(DataElement::from_bytes(&array.to_bytes().unwrap()).is_err());
        assert!(DataElement::from_bytes(&map.to_bytes().unwrap()).is_err());
    }

    #[test]
    fn test_dummy_struct() {
        #[derive(Debug, Serialize, Deserialize, Clone)]
        struct Dummy {
            name: String,
            age: u8,
            is_active: bool,
            friends: Vec<u8>
        }

        impl Serializer for Dummy {
            fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
                reader.read_with_context(|reader| {
                    let name = String::read(reader)?;
                    let age = u8::read(reader)?;
                    let is_active = bool::read(reader)?;
                    let friends = Vec::<u8>::read(reader)?;
                    Ok(Self {
                        name,
                        age,
                        is_active,
                        friends
                    })
                })
            }

            fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
                writer.write_with_context::<Self>(|writer| {
                    self.name.write(writer)?;
                    self.age.write(writer)?;
                    self.is_active.write(writer)?;
                    self.friends.write(writer)
                })
            }

            fn size(&self) -> usize {
                self.name.size() + self.age.size() + self.is_active.size() + self.friends.size()
            }
        }

        let dummy = Dummy {
            name: "John".to_string(),
            age: 25,
            is_active: true,
            friends: vec![0, 1, 2, 3, 4]
        };

        let value = DataValue::Blob(dummy.to_bytes().unwrap());
        assert_eq!(value.kind(), ValueType::Blob);

        let dummy: Dummy = value.to_type().unwrap();
        assert_eq!(dummy.name, "John");
        assert_eq!(dummy.age, 25);
        assert_eq!(dummy.is_active, true);
        assert_eq!(dummy.friends, vec![0, 1, 2, 3, 4]);
    }
}
