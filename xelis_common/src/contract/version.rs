use crate::serializer::{Error as SerializationError, *};
use std::{fmt, str::FromStr};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, IntoStaticStr, VariantArray};

#[derive(Default, Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema, VariantArray, IntoStaticStr, AsRefStr)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ContractVersion {
    #[default]
    V0,
    V1,
    V2,
}

runtime_context::tid! { impl<'a> TidAble<'a> for ContractVersion }

impl FromStr for ContractVersion {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "v0" | "0" => Ok(ContractVersion::V0),
            "v1" | "1" => Ok(ContractVersion::V1),
            "v2" | "2" => Ok(ContractVersion::V2),
            _ => Err("Invalid contract version"),
        }
    }
}

impl fmt::Display for ContractVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_ref())
    }
}

impl Serializer for ContractVersion {
    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| (*self as u8).write(writer))
    }

    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            match u8::read(reader)? {
                0 => Ok(ContractVersion::V0),
                1 => Ok(ContractVersion::V1),
                2 => Ok(ContractVersion::V2),
                tag => Err(SerializationError::new(DecodeError::InvalidValue).context(format!("unknown contract version tag {tag}"))),
            }
        })
    }

    fn size(&self) -> usize {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ordering() {
        assert!(ContractVersion::V0 < ContractVersion::V1);
        assert!(ContractVersion::V1 < ContractVersion::V2);
    }
}