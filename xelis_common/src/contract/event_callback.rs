use indexmap::IndexMap;

use crate::{
    contract::{vm::{sum_gas_sources, ContractError}, Source},
    serializer::{Error as SerializationError, *},
};

// Represents an event callback registration
// chunk_id identifies which function chunk to call on the listener contract
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventCallbackRegistration {
    // Chunk ID to invoke on the listener contract
    pub chunk_id: u16,
    // Sources that paid/reserved the callback gas.
    pub gas_sources: IndexMap<Source, u64>,
}

impl EventCallbackRegistration {
    pub fn new(chunk_id: u16, max_gas: u64, source: Source) -> Self {
        Self {
            chunk_id,
            gas_sources: [(source, max_gas)].into(),
        }
    }

    pub fn max_gas(&self) -> Result<u64, ContractError> {
        sum_gas_sources(&self.gas_sources)
    }
}

impl Serializer for EventCallbackRegistration {
    fn write<'ty, 'r, W: Writable>(&self, writer: &mut Writer<'ty, 'r, W>) -> Result<(), SerializationError> {
        writer.write_with_context::<Self>(|writer| {
            self.chunk_id.write(writer)?;
            self.gas_sources.write(writer)
        })
    }

    fn read<'ty, 'r, R: Readable>(reader: &mut Reader<'ty, 'r, R>) -> Result<Self, ReaderError> {
        reader.read_with_context(|reader| {
            Ok(Self {
                chunk_id: u16::read(reader)?,
                gas_sources: IndexMap::read(reader)?,
            })
        })
    }

    fn size(&self) -> usize {
        self.chunk_id.size() + self.gas_sources.size()
    }
}