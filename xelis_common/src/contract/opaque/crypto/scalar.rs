use matriochka::OptionExt;
use curve25519_dalek::Scalar;
use serde::{Deserialize, Serialize};
use sha3::Sha3_512;
use xelis_vm::{
    RuntimeValue,
    Heap,
    Opaque,
    traits::DynSerializable,
    VMContext,
    EnvironmentError,
    FnInstance,
    FnParams,
    FnReturnType,
    Primitive,
    SysCallResult
};

use crate::{
    contract::{
        HASH_32_BYTES_GAS,
        ModuleMetadata,
        ContractMetadata,
        OpaqueRistrettoPoint,
        SCALAR_OPAQUE_ID
    },
    crypto::{
        elgamal::SCALAR_SIZE,
        proofs::G
    },
    serializer::{Error as SerializationError, Serializer, Writer},
};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Opaque)]
#[opaque(name = "Scalar", json, serializable, hash_cost = HASH_32_BYTES_GAS, eq_cost = 100)]
pub struct OpaqueScalar(pub Scalar);

impl DynSerializable for OpaqueScalar {
    fn serialize(&self, buffer: &mut Vec<u8>) -> Result<usize, SerializationError> {
        let start = buffer.len();
        let mut writer = Writer::new(&mut *buffer);
        SCALAR_OPAQUE_ID.write(&mut writer)?;
        self.0.write(&mut writer)?;
        Ok(buffer.len() - start)
    }

    fn get_size(&self) -> Result<usize, SerializationError> {
        Ok(SCALAR_SIZE)
    }
}

pub fn scalar_from_u64(_: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let value = params[0]
        .as_u64(heap)?;

    let scalar = Scalar::from(value);
    Ok(SysCallResult::Return(OpaqueScalar(scalar).into()))
}

pub fn scalar_invert(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;

        if zelf.0 == Scalar::ZERO {
            return Err(EnvironmentError::Static("Division by zero"));
        }

        let inverted = zelf.0.invert();
        Ok(SysCallResult::Return(OpaqueScalar(inverted).into()))
    })
}

pub fn scalar_is_zero(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;
        let is_zero = zelf.0 == Scalar::ZERO;

        Ok(SysCallResult::Return(Primitive::Boolean(is_zero).into()))
    })
}

pub fn scalar_mul_base(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;

        let point = zelf.0 * (*G);

        Ok(SysCallResult::Return(OpaqueRistrettoPoint::Decompressed(
            None,
            point,
        ).into()))
    })
}

pub fn scalar_add(zelf: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;
        let other: &OpaqueScalar = params[0]
            .as_ref(heap)
            .as_opaque_type()?;

        let result = zelf.0 + other.0;
        Ok(SysCallResult::Return(OpaqueScalar(result).into()))
    })
}

pub fn scalar_sub(zelf: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;
        let other: &OpaqueScalar = params[0]
            .as_ref(heap)
            .as_opaque_type()?;

        let result = zelf.0 - other.0;
        Ok(SysCallResult::Return(OpaqueScalar(result).into()))
    })
}

pub fn scalar_mul(zelf: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;
        let other: &OpaqueScalar = params[0]
            .as_ref(heap)
            .as_opaque_type()?;

        let result = zelf.0 * other.0;
        Ok(SysCallResult::Return(OpaqueScalar(result).into()))
    })
}

pub fn scalar_div(zelf: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;
        let other: &OpaqueScalar = params[0]
            .as_ref(heap)
            .as_opaque_type()?;

        if other.0 == Scalar::ZERO {
            return Err(EnvironmentError::Static("Division by zero"));
        }

        let result = zelf.0 * other.0.invert();
        Ok(SysCallResult::Return(OpaqueScalar(result).into()))
    })
}

pub fn scalar_from_bytes(_: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let bytes: [u8; SCALAR_SIZE] = params.remove(0).into_owned(heap)?.to_bytes()?
        .try_into()
        .ok()
        .context("Expected a byte array of length 32")?;

    let scalar = Scalar::from_canonical_bytes(bytes)
        .into_option()
        .map(|scalar| OpaqueScalar(scalar).into())
        .unwrap_or_default();

    Ok(SysCallResult::Return(scalar))
}

pub fn scalar_to_bytes(zelf: FnInstance, _: FnParams<'_>, _: &ModuleMetadata<'_>, _: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let zelf = zelf?;
    heap.with_value(zelf, |zelf, _heap| {
        let zelf: &OpaqueScalar = zelf.as_opaque_type()?;
        let bytes = zelf.0.to_bytes().to_vec();

        Ok(SysCallResult::Return(RuntimeValue::Bytes(bytes).into()))
    })
}

pub fn scalar_hash_from_bytes(_: FnInstance, params: FnParams<'_>, _: &ModuleMetadata<'_>, context: &mut VMContext, heap: &mut Heap) -> FnReturnType<ContractMetadata> {
    let bytes = params[0]
        .as_ref(heap)
        .as_bytes()?;

    context.increase_gas_usage(bytes.len() as u64 * 23)?;

    let scalar = Scalar::hash_from_bytes::<Sha3_512>(&bytes);
    Ok(SysCallResult::Return(OpaqueScalar(scalar).into()))
}