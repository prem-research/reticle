//!
//! # Reference material
//! [Intel PCK extensions documentation](https://api.trustedservices.intel.com/documents/Intel_SGX_PCK_Certificate_CRL_Spec-1.5.pdf)

use der::{
    Any, AnyRef, Choice, Decode, DecodeValue, FixedTag, Length, Reader, Sequence, Tag, Tagged,
    asn1::{Int, ObjectIdentifier, OctetString, OctetStringRef, SequenceRef},
    oid::{self, AssociatedOid, ObjectIdentifierRef},
};
use libattest::error::Context;
// use sec1::der::asn1::SequenceOf;

use crate::dcap::types;

#[derive(Sequence, Debug)]
struct TaggedField<'a> {
    object_identifier: ObjectIdentifier,
    data: AnyRef<'a>,
}

#[derive(Debug)]
pub struct TcbExtension {
    pub cpu_svn: Box<[u32; 16]>,
    pub pce_svn: u32,
}

impl TcbExtension {
    fn decode<'a>(mut from: AnyRef<'a>) -> Option<TcbExtension> {
        let fields: Vec<TaggedField> = from.decode_as().ok()?;

        let cpu_svn = fields.get(..16)?;
        let cpu_svn = cpu_svn
            .iter()
            .map(|a| {
                (a.data.tag() == Tag::Integer)
                    .then(|| a.data.decode_as::<u32>().ok())
                    .flatten()
            })
            .collect::<Option<Vec<u32>>>()?;

        let cpu_svn = Box::<[u32; 16]>::try_from(cpu_svn).ok()?;

        let pce_svn = fields.get(16).and_then(|TaggedField { data, .. }| {
            (data.tag() == Tag::Integer)
                .then(|| data.decode_as::<u32>().ok())
                .flatten()
        })?;

        Some(TcbExtension { cpu_svn, pce_svn })
    }
}

#[derive(Debug)]
/// Represents a possible encoded field type in the extensions
/// of the PCK Certificate
pub enum SgxExtension<'a> {
    Fmspc(&'a OctetStringRef),
    Tcb(TcbExtension),
    PceId(&'a OctetStringRef),
    Unknown {
        identifier: ObjectIdentifier,
        value: AnyRef<'a>,
    },
}

impl SgxExtension<'_> {
    const FMSPC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113741.1.13.1.4");
    const TCB_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113741.1.13.1.2");
    const PCEID_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113741.1.13.1.3");

    pub fn fmspc(&self) -> Option<types::Fmspc> {
        let Self::Fmspc(fmspc) = self else {
            return None;
        };

        fmspc.as_bytes().try_into().map(types::Fmspc).ok()
    }

    pub fn tcb(&self) -> Option<&TcbExtension> {
        match self {
            Self::Tcb(tcb) => Some(tcb),
            _ => None,
        }
    }

    pub fn pce_id(&self) -> Option<types::PceId> {
        let Self::PceId(pce_id) = self else {
            return None;
        };

        pce_id.as_bytes().try_into().map(types::PceId).ok()
    }
}

impl<'a> Decode<'a> for SgxExtension<'a> {
    type Error = der::Error;

    fn decode<R: der::Reader<'a>>(decoder: &mut R) -> Result<Self, Self::Error> {
        let sequence: TaggedField = decoder.decode()?;

        let extension = match sequence.object_identifier {
            Self::FMSPC_OID => Self::Fmspc(sequence.data.decode_as()?),
            Self::PCEID_OID => Self::PceId(sequence.data.decode_as()?),
            Self::TCB_OID => {
                let tcb = TcbExtension::decode(sequence.data)
                    .ok_or(der::Error::new(der::ErrorKind::Failed, Length::new(0)))?;

                Self::Tcb(tcb)
            }
            _ => Self::Unknown {
                identifier: sequence.object_identifier,
                value: sequence.data,
            },
        };

        Ok(extension)
    }
}

#[derive(Debug)]
/// A collection of SGX Extensions
pub struct SgxExtensions<'a> {
    extensions: Vec<SgxExtension<'a>>,
}

impl SgxExtensions<'_> {
    pub fn fmspc(&self) -> Option<types::Fmspc> {
        self.extensions.iter().find_map(SgxExtension::fmspc)
    }

    pub fn tcb(&self) -> Option<&TcbExtension> {
        self.extensions.iter().find_map(SgxExtension::tcb)
    }

    pub fn pce_id(&self) -> Option<types::PceId> {
        self.extensions.iter().find_map(SgxExtension::pce_id)
    }
}

impl AssociatedOid for SgxExtensions<'_> {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113741.1.13.1");
}

impl<'a> der::Decode<'a> for SgxExtensions<'a> {
    type Error = der::Error;

    fn decode<R: der::Reader<'a>>(decoder: &mut R) -> Result<Self, Self::Error> {
        let extensions: Vec<SgxExtension<'_>> = decoder.decode()?;
        Ok(SgxExtensions { extensions })
    }
}
