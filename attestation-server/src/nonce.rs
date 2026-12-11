use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use libattest::ByteNonce;
use serde::{Deserialize, Deserializer, de::Error};

/// Helper serde method for deserializing an N const sized
/// nonce parameter
pub(crate) fn deserialize_nonce<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<ByteNonce<N>, D::Error> {
    let value = String::deserialize(deserializer)?;
    let bytes = hex::decode(&value)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(&value))
        .map_err(|_| D::Error::custom("nonce must be hex or unpadded base64url"))?;

    let nonce = Box::<[u8; N]>::try_from(bytes)
        .map_err(|_| D::Error::custom("nonce must decode to exactly 64 bytes"))?;

    Ok(nonce.into())
}
