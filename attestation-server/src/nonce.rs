use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de::Error};

pub struct NonceParam<T: From<Box<[u8; N]>>, const N: usize>(pub T);

impl<'de, const N: usize, T: From<Box<[u8; N]>>> Deserialize<'de> for NonceParam<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let decoded = hex::decode(&value)
            .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(&value))
            .map_err(|_| {
                D::Error::custom("nonce could not be decoded neither from hex nor base64")
            })?;

        let nonce: Box<[u8; N]> = decoded
            .try_into()
            .map_err(|_| D::Error::custom(format!("nonce is not exactly {N} bytes wide")))?;

        Ok(Self(nonce.into()))
    }
}
