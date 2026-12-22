//! Strict wire JSON. Check depth and decoded keys while consuming the stream,
//! before a map can overwrite earlier members.
use serde::de::{self, DeserializeOwned, DeserializeSeed, Visitor};
use serde_json::Value;
use std::fmt;

pub const MAX_JSON: u64 = 256 * 1024;

pub fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    if bytes.len() as u64 > MAX_JSON {
        return Err("JSON exceeds 256 KiB".into());
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = Strict(0).deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    serde_json::from_value(value).map_err(|e| e.to_string())
}

#[derive(Clone, Copy)]
struct Strict(u8);
impl Strict {
    fn nested<E: de::Error>(self) -> Result<Self, E> {
        if self.0 >= 12 {
            Err(E::custom("JSON depth exceeds 12"))
        } else {
            Ok(Self(self.0 + 1))
        }
    }
}
impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("strict JSON")
    }
    fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let nested = self.nested()?;
        let mut map = serde_json::Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if map.contains_key(&k) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            map.insert(k, a.next_value_seed(nested)?);
        }
        Ok(Value::Object(map))
    }
    fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let nested = self.nested()?;
        let mut v = Vec::new();
        while let Some(item) = a.next_element_seed(nested)? {
            v.push(item);
        }
        Ok(Value::Array(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite float"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_duplicates_trailing_data_and_limits() {
        for input in [
            r#"[{"a":1,"\u0061":2}]"#,
            "[] []",
            "1e999",
            "[[[[[[[[[[[[[]]]]]]]]]]]]]",
        ] {
            assert!(parse_json::<Value>(input.as_bytes()).is_err());
        }
        assert!(parse_json::<Value>(&vec![b' '; MAX_JSON as usize + 1]).is_err());
    }
}
