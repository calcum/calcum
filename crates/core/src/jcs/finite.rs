//! Build the JSON tree in one pass. serde_json's default Value serializer
//! silently turns NaN and infinities into null, including in nested fields.
use super::JcsError;
use alloc::{format, string::String, vec::Vec};
use serde::ser::{self, Serialize, Serializer};
use serde_json::{Map, Value};

type Result<T> = core::result::Result<T, JcsError>;

impl core::fmt::Display for JcsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl core::error::Error for JcsError {}
impl ser::Error for JcsError {
    fn custom<T: core::fmt::Display>(msg: T) -> Self {
        Self::SerializeFailed(format!("{msg}"))
    }
}

pub(super) fn value<T: Serialize + ?Sized>(v: &T) -> Result<Value> {
    v.serialize(Finite)
}

struct Finite;
struct Array(Vec<Value>, Option<&'static str>);
#[derive(Default)]
struct Object {
    fields: Map<String, Value>,
    key: Option<String>,
    variant: Option<&'static str>,
}

fn tagged(tag: Option<&str>, v: Value) -> Value {
    if let Some(tag) = tag {
        Value::Object([(String::from(tag), v)].into_iter().collect())
    } else {
        v
    }
}

macro_rules! scalar {
    ($($method:ident: $ty:ty),*) => {$(
        fn $method(self, v: $ty) -> Result<Value> { Ok(v.into()) }
    )*};
}
macro_rules! number {
    ($($method:ident: $ty:ty),*) => {$(
        fn $method(self, v: $ty) -> Result<Value> {
            serde_json::Number::from_f64(v as f64).map(Value::Number).ok_or(JcsError::NonFiniteFloat)
        }
    )*};
}
impl Serializer for Finite {
    type Ok = Value;
    type Error = JcsError;
    type SerializeSeq = Array;
    type SerializeTuple = Array;
    type SerializeTupleStruct = Array;
    type SerializeTupleVariant = Array;
    type SerializeMap = Object;
    type SerializeStruct = Object;
    type SerializeStructVariant = Object;

    fn serialize_char(self, c: char) -> Result<Value> {
        Ok(String::from(c).into())
    }
    scalar!(serialize_bool: bool, serialize_str: &str, serialize_bytes: &[u8],
        serialize_i8: i8, serialize_i16: i16, serialize_i32: i32, serialize_i64: i64,
        serialize_u8: u8, serialize_u16: u16, serialize_u32: u32, serialize_u64: u64);
    number!(serialize_i128: i128, serialize_u128: u128, serialize_f32: f32, serialize_f64: f64);
    fn serialize_unit(self) -> Result<Value> {
        Ok(Value::Null)
    }
    fn serialize_none(self) -> Result<Value> {
        self.serialize_unit()
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Value> {
        self.serialize_unit()
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, tag: &'static str) -> Result<Value> {
        Ok(tag.into())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> Result<Value> {
        value(v)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        v: &T,
    ) -> Result<Value> {
        value(v)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        tag: &'static str,
        v: &T,
    ) -> Result<Value> {
        Ok(tagged(Some(tag), value(v)?))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Array> {
        Ok(Array(Vec::new(), None))
    }
    fn serialize_tuple(self, _: usize) -> Result<Array> {
        self.serialize_seq(None)
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Array> {
        self.serialize_seq(None)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        tag: &'static str,
        _: usize,
    ) -> Result<Array> {
        Ok(Array(Vec::new(), Some(tag)))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Object> {
        Ok(Object::default())
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Object> {
        self.serialize_map(None)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        tag: &'static str,
        _: usize,
    ) -> Result<Object> {
        Ok(Object {
            variant: Some(tag),
            ..Object::default()
        })
    }
}

macro_rules! array {
    ($trait:ident, $method:ident) => {
        impl ser::$trait for Array {
            type Ok = Value;
            type Error = JcsError;
            fn $method<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<()> {
                self.0.push(value(v)?);
                Ok(())
            }
            fn end(self) -> Result<Value> {
                Ok(tagged(self.1, Value::Array(self.0)))
            }
        }
    };
}
array!(SerializeSeq, serialize_element);
array!(SerializeTuple, serialize_element);
array!(SerializeTupleStruct, serialize_field);
array!(SerializeTupleVariant, serialize_field);

impl Object {
    fn insert<T: Serialize + ?Sized>(&mut self, key: String, v: &T) -> Result<()> {
        if self.fields.insert(key, value(v)?).is_some() {
            return Err(ser::Error::custom("duplicate JSON key"));
        }
        Ok(())
    }
}
impl ser::SerializeMap for Object {
    type Ok = Value;
    type Error = JcsError;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, k: &T) -> Result<()> {
        self.key = Some(match value(k)? {
            Value::String(s) => s,
            v @ (Value::Number(_) | Value::Bool(_)) => format!("{v}"),
            _ => return Err(ser::Error::custom("invalid JSON key")),
        });
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<()> {
        let key = self
            .key
            .take()
            .ok_or_else(|| JcsError::SerializeFailed("missing key".into()))?;
        self.insert(key, v)
    }
    fn end(self) -> Result<Value> {
        Ok(tagged(self.variant, Value::Object(self.fields)))
    }
}
macro_rules! object {
    ($trait:ident) => {
        impl ser::$trait for Object {
            type Ok = Value;
            type Error = JcsError;
            fn serialize_field<T: Serialize + ?Sized>(
                &mut self,
                k: &'static str,
                v: &T,
            ) -> Result<()> {
                self.insert(k.into(), v)
            }
            fn end(self) -> Result<Value> {
                ser::SerializeMap::end(self)
            }
        }
    };
}
object!(SerializeStruct);
object!(SerializeStructVariant);
