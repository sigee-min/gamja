//! Borrowed serde traversal shared by the canonical JSON emitter and TOML size check.
//! Keep fields generic so sinks can skip or revisit them without owning their contents.
use serde::{Serialize, ser};
use serde_json::{Error, Result};
use toml_writer::WriteTomlValue;

pub(crate) trait Sink {
    fn scalar<T: Serialize + WriteTomlValue + ?Sized>(&mut self, value: &T) -> Result<()>;
    fn string(&mut self, value: &str) -> Result<()> {
        self.scalar(value)
    }
    fn null(&mut self) -> Result<()>;
    fn array(&mut self, len: Option<usize>, variant: Option<&'static str>) -> Result<()>;
    fn element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()>;
    fn object(&mut self, name: Option<&'static str>, variant: Option<&'static str>) -> Result<()>;
    fn key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()>;
    fn field<T: Serialize + ?Sized>(&mut self, name: Option<&'static str>, value: &T)
    -> Result<()>;
    fn end(&mut self) -> Result<()>;
}

pub(crate) struct Walk<'a, S>(pub &'a mut S);

macro_rules! scalars {
    ($($method:ident: $ty:ty),*) => {
        $(fn $method(self, v: $ty) -> Result<()> { self.0.scalar(&v) })*
    };
}

impl<S: Sink> ser::Serializer for Walk<'_, S> {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    scalars!(serialize_bool: bool, serialize_i8: i8, serialize_i16: i16, serialize_i32: i32,
        serialize_i64: i64, serialize_i128: i128, serialize_u8: u8, serialize_u16: u16,
        serialize_u32: u32, serialize_u64: u64, serialize_u128: u128, serialize_f64: f64,
        serialize_char: char);
    fn serialize_str(self, value: &str) -> Result<()> {
        self.0.string(value)
    }

    fn serialize_f32(self, v: f32) -> Result<()> {
        self.serialize_f64(f64::from(v))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<()> {
        v.serialize(self)
    }
    fn serialize_none(self) -> Result<()> {
        self.0.null()
    }
    fn serialize_unit(self) -> Result<()> {
        self.0.null()
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<()> {
        self.0.null()
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<()> {
        self.0.scalar(variant)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<()> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<()> {
        self.0.object(Some(name), None)?;
        self.0.field(Some(variant), value)?;
        self.0.end()
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Self> {
        self.0.array(len, None)?;
        Ok(self)
    }
    fn serialize_tuple(self, len: usize) -> Result<Self> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<Self> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self> {
        self.0.array(Some(len), Some(variant))?;
        Ok(self)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self> {
        self.0.object(None, None)?;
        Ok(self)
    }
    fn serialize_struct(self, name: &'static str, _: usize) -> Result<Self> {
        self.0.object(Some(name), None)?;
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        name: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self> {
        self.0.object(Some(name), Some(variant))?;
        Ok(self)
    }
}

macro_rules! compound {
    ($trait:ident, $method:ident, $callback:ident $(, $name:ident)?) => {
        impl<S: Sink> ser::$trait for Walk<'_, S> {
            type Ok = ();
            type Error = Error;
            fn $method<T: Serialize + ?Sized>(&mut self, $($name: &'static str,)? value: &T) -> Result<()> {
                self.0.$callback($(Some($name),)? value)
            }
            fn end(self) -> Result<()> { self.0.end() }
        }
    };
}

compound!(SerializeSeq, serialize_element, element);
compound!(SerializeTuple, serialize_element, element);
compound!(SerializeTupleStruct, serialize_field, element);
compound!(SerializeTupleVariant, serialize_field, element);
compound!(SerializeStruct, serialize_field, field, name);
compound!(SerializeStructVariant, serialize_field, field, name);

impl<S: Sink> ser::SerializeMap for Walk<'_, S> {
    type Ok = ();
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        self.0.key(key)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        self.0.field(None, value)
    }
    fn end(self) -> Result<()> {
        self.0.end()
    }
}
