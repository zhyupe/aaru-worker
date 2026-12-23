//! Borrow fields and validate arrays one element at a time. Even a frame full of
//! tiny JSON values must not expand into a tree of owned strings and vectors.
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::fmt;

pub(super) type Json = RawValue;

#[derive(Deserialize)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

pub(super) fn text(value: &Json) -> Option<Cow<'_, str>> {
    serde_json::from_str::<Text>(value.get()).ok().map(|s| s.0)
}

// Zod string lengths count UTF-16 code units, not Unicode scalars or UTF-8 bytes.
pub(super) fn bounded<const MAX: usize>(value: &Json) -> bool {
    text(value).is_some_and(|s| !s.is_empty() && s.encode_utf16().nth(MAX).is_none())
}

pub(super) fn boolean(value: &Json) -> bool {
    matches!(value.get(), "true" | "false")
}

pub(super) fn literal_true(value: &Json) -> bool {
    value.get() == "true"
}

// None means absent. In particular, an explicit null is Some(raw "null") and
// must pass the field's validator, including for optional fields.
type Fields<'a, const N: usize> = [Option<&'a Json>; N];

#[derive(PartialEq)]
enum Shape {
    Strict,
    Unique,
    Request,
    Loose,
}

struct Object<'a, const N: usize> {
    names: [&'a str; N],
    shape: Shape,
}

impl<'de, const N: usize> Visitor<'de> for Object<'_, N> {
    type Value = Option<Fields<'de, N>>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut fields = [None; N];
        while let Some(Text(key)) = map.next_key()? {
            if let Some(index) = self.names.iter().position(|name| *name == key.as_ref()) {
                if self.shape == Shape::Unique && fields[index].is_some() {
                    return Ok(None);
                }
                fields[index] = Some(map.next_value()?);
            } else if self.shape == Shape::Loose
                || (self.shape == Shape::Request && matches!(key.as_ref(), "type" | "id"))
            {
                map.next_value::<IgnoredAny>()?;
            } else {
                return Ok(None);
            }
        }
        Ok(Some(fields))
    }
}

impl<const N: usize> Object<'_, N> {
    fn parse<'a>(self, value: &'a Json) -> Option<Fields<'a, N>> {
        let mut reader = serde_json::Deserializer::from_str(value.get());
        reader.deserialize_map(self).ok().flatten()
    }
}

pub(super) fn strict<'a, const N: usize>(
    value: &'a Json,
    names: [&str; N],
) -> Option<Fields<'a, N>> {
    Object {
        names,
        shape: Shape::Strict,
    }
    .parse(value)
}

// Negotiation forbids duplicate keys without changing legacy decoding.
pub(super) fn unique<'a, const N: usize>(
    value: &'a Json,
    names: [&str; N],
) -> Option<Fields<'a, N>> {
    Object {
        names,
        shape: Shape::Unique,
    }
    .parse(value)
}

// The dispatcher has already checked type and id.
pub(super) fn request<'a, const N: usize>(
    value: &'a Json,
    names: [&str; N],
) -> Option<Fields<'a, N>> {
    Object {
        names,
        shape: Shape::Request,
    }
    .parse(value)
}

pub(super) fn loose<'a, const N: usize>(
    value: &'a Json,
    names: [&str; N],
) -> Option<Fields<'a, N>> {
    Object {
        names,
        shape: Shape::Loose,
    }
    .parse(value)
}

struct Array<F> {
    min: usize,
    max: usize,
    valid: F,
}

impl<'de, F: FnMut(&'de Json) -> bool> Visitor<'de> for Array<F> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON array")
    }

    fn visit_seq<S: SeqAccess<'de>>(mut self, mut seq: S) -> Result<bool, S::Error> {
        let mut count = 0;
        while let Some(item) = seq.next_element::<&Json>()? {
            count += 1;
            if count > self.max || !(self.valid)(item) {
                return Ok(false);
            }
        }
        Ok(count >= self.min)
    }
}

pub(super) fn array<'a>(
    value: &'a Json,
    min: usize,
    max: usize,
    valid: impl FnMut(&'a Json) -> bool,
) -> bool {
    let mut reader = serde_json::Deserializer::from_str(value.get());
    reader
        .deserialize_seq(Array { min, max, valid })
        .unwrap_or(false)
}
