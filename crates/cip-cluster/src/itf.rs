#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    unsafe_code
)]

//! Zero-dependency parser for Informal Trace Format (ITF) JSON emitted by Quint/Apalache.
//!
//! Uses only `serde_json::Value` and iterative bounded traversal (no recursion, no extra crates).

use std::collections::BTreeMap;

use serde_json::Value;

const MAX_DECODE_NODES: usize = 200_000;
const MAX_DECODE_DEPTH: usize = 64;

/// Structured error returned when parsing or reading an ITF trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItfError {
    pub message: String,
}

impl ItfError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ItfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ItfError {}

impl From<ItfError> for String {
    fn from(err: ItfError) -> Self {
        err.message
    }
}

/// Decoded ITF value preserving Quint's tagged encodings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ItfValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    List(Vec<ItfValue>),
    Set(Vec<ItfValue>),
    Tuple(Vec<ItfValue>),
    Map(Vec<(ItfValue, ItfValue)>),
    Record(BTreeMap<String, ItfValue>),
    Variant { tag: String, value: Box<ItfValue> },
}

/// Decoded ITF trace document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItfTrace {
    pub meta: BTreeMap<String, ItfValue>,
    pub vars: Vec<String>,
    pub states: Vec<BTreeMap<String, ItfValue>>,
}

impl ItfTrace {
    /// Parses an ITF JSON string into a strongly typed `ItfTrace`.
    pub(crate) fn parse_str(input: &str) -> Result<Self, ItfError> {
        let raw: Value =
            serde_json::from_str(input).map_err(|err| ItfError::new(format!("bad JSON: {err}")))?;
        Self::from_json(&raw)
    }

    /// Parses a `serde_json::Value` into an `ItfTrace`.
    pub(crate) fn from_json(root: &Value) -> Result<Self, ItfError> {
        let obj = root
            .as_object()
            .ok_or_else(|| ItfError::new("ITF root must be a JSON object"))?;

        let meta = match obj.get("#meta") {
            Some(v) => match decode_value(v)? {
                ItfValue::Record(map) => map,
                other => {
                    return Err(ItfError::new(format!(
                        "#meta must be an object, got {other:?}"
                    )));
                }
            },
            None => BTreeMap::new(),
        };

        let vars = parse_vars(obj.get("vars"))?;
        let states = parse_states(obj.get("states"))?;
        Ok(Self { meta, vars, states })
    }
}

fn parse_vars(raw: Option<&Value>) -> Result<Vec<String>, ItfError> {
    let arr = raw
        .and_then(Value::as_array)
        .ok_or_else(|| ItfError::new("ITF missing 'vars' array"))?;
    let mut vars = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item
            .as_str()
            .ok_or_else(|| ItfError::new("ITF 'vars' entries must be strings"))?;
        vars.push(name.to_string());
    }
    Ok(vars)
}

fn parse_states(raw: Option<&Value>) -> Result<Vec<BTreeMap<String, ItfValue>>, ItfError> {
    let arr = raw
        .and_then(Value::as_array)
        .ok_or_else(|| ItfError::new("ITF missing 'states' array"))?;
    let mut states = Vec::with_capacity(arr.len());
    for (idx, state_val) in arr.iter().enumerate() {
        let decoded =
            decode_value(state_val).map_err(|err| ItfError::new(format!("state[{idx}]: {err}")))?;
        match decoded {
            ItfValue::Record(map) => states.push(map),
            other => {
                return Err(ItfError::new(format!(
                    "state[{idx}] must be an object, got {other:?}"
                )));
            }
        }
    }
    Ok(states)
}

enum Frame<'a> {
    Enter(&'a Value, usize),
    BuildList(usize),
    BuildSet(usize),
    BuildTuple(usize),
    BuildMap(usize),
    BuildRecord(Vec<String>),
    BuildVariant(String),
}

fn decode_value(root: &Value) -> Result<ItfValue, ItfError> {
    let mut stack: Vec<Frame<'_>> = vec![Frame::Enter(root, 0)];
    let mut values: Vec<ItfValue> = Vec::new();
    let mut steps = 0usize;

    while let Some(frame) = stack.pop() {
        steps = steps.saturating_add(1);
        if steps > MAX_DECODE_NODES {
            return Err(ItfError::new("ITF value exceeds node limit"));
        }
        match frame {
            Frame::Enter(v, depth) => push_enter(v, depth, &mut stack, &mut values)?,
            Frame::BuildList(len) => {
                let items = pop_n(&mut values, len)?;
                values.push(ItfValue::List(items));
            }
            Frame::BuildSet(len) => {
                let items = pop_n(&mut values, len)?;
                values.push(ItfValue::Set(items));
            }
            Frame::BuildTuple(len) => {
                let items = pop_n(&mut values, len)?;
                values.push(ItfValue::Tuple(items));
            }
            Frame::BuildMap(pairs) => {
                let flat = pop_n(&mut values, pairs.saturating_mul(2))?;
                let mut entries = Vec::with_capacity(pairs);
                let mut iter = flat.into_iter();
                for _ in 0..pairs {
                    let key = iter
                        .next()
                        .ok_or_else(|| ItfError::new("missing map key during decode"))?;
                    let val = iter
                        .next()
                        .ok_or_else(|| ItfError::new("missing map value during decode"))?;
                    entries.push((key, val));
                }
                values.push(ItfValue::Map(entries));
            }
            Frame::BuildRecord(keys) => {
                let decoded = pop_n(&mut values, keys.len())?;
                let mut map = BTreeMap::new();
                for (k, v) in keys.into_iter().zip(decoded) {
                    map.insert(k, v);
                }
                values.push(ItfValue::Record(map));
            }
            Frame::BuildVariant(tag) => {
                let inner = values
                    .pop()
                    .ok_or_else(|| ItfError::new("missing variant payload"))?;
                values.push(ItfValue::Variant {
                    tag,
                    value: Box::new(inner),
                });
            }
        }
    }

    if values.len() != 1 {
        return Err(ItfError::new("ITF decoder ended with unbalanced stack"));
    }
    values
        .pop()
        .ok_or_else(|| ItfError::new("ITF decoder produced no value"))
}

fn push_enter<'a>(
    v: &'a Value,
    depth: usize,
    stack: &mut Vec<Frame<'a>>,
    values: &mut Vec<ItfValue>,
) -> Result<(), ItfError> {
    if depth > MAX_DECODE_DEPTH {
        return Err(ItfError::new("ITF nesting depth exceeded"));
    }
    match v {
        Value::Null => values.push(ItfValue::Null),
        Value::Bool(b) => values.push(ItfValue::Bool(*b)),
        Value::Number(n) => {
            let num = n
                .as_i64()
                .map(i128::from)
                .ok_or_else(|| ItfError::new(format!("unsupported JSON number {n}")))?;
            values.push(ItfValue::Int(num));
        }
        Value::String(s) => values.push(ItfValue::Str(s.clone())),
        Value::Array(arr) => {
            stack.push(Frame::BuildList(arr.len()));
            for item in arr.iter().rev() {
                stack.push(Frame::Enter(item, depth.saturating_add(1)));
            }
        }
        Value::Object(obj) => push_object(obj, depth, stack, values)?,
    }
    Ok(())
}

fn push_object<'a>(
    obj: &'a serde_json::Map<String, Value>,
    depth: usize,
    stack: &mut Vec<Frame<'a>>,
    values: &mut Vec<ItfValue>,
) -> Result<(), ItfError> {
    let next_depth = depth.saturating_add(1);
    if let Some(raw) = obj.get("#bigint") {
        let s = raw
            .as_str()
            .ok_or_else(|| ItfError::new("#bigint value must be a string"))?;
        let parsed = s
            .parse::<i128>()
            .map_err(|err| ItfError::new(format!("invalid #bigint '{s}': {err}")))?;
        values.push(ItfValue::Int(parsed));
        return Ok(());
    }
    if let Some(raw) = obj.get("#set") {
        let arr = raw
            .as_array()
            .ok_or_else(|| ItfError::new("#set value must be an array"))?;
        stack.push(Frame::BuildSet(arr.len()));
        for item in arr.iter().rev() {
            stack.push(Frame::Enter(item, next_depth));
        }
        return Ok(());
    }
    if let Some(raw) = obj.get("#tup") {
        let arr = raw
            .as_array()
            .ok_or_else(|| ItfError::new("#tup value must be an array"))?;
        stack.push(Frame::BuildTuple(arr.len()));
        for item in arr.iter().rev() {
            stack.push(Frame::Enter(item, next_depth));
        }
        return Ok(());
    }
    if let Some(raw) = obj.get("#map") {
        let arr = raw
            .as_array()
            .ok_or_else(|| ItfError::new("#map value must be an array"))?;
        stack.push(Frame::BuildMap(arr.len()));
        for pair in arr.iter().rev() {
            let pair_arr = pair
                .as_array()
                .ok_or_else(|| ItfError::new("#map entry must be a [key, value] array"))?;
            let (Some(k), Some(val)) = (pair_arr.first(), pair_arr.get(1)) else {
                return Err(ItfError::new("#map entry must have exactly 2 elements"));
            };
            if pair_arr.len() != 2 {
                return Err(ItfError::new("#map entry must have exactly 2 elements"));
            }
            stack.push(Frame::Enter(val, next_depth));
            stack.push(Frame::Enter(k, next_depth));
        }
        return Ok(());
    }
    if obj.len() == 2 {
        if let (Some(tag_val), Some(payload)) = (obj.get("tag"), obj.get("value")) {
            if let Some(tag) = tag_val.as_str() {
                stack.push(Frame::BuildVariant(tag.to_string()));
                stack.push(Frame::Enter(payload, next_depth));
                return Ok(());
            }
        }
    }
    let mut keys = Vec::with_capacity(obj.len());
    let mut vals = Vec::with_capacity(obj.len());
    for (k, val) in obj {
        keys.push(k.clone());
        vals.push(val);
    }
    stack.push(Frame::BuildRecord(keys));
    for val in vals.into_iter().rev() {
        stack.push(Frame::Enter(val, next_depth));
    }
    Ok(())
}

fn pop_n(values: &mut Vec<ItfValue>, count: usize) -> Result<Vec<ItfValue>, ItfError> {
    if values.len() < count {
        return Err(ItfError::new("ITF value stack underflow"));
    }
    let start = values.len().saturating_sub(count);
    Ok(values.split_off(start))
}

impl ItfValue {
    pub(crate) fn as_record(&self) -> Result<&BTreeMap<String, ItfValue>, ItfError> {
        match self {
            ItfValue::Record(map) => Ok(map),
            other => Err(ItfError::new(format!("expected record, got {other:?}"))),
        }
    }

    pub(crate) fn as_int(&self) -> Result<i128, ItfError> {
        match self {
            ItfValue::Int(n) => Ok(*n),
            other => Err(ItfError::new(format!("expected int, got {other:?}"))),
        }
    }

    pub(crate) fn as_u64(&self) -> Result<u64, ItfError> {
        let n = self.as_int()?;
        u64::try_from(n).map_err(|_| ItfError::new(format!("integer {n} out of u64 range")))
    }

    pub(crate) fn as_u32(&self) -> Result<u32, ItfError> {
        let n = self.as_int()?;
        u32::try_from(n).map_err(|_| ItfError::new(format!("integer {n} out of u32 range")))
    }

    pub(crate) fn as_bool(&self) -> Result<bool, ItfError> {
        match self {
            ItfValue::Bool(b) => Ok(*b),
            other => Err(ItfError::new(format!("expected bool, got {other:?}"))),
        }
    }

    pub(crate) fn as_str(&self) -> Result<&str, ItfError> {
        match self {
            ItfValue::Str(s) => Ok(s.as_str()),
            other => Err(ItfError::new(format!("expected string, got {other:?}"))),
        }
    }

    pub(crate) fn as_set(&self) -> Result<&[ItfValue], ItfError> {
        match self {
            ItfValue::Set(items) => Ok(items.as_slice()),
            other => Err(ItfError::new(format!("expected #set, got {other:?}"))),
        }
    }

    pub(crate) fn as_map(&self) -> Result<&[(ItfValue, ItfValue)], ItfError> {
        match self {
            ItfValue::Map(entries) => Ok(entries.as_slice()),
            other => Err(ItfError::new(format!("expected #map, got {other:?}"))),
        }
    }

    pub(crate) fn as_variant(&self) -> Result<(&str, &ItfValue), ItfError> {
        match self {
            ItfValue::Variant { tag, value } => Ok((tag.as_str(), value.as_ref())),
            other => Err(ItfError::new(format!(
                "expected ADT variant, got {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quint_itf_encodings() {
        let raw = r##"{
            "#meta": { "format": "ITF", "source": "cip_cluster.qnt" },
            "vars": ["term", "peers", "levels", "pair", "action"],
            "states": [
                {
                    "term": { "#bigint": "3" },
                    "peers": { "#set": [ { "#bigint": "1" }, { "#bigint": "2" } ] },
                    "levels": { "#map": [ [ "c1", { "#bigint": "4" } ] ] },
                    "pair": { "#tup": [ { "#bigint": "1" }, true ] },
                    "action": { "tag": "StartPreVote", "value": { "#bigint": "2" } }
                }
            ]
        }"##;
        let trace = ItfTrace::parse_str(raw);
        assert!(trace.is_ok(), "unexpected parse error: {trace:?}");
        let Ok(trace) = trace else { return };
        assert_eq!(trace.vars.len(), 5);
        assert_eq!(trace.states.len(), 1);
        let Some(state) = trace.states.first() else {
            return;
        };
        assert_eq!(state.get("term").and_then(|v| v.as_u64().ok()), Some(3));
        assert_eq!(
            state
                .get("peers")
                .and_then(|v| v.as_set().ok())
                .map(<[_]>::len),
            Some(2)
        );
        assert_eq!(
            state
                .get("action")
                .and_then(|v| v.as_variant().ok())
                .map(|(t, _)| t),
            Some("StartPreVote")
        );
    }

    #[test]
    fn rejects_malformed_itf() {
        assert!(ItfTrace::parse_str("{}").is_err());
        assert!(ItfTrace::parse_str(r#"{"vars": [1], "states": []}"#).is_err());
        assert!(ItfTrace::parse_str(r#"{"vars": [], "states": [42]}"#).is_err());
    }
}
