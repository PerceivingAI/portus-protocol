//! Bounded declarative JSON Schema Draft 2020-12 subset validator and core payload schemas.

use std::sync::OnceLock;
use regex::Regex;
use serde_json::{Map, Value};

use crate::contracts::{
    SCHEMA_DELIVERABLE_HANDOFF, SCHEMA_FINANCIAL_COMMITMENT, SCHEMA_SCHEDULE_SLOT,
    SCHEMA_TASK_NEGOTIATION,
};
use crate::validation::{
    ValidationIssue, ValidationResult, is_non_empty_string, is_valid_iso_timestamp,
    is_valid_role_uri,
};

pub const MAX_JSON_SCHEMA_DEPTH: usize = 16;
pub const MAX_JSON_SCHEMA_PATTERN_LENGTH: usize = 256;
pub const MAX_JSON_SCHEMA_REGEX_INPUT_LENGTH: usize = 16_384;
pub const MAX_UNIQUE_ITEMS_LENGTH: usize = 512;

fn is_forbidden_key(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

fn is_allowed_keyword(key: &str) -> bool {
    matches!(
        key,
        "$schema"
            | "$id"
            | "title"
            | "description"
            | "type"
            | "required"
            | "properties"
            | "additionalProperties"
            | "items"
            | "enum"
            | "const"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "minLength"
            | "maxLength"
            | "pattern"
            | "format"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "oneOf"
            | "anyOf"
    )
}

fn is_allowed_type(t: &str) -> bool {
    matches!(
        t,
        "object" | "array" | "string" | "number" | "integer" | "boolean" | "null"
    )
}

fn is_allowed_format(f: &str) -> bool {
    matches!(f, "date-time" | "uri")
}

fn scan_forbidden_keys_recursive(
    value: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<ValidationIssue>,
) {
    if depth > MAX_JSON_SCHEMA_DEPTH {
        errors.push(ValidationIssue::new(
            path,
            format!("Value exceeds maximum nesting depth ({MAX_JSON_SCHEMA_DEPTH})."),
        ));
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let child_path = format!("{path}.{k}");
                if is_forbidden_key(k) {
                    errors.push(ValidationIssue::new(
                        &child_path,
                        format!("Property name '{k}' is forbidden."),
                    ));
                    continue;
                }
                scan_forbidden_keys_recursive(v, &child_path, depth + 1, errors);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                scan_forbidden_keys_recursive(item, &format!("{path}[{idx}]"), depth + 1, errors);
            }
        }
        _ => {}
    }
}

/// Checks whether a regex pattern is bounded and free of catastrophic backtracking constructs.
/// Even though Rust's `regex` crate uses a linear-time DFA/NFA engine, we enforce the same
/// normative rejection rules as the TypeScript oracle for cross-implementation consistency.
#[must_use]
#[allow(clippy::missing_panics_doc)]
pub fn is_safe_regex_pattern(pattern: &str) -> bool {
    static BACKREF_RE: OnceLock<Regex> = OnceLock::new();
    static NESTED_QUANT_RE: OnceLock<Regex> = OnceLock::new();
    static QUANT_ALT_RE: OnceLock<Regex> = OnceLock::new();
    static WILDCARD_RE: OnceLock<Regex> = OnceLock::new();

    if pattern.is_empty() || pattern.len() > MAX_JSON_SCHEMA_PATTERN_LENGTH {
        return false;
    }

    #[allow(clippy::expect_used)]
    let backref = BACKREF_RE.get_or_init(|| Regex::new(r"\\[1-9]").expect("valid static regex"));
    if backref.is_match(pattern) {
        return false;
    }

    #[allow(clippy::expect_used)]
    let nested = NESTED_QUANT_RE.get_or_init(|| {
        Regex::new(r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+(?:,\d*)?\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+(?:,\d*)?\})")
            .expect("valid static regex")
    });
    if nested.is_match(pattern) {
        return false;
    }

    #[allow(clippy::expect_used)]
    let quant_alt = QUANT_ALT_RE.get_or_init(|| {
        Regex::new(r"\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+(?:,\d*)?\})")
            .expect("valid static regex")
    });
    if quant_alt.is_match(pattern) {
        return false;
    }

    #[allow(clippy::expect_used)]
    let wildcard =
        WILDCARD_RE.get_or_init(|| Regex::new(r"\.\*|\.\+").expect("valid static regex"));
    if wildcard.find_iter(pattern).count() >= 3 {
        return false;
    }

    Regex::new(pattern).is_ok()
}

#[allow(clippy::float_cmp)]
fn deep_equal(a: &Value, b: &Value, depth: usize) -> bool {
    if depth > MAX_JSON_SCHEMA_DEPTH {
        return false;
    }
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(fx), Some(fy)) => fx == fy,
            _ => x == y,
        },
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|(l, r)| deep_equal(l, r, depth + 1))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|yv| deep_equal(v, yv, depth + 1)))
        }
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
fn validate_schema_node(
    input: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<ValidationIssue>,
) {
    if depth > MAX_JSON_SCHEMA_DEPTH {
        errors.push(ValidationIssue::new(
            path,
            format!("JSON Schema nesting exceeds maximum depth ({MAX_JSON_SCHEMA_DEPTH})."),
        ));
        return;
    }
    let Some(obj) = input.as_object() else {
        errors.push(ValidationIssue::new(
            path,
            "JSON Schema definition must be an object.",
        ));
        return;
    };

    for key in obj.keys() {
        if !is_allowed_keyword(key) {
            errors.push(ValidationIssue::new(
                format!("{path}.{key}"),
                format!("Unsupported JSON Schema keyword '{key}'."),
            ));
        }
    }

    if let Some(t) = obj.get("type") {
        match t {
            Value::String(s) => {
                if !is_allowed_type(s) {
                    errors.push(ValidationIssue::new(
                        format!("{path}.type"),
                        format!("Invalid JSON Schema type '{s}'."),
                    ));
                }
            }
            Value::Array(arr) if !arr.is_empty() => {
                for (i, entry) in arr.iter().enumerate() {
                    if !entry.as_str().is_some_and(is_allowed_type) {
                        errors.push(ValidationIssue::new(
                            format!("{path}.type[{i}]"),
                            format!("Invalid JSON Schema type '{entry}'."),
                        ));
                    }
                }
            }
            _ => {
                errors.push(ValidationIssue::new(
                    format!("{path}.type"),
                    "type must be a valid JSON Schema type string or non-empty array.",
                ));
            }
        }
    }

    if let Some(req) = obj.get("required") {
        let valid_req = req.as_array().is_some_and(|arr| {
            arr.iter().all(|r| {
                r.as_str()
                    .is_some_and(|s| !s.is_empty() && !is_forbidden_key(s))
            })
        });
        if !valid_req {
            errors.push(ValidationIssue::new(
                format!("{path}.required"),
                "required must be an array of non-empty safe property names.",
            ));
        }
    }

    if let Some(props) = obj.get("properties") {
        if let Some(prop_map) = props.as_object() {
            for (prop, sub) in prop_map {
                if is_forbidden_key(prop) {
                    errors.push(ValidationIssue::new(
                        format!("{path}.properties.{prop}"),
                        format!("Property name '{prop}' is forbidden."),
                    ));
                    continue;
                }
                validate_schema_node(sub, &format!("{path}.properties.{prop}"), depth + 1, errors);
            }
        } else {
            errors.push(ValidationIssue::new(
                format!("{path}.properties"),
                "properties must be an object mapping field names to schemas.",
            ));
        }
    }

    if let Some(add_props) = obj.get("additionalProperties")
        && !add_props.is_boolean()
    {
        validate_schema_node(
            add_props,
            &format!("{path}.additionalProperties"),
            depth + 1,
            errors,
        );
    }

    if let Some(items) = obj.get("items") {
        validate_schema_node(items, &format!("{path}.items"), depth + 1, errors);
    }

    if let Some(en) = obj.get("enum")
        && en.as_array().is_none_or(Vec::is_empty)
    {
        errors.push(ValidationIssue::new(
            format!("{path}.enum"),
            "enum must be a non-empty array.",
        ));
    }

    for num_field in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(v) = obj.get(num_field)
            && !v.as_f64().is_some_and(f64::is_finite)
        {
            errors.push(ValidationIssue::new(
                format!("{path}.{num_field}"),
                format!("{num_field} must be a finite number."),
            ));
        }
    }

    for int_field in ["minLength", "maxLength", "minItems", "maxItems"] {
        if let Some(v) = obj.get(int_field)
            && v.as_u64().is_none()
        {
            errors.push(ValidationIssue::new(
                format!("{path}.{int_field}"),
                format!("{int_field} must be a non-negative integer."),
            ));
        }
    }

    if let Some(pat) = obj.get("pattern")
        && !pat.as_str().is_some_and(is_safe_regex_pattern)
    {
        errors.push(ValidationIssue::new(
            format!("{path}.pattern"),
            "pattern must be a valid, bounded regular expression without nested quantifiers.",
        ));
    }

    if let Some(fmt) = obj.get("format")
        && !fmt.as_str().is_some_and(is_allowed_format)
    {
        errors.push(ValidationIssue::new(
            format!("{path}.format"),
            "format must be 'date-time' or 'uri'.",
        ));
    }

    if let Some(uniq) = obj.get("uniqueItems")
        && !uniq.is_boolean()
    {
        errors.push(ValidationIssue::new(
            format!("{path}.uniqueItems"),
            "uniqueItems must be a boolean.",
        ));
    }

    for comb in ["oneOf", "anyOf"] {
        if let Some(list) = obj.get(comb) {
            if let Some(arr) = list.as_array().filter(|a| !a.is_empty()) {
                for (idx, branch) in arr.iter().enumerate() {
                    validate_schema_node(
                        branch,
                        &format!("{path}.{comb}[{idx}]"),
                        depth + 1,
                        errors,
                    );
                }
            } else {
                errors.push(ValidationIssue::new(
                    format!("{path}.{comb}"),
                    format!("{comb} must be a non-empty array of schemas."),
                ));
            }
        }
    }
}

/// Validates that a JSON value is a well-formed, bounded declarative JSON Schema definition.
#[must_use]
pub fn validate_declarative_json_schema_definition(
    input: &Value,
    root_path: &str,
) -> ValidationResult {
    let mut errors = Vec::new();
    validate_schema_node(input, root_path, 0, &mut errors);
    ValidationResult::from_errors(errors)
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "string" => value.is_string(),
        "number" => value.as_f64().is_some_and(f64::is_finite),
        "integer" => value
            .as_f64()
            .is_some_and(|f| f.is_finite() && f.fract() == 0.0),
        "array" => value.is_array(),
        "object" => value.is_object(),
        _ => false,
    }
}

fn is_valid_generic_uri(value: &str) -> bool {
    static URI_RE: OnceLock<Regex> = OnceLock::new();
    #[allow(clippy::expect_used)]
    let re = URI_RE
        .get_or_init(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$").expect("valid static regex"));
    re.is_match(value)
}

#[allow(clippy::too_many_lines)]
fn validate_value_node(
    value: &Value,
    schema: &Map<String, Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<ValidationIssue>,
) {
    if depth > MAX_JSON_SCHEMA_DEPTH {
        errors.push(ValidationIssue::new(
            path,
            format!("Payload nesting exceeds maximum depth ({MAX_JSON_SCHEMA_DEPTH})."),
        ));
        return;
    }

    if let Some(t) = schema.get("type") {
        let types: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !types.is_empty() && !types.iter().any(|ty| matches_type(value, ty)) {
            errors.push(ValidationIssue::new(
                path,
                format!("Expected type {}.", types.join(" | ")),
            ));
            return;
        }
    }

    if let Some(const_val) = schema.get("const")
        && !deep_equal(value, const_val, 0)
    {
        errors.push(ValidationIssue::new(
            path,
            format!("Value must equal {const_val}."),
        ));
    }

    if let Some(Value::Array(enum_vals)) = schema.get("enum")
        && !enum_vals.iter().any(|c| deep_equal(value, c, 0))
    {
        errors.push(ValidationIssue::new(
            path,
            format!("Value must be one of {}.", Value::Array(enum_vals.clone())),
        ));
    }

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count() as u64;
        if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
            && char_len < min_len
        {
            errors.push(ValidationIssue::new(
                path,
                format!("String length must be >= {min_len}."),
            ));
        }
        if let Some(max_len) = schema.get("maxLength").and_then(Value::as_u64)
            && char_len > max_len
        {
            errors.push(ValidationIssue::new(
                path,
                format!("String length must be <= {max_len}."),
            ));
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
            if s.len() > MAX_JSON_SCHEMA_REGEX_INPUT_LENGTH {
                errors.push(ValidationIssue::new(
                    path,
                    format!(
                        "String exceeds maximum pattern evaluation length ({MAX_JSON_SCHEMA_REGEX_INPUT_LENGTH})."
                    ),
                ));
            } else if !is_safe_regex_pattern(pattern) {
                errors.push(ValidationIssue::new(
                    path,
                    format!("Schema pattern '{pattern}' is unsafe or invalid."),
                ));
            } else {
                match Regex::new(pattern) {
                    Ok(re) => {
                        if !re.is_match(s) {
                            errors.push(ValidationIssue::new(
                                path,
                                format!("String does not match pattern '{pattern}'."),
                            ));
                        }
                    }
                    Err(_) => {
                        errors.push(ValidationIssue::new(
                            path,
                            format!("Schema pattern '{pattern}' failed to compile."),
                        ));
                    }
                }
            }
        }
        if let Some(fmt) = schema.get("format").and_then(Value::as_str) {
            if fmt == "date-time" && !is_valid_iso_timestamp(s) {
                errors.push(ValidationIssue::new(
                    path,
                    "String must be a valid ISO-8601 date-time.",
                ));
            }
            if fmt == "uri" && !is_valid_generic_uri(s) {
                errors.push(ValidationIssue::new(path, "String must be a valid URI."));
            }
        }
    }

    if let Some(n) = value.as_f64().filter(|f| f.is_finite()) {
        if let Some(min) = schema.get("minimum").and_then(Value::as_f64)
            && n < min
        {
            errors.push(ValidationIssue::new(path, format!("Number must be >= {min}.")));
        }
        if let Some(max) = schema.get("maximum").and_then(Value::as_f64)
            && n > max
        {
            errors.push(ValidationIssue::new(path, format!("Number must be <= {max}.")));
        }
        if let Some(emin) = schema.get("exclusiveMinimum").and_then(Value::as_f64)
            && n <= emin
        {
            errors.push(ValidationIssue::new(path, format!("Number must be > {emin}.")));
        }
        if let Some(emax) = schema.get("exclusiveMaximum").and_then(Value::as_f64)
            && n >= emax
        {
            errors.push(ValidationIssue::new(path, format!("Number must be < {emax}.")));
        }
    }

    if let Some(arr) = value.as_array() {
        let len = arr.len() as u64;
        if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
            && len < min_items
        {
            errors.push(ValidationIssue::new(
                path,
                format!("Array must contain at least {min_items} item(s)."),
            ));
        }
        if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64)
            && len > max_items
        {
            errors.push(ValidationIssue::new(
                path,
                format!("Array must contain at most {max_items} item(s)."),
            ));
        }
        if schema
            .get("uniqueItems")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            if arr.len() > MAX_UNIQUE_ITEMS_LENGTH {
                errors.push(ValidationIssue::new(
                    path,
                    format!(
                        "Array exceeds maximum uniqueItems validation length ({MAX_UNIQUE_ITEMS_LENGTH})."
                    ),
                ));
            } else {
                for i in 0..arr.len() {
                    for j in (i + 1)..arr.len() {
                        if deep_equal(&arr[i], &arr[j], 0) {
                            errors.push(ValidationIssue::new(
                                format!("{path}[{j}]"),
                                "Array items must be unique.",
                            ));
                            break;
                        }
                    }
                }
            }
        }
        if let Some(Value::Object(item_schema)) = schema.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_value_node(
                    item,
                    item_schema,
                    &format!("{path}[{idx}]"),
                    depth + 1,
                    errors,
                );
            }
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(Value::Array(req_list)) = schema.get("required") {
            for req in req_list.iter().filter_map(Value::as_str) {
                if !obj.contains_key(req) {
                    errors.push(ValidationIssue::new(
                        format!("{path}.{req}"),
                        format!("Missing required property '{req}'."),
                    ));
                }
            }
        }

        let declared = schema.get("properties").and_then(Value::as_object);
        for (key, prop_val) in obj {
            if is_forbidden_key(key) {
                errors.push(ValidationIssue::new(
                    format!("{path}.{key}"),
                    format!("Property name '{key}' is forbidden."),
                ));
                continue;
            }
            if let Some(Value::Object(sub_schema)) = declared.and_then(|d| d.get(key)) {
                validate_value_node(
                    prop_val,
                    sub_schema,
                    &format!("{path}.{key}"),
                    depth + 1,
                    errors,
                );
            } else if let Some(add_props) = schema.get("additionalProperties") {
                match add_props {
                    Value::Bool(false) => {
                        errors.push(ValidationIssue::new(
                            format!("{path}.{key}"),
                            format!("Additional property '{key}' is not allowed."),
                        ));
                    }
                    Value::Object(sub_schema) => {
                        validate_value_node(
                            prop_val,
                            sub_schema,
                            &format!("{path}.{key}"),
                            depth + 1,
                            errors,
                        );
                    }
                    _ => {
                        scan_forbidden_keys_recursive(
                            prop_val,
                            &format!("{path}.{key}"),
                            depth + 1,
                            errors,
                        );
                    }
                }
            } else {
                scan_forbidden_keys_recursive(
                    prop_val,
                    &format!("{path}.{key}"),
                    depth + 1,
                    errors,
                );
            }
        }
    }

    if let Some(Value::Array(branches)) = schema.get("anyOf") {
        let matched = branches.iter().any(|b| {
            let Some(b_obj) = b.as_object() else {
                return false;
            };
            let mut branch_errors = Vec::new();
            validate_value_node(value, b_obj, path, depth + 1, &mut branch_errors);
            branch_errors.is_empty()
        });
        if !matched {
            errors.push(ValidationIssue::new(
                path,
                "Value does not satisfy anyOf schema branches.",
            ));
        }
    }

    if let Some(Value::Array(branches)) = schema.get("oneOf") {
        let mut matches = 0_usize;
        for b in branches {
            if let Some(b_obj) = b.as_object() {
                let mut branch_errors = Vec::new();
                validate_value_node(value, b_obj, path, depth + 1, &mut branch_errors);
                if branch_errors.is_empty() {
                    matches += 1;
                }
            }
        }
        if matches != 1 {
            errors.push(ValidationIssue::new(
                path,
                format!("Value must satisfy exactly one oneOf schema branch (matched {matches})."),
            ));
        }
    }
}

/// Validates a JSON value against a declarative JSON Schema object.
#[must_use]
pub fn validate_against_json_schema(
    input: &Value,
    schema: &Value,
    root_path: &str,
) -> ValidationResult {
    let Some(schema_obj) = schema.as_object() else {
        return ValidationResult::single_error(root_path, "Schema definition must be an object.");
    };
    let mut errors = Vec::new();
    validate_value_node(input, schema_obj, root_path, 0, &mut errors);
    ValidationResult::from_errors(errors)
}

/// Returns the normative declarative JSON Schema for `schema://core/task-negotiation/v1`.
#[must_use]
pub fn task_negotiation_json_schema() -> &'static Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://portus.dev/spec/schemas/task-negotiation.schema.json",
            "title": SCHEMA_TASK_NEGOTIATION,
            "type": "object",
            "required": ["task_id", "action", "summary", "status"],
            "additionalProperties": false,
            "properties": {
                "task_id": { "type": "string", "minLength": 1 },
                "action": { "type": "string", "minLength": 1 },
                "summary": { "type": "string", "minLength": 1 },
                "status": {
                    "enum": ["OPEN", "PROPOSED", "IN_PROGRESS", "ACCEPTED", "COMPLETED", "CANCELLED"]
                },
                "parameters": { "type": "object" },
                "result": { "type": "object" },
                "artifact_uris": {
                    "type": "array",
                    "items": { "type": "string", "format": "uri" }
                },
                "deadline": { "type": "string", "format": "date-time" },
                "estimated_cost_usd": { "type": "number", "minimum": 0 }
            }
        })
    })
}

/// Validates a `schema://core/financial-commitment/v1` payload object.
#[must_use]
pub fn validate_financial_commitment_payload(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error(
            "payload.data",
            "FinancialCommitmentPayload must be an object.",
        );
    };
    let mut errors = Vec::new();
    if !obj
        .get("currency")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "payload.data.currency",
            "currency must be a non-empty string.",
        ));
    }
    if !obj
        .get("amount_usd_equivalent")
        .and_then(Value::as_f64)
        .is_some_and(|v| v.is_finite() && v >= 0.0)
    {
        errors.push(ValidationIssue::new(
            "payload.data.amount_usd_equivalent",
            "amount_usd_equivalent must be a non-negative number.",
        ));
    }
    if !obj
        .get("vendor_or_counterparty")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "payload.data.vendor_or_counterparty",
            "vendor_or_counterparty must be a non-empty string.",
        ));
    }
    match obj.get("line_items").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => {
            for (idx, item) in items.iter().enumerate() {
                let valid = item.as_object().is_some_and(|m| {
                    m.get("description")
                        .and_then(Value::as_str)
                        .is_some_and(is_non_empty_string)
                        && m.get("amount")
                            .and_then(Value::as_f64)
                            .is_some_and(f64::is_finite)
                });
                if !valid {
                    errors.push(ValidationIssue::new(
                        format!("payload.data.line_items[{idx}]"),
                        "Each line item must have a non-empty description and numeric amount.",
                    ));
                }
            }
        }
        _ => {
            errors.push(ValidationIssue::new(
                "payload.data.line_items",
                "line_items must be a non-empty array.",
            ));
        }
    }
    if !obj
        .get("due_date")
        .and_then(Value::as_str)
        .is_some_and(is_valid_iso_timestamp)
    {
        errors.push(ValidationIssue::new(
            "payload.data.due_date",
            "due_date must be a valid ISO-8601 date/time string.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates a `schema://core/schedule-slot/v1` payload object.
#[must_use]
pub fn validate_schedule_slot_payload(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error(
            "payload.data",
            "ScheduleSlotPayload must be an object.",
        );
    };
    let mut errors = Vec::new();
    if !obj
        .get("event_title")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "payload.data.event_title",
            "event_title must be a non-empty string.",
        ));
    }
    let start_str = obj.get("proposed_start").and_then(Value::as_str);
    let end_str = obj.get("proposed_end").and_then(Value::as_str);
    let start_ts = start_str.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
    let end_ts = end_str.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
    if start_ts.is_none() {
        errors.push(ValidationIssue::new(
            "payload.data.proposed_start",
            "proposed_start must be a valid ISO-8601 timestamp.",
        ));
    }
    if end_ts.is_none() {
        errors.push(ValidationIssue::new(
            "payload.data.proposed_end",
            "proposed_end must be a valid ISO-8601 timestamp.",
        ));
    }
    if let (Some(s), Some(e)) = (start_ts, end_ts)
        && e <= s
    {
        errors.push(ValidationIssue::new(
            "payload.data.proposed_end",
            "proposed_end must be strictly after proposed_start.",
        ));
    }
    if !obj
        .get("shift_from_previous_minutes")
        .and_then(Value::as_f64)
        .is_some_and(f64::is_finite)
    {
        errors.push(ValidationIssue::new(
            "payload.data.shift_from_previous_minutes",
            "shift_from_previous_minutes must be a finite number.",
        ));
    }
    let valid_roles = obj
        .get("participants_roles")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|r| r.as_str().is_some_and(is_valid_role_uri))
        });
    if !valid_roles {
        errors.push(ValidationIssue::new(
            "payload.data.participants_roles",
            "participants_roles must be a non-empty array of valid role:// URIs.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates a `schema://core/deliverable-handoff/v1` payload object.
#[must_use]
pub fn validate_deliverable_handoff_payload(input: &Value) -> ValidationResult {
    let Some(obj) = input.as_object() else {
        return ValidationResult::single_error(
            "payload.data",
            "DeliverableHandoffPayload must be an object.",
        );
    };
    let mut errors = Vec::new();
    if !obj
        .get("milestone_id")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "payload.data.milestone_id",
            "milestone_id must be a non-empty string.",
        ));
    }
    if !obj
        .get("title")
        .and_then(Value::as_str)
        .is_some_and(is_non_empty_string)
    {
        errors.push(ValidationIssue::new(
            "payload.data.title",
            "title must be a non-empty string.",
        ));
    }
    let valid_uris = obj
        .get("artifact_uris")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .all(|u| u.as_str().is_some_and(is_non_empty_string))
        });
    if !valid_uris {
        errors.push(ValidationIssue::new(
            "payload.data.artifact_uris",
            "artifact_uris must be an array of non-empty URI strings.",
        ));
    }
    if let Some(delta) = obj.get("scope_delta_usd")
        && !delta.as_f64().is_some_and(|v| v.is_finite() && v >= 0.0)
    {
        errors.push(ValidationIssue::new(
            "payload.data.scope_delta_usd",
            "scope_delta_usd must be a non-negative finite number if provided.",
        ));
    }
    if let Some(dl) = obj.get("deadline_delta_minutes")
        && !dl.as_f64().is_some_and(f64::is_finite)
    {
        errors.push(ValidationIssue::new(
            "payload.data.deadline_delta_minutes",
            "deadline_delta_minutes must be a finite number if provided.",
        ));
    }
    let valid_status = obj
        .get("acceptance_status")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s, "PENDING" | "ACCEPTED" | "REVISION_REQUESTED"));
    if !valid_status {
        errors.push(ValidationIssue::new(
            "payload.data.acceptance_status",
            "acceptance_status must be 'PENDING', 'ACCEPTED', or 'REVISION_REQUESTED'.",
        ));
    }
    ValidationResult::from_errors(errors)
}

/// Validates a `schema://core/task-negotiation/v1` payload object.
#[must_use]
pub fn validate_task_negotiation_payload(input: &Value) -> ValidationResult {
    validate_against_json_schema(input, task_negotiation_json_schema(), "payload.data")
}

/// Validates a payload object against one of the 4 built-in core schemas.
/// Returns `None` if `schema_uri` is not a built-in core schema.
#[must_use]
pub fn validate_builtin_core_payload(
    schema_uri: &str,
    data: &Value,
) -> Option<ValidationResult> {
    match schema_uri {
        SCHEMA_FINANCIAL_COMMITMENT => Some(validate_financial_commitment_payload(data)),
        SCHEMA_SCHEDULE_SLOT => Some(validate_schedule_slot_payload(data)),
        SCHEMA_DELIVERABLE_HANDOFF => Some(validate_deliverable_handoff_payload(data)),
        SCHEMA_TASK_NEGOTIATION => Some(validate_task_negotiation_payload(data)),
        _ => None,
    }
}
