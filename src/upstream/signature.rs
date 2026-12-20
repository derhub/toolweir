use serde_json::Value;

/// Converts an upstream MCP tool's JSON Schema `inputSchema` into a compact TypeScript-style
/// callable signature: `mcp.<server>.<tool>({ param: string, limit?: number })`.
pub fn format_compact_signature(server: &str, tool_name: &str, input_schema: &Value) -> String {
    let Some(props) = input_schema.get("properties").and_then(Value::as_object) else {
        return format!("mcp.{server}.{tool_name}()");
    };

    if props.is_empty() {
        return format!("mcp.{server}.{tool_name}()");
    }

    let required: Vec<&str> = input_schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut keys: Vec<&String> = props.keys().collect();
    keys.sort();

    let params: Vec<String> = keys
        .into_iter()
        .map(|k| {
            let ty = json_schema_to_ts(&props[k]);
            let opt = if required.contains(&k.as_str()) {
                ""
            } else {
                "?"
            };
            format!("{k}{opt}: {ty}")
        })
        .collect();

    format!("mcp.{server}.{tool_name}({{ {} }})", params.join(", "))
}

fn json_schema_to_ts(schema: &Value) -> String {
    if let Some(variants) = schema.get("enum").and_then(Value::as_array) {
        let literals: Vec<String> = variants
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(format!("\"{s}\"")),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            })
            .collect();
        if !literals.is_empty() {
            return literals.join(" | ");
        }
    }

    let ty = schema.get("type").and_then(Value::as_str).unwrap_or("any");
    match ty {
        "string" => "string".to_owned(),
        "integer" | "number" => "number".to_owned(),
        "boolean" => "boolean".to_owned(),
        "null" => "null".to_owned(),
        "array" => {
            let item_ty = schema
                .get("items")
                .map(json_schema_to_ts)
                .unwrap_or_else(|| "any".to_owned());
            format!("{item_ty}[]")
        }
        "object" => {
            if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                if props.is_empty() {
                    return "Record<string, any>".to_owned();
                }
                let mut keys: Vec<&String> = props.keys().collect();
                keys.sort();
                let fields: Vec<String> = keys
                    .into_iter()
                    .map(|k| format!("{k}: {}", json_schema_to_ts(&props[k])))
                    .collect();
                format!("{{ {} }}", fields.join(", "))
            } else {
                "Record<string, any>".to_owned()
            }
        }
        _ => "any".to_owned(),
    }
}
