use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Describe envelope boundaries without retaining arbitrary binary content.
pub fn grpc(mut bytes: &[u8]) -> Option<Value> {
    let mut messages = vec![];
    while !bytes.is_empty() {
        if bytes.len() < 5 || bytes[0] > 1 || messages.len() >= 4096 {
            return None;
        }
        let size = u32::from_be_bytes(bytes[1..5].try_into().ok()?) as usize;
        messages.push(json!({"compressed":bytes[0]==1,"bytes":size}));
        bytes = bytes.get(5 + size..)?;
    }
    Some(Value::Array(messages))
}
const MAX_REASSEMBLED_BLOCK_BYTES: usize = 64 * 1024;

fn append_bounded(target: &mut String, chunk: &str, total_chars: &mut usize) {
    *total_chars = total_chars.saturating_add(chunk.chars().count());
    if target.len() < MAX_REASSEMBLED_BLOCK_BYTES {
        let remaining = MAX_REASSEMBLED_BLOCK_BYTES - target.len();
        if chunk.len() <= remaining {
            target.push_str(chunk);
        } else {
            let mut end = remaining;
            while end > 0 && !chunk.is_char_boundary(end) {
                end -= 1;
            }
            target.push_str(&chunk[..end]);
        }
    }
}

#[derive(Default)]
struct AnthropicBlock {
    block_type: String,
    id: Option<String>,
    name: Option<String>,
    text: String,
    thinking: String,
    input_json: String,
    chars: usize,
}

/// Inspect SSE streams and extract structured LLM summaries (Anthropic Messages / OpenAI chunks).
/// When `redact` is true, raw assistant text, thinking, and tool inputs are omitted while
/// non-sensitive metadata (model, stop_reason, token counts, block types, tool names) is retained.
pub fn sse(bytes: &[u8], redact: bool) -> Option<Value> {
    let text = std::str::from_utf8(bytes)
        .ok()?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut raw_events = Vec::new();
    let mut anthropic = false;
    let mut openai = false;

    let mut model: Option<String> = None;
    let mut message_id: Option<String> = None;
    let mut stop_reason: Option<String> = None;
    let mut usage = Map::new();
    let mut blocks = BTreeMap::<u64, AnthropicBlock>::new();
    let mut tools_used = Vec::<String>::new();
    let mut openai_text = String::new();
    let mut openai_chars = 0usize;

    for block in text.split("\n\n") {
        let mut event_name: Option<String> = None;
        let mut data_lines = Vec::new();
        for line in block.lines() {
            if let Some(ev) = line.strip_prefix("event:") {
                let trimmed = ev.trim();
                if !trimmed.is_empty() {
                    event_name = Some(trimmed.to_owned());
                }
            } else if let Some(val) = line.strip_prefix("data:") {
                data_lines.push(val.strip_prefix(' ').unwrap_or(val));
            }
        }
        if data_lines.is_empty() {
            continue;
        }
        let payload = data_lines.join("\n");
        let data_bytes = payload.len();
        let mut entry = Map::new();
        if let Some(ev) = &event_name {
            entry.insert("event".into(), json!(ev));
        }
        entry.insert("data_bytes".into(), json!(data_bytes));
        raw_events.push(Value::Object(entry));
        if raw_events.len() > 4096 {
            return None;
        }

        if payload == "[DONE]" {
            continue;
        }
        let Ok(parsed) = serde_json::from_str::<Value>(&payload) else {
            continue;
        };
        let ev_type = parsed
            .get("type")
            .and_then(Value::as_str)
            .or(event_name.as_deref());

        if let Some(t) = ev_type
            && matches!(
                t,
                "message_start"
                    | "content_block_start"
                    | "content_block_delta"
                    | "content_block_stop"
                    | "message_delta"
                    | "message_stop"
            )
        {
            anthropic = true;
            match t {
                "message_start" => {
                    if let Some(msg) = parsed.get("message") {
                        if let Some(m) = msg.get("model").and_then(Value::as_str) {
                            model = Some(m.to_owned());
                        }
                        if let Some(id) = msg.get("id").and_then(Value::as_str) {
                            message_id = Some(id.to_owned());
                        }
                        if let Some(sr) = msg.get("stop_reason").and_then(Value::as_str) {
                            stop_reason = Some(sr.to_owned());
                        }
                        if let Some(u) = msg.get("usage").and_then(Value::as_object) {
                            for (k, v) in u {
                                if v.is_number() {
                                    usage.insert(k.clone(), v.clone());
                                }
                            }
                        }
                    }
                }
                "content_block_start" => {
                    let idx = parsed.get("index").and_then(Value::as_u64).unwrap_or(0);
                    let entry = blocks.entry(idx).or_default();
                    if let Some(cb) = parsed.get("content_block") {
                        if let Some(bt) = cb.get("type").and_then(Value::as_str) {
                            entry.block_type = bt.to_owned();
                        }
                        if let Some(id) = cb.get("id").and_then(Value::as_str) {
                            entry.id = Some(id.to_owned());
                        }
                        if let Some(name) = cb.get("name").and_then(Value::as_str) {
                            entry.name = Some(name.to_owned());
                            if !tools_used.iter().any(|existing| existing == name) {
                                tools_used.push(name.to_owned());
                            }
                        }
                        if let Some(initial) = cb.get("text").and_then(Value::as_str)
                            && !initial.is_empty()
                        {
                            append_bounded(&mut entry.text, initial, &mut entry.chars);
                        }
                        if let Some(initial) = cb.get("thinking").and_then(Value::as_str)
                            && !initial.is_empty()
                        {
                            append_bounded(&mut entry.thinking, initial, &mut entry.chars);
                        }
                    }
                }
                "content_block_delta" => {
                    let idx = parsed.get("index").and_then(Value::as_u64).unwrap_or(0);
                    let entry = blocks.entry(idx).or_default();
                    if let Some(delta) = parsed.get("delta") {
                        if let Some(chunk) = delta.get("text").and_then(Value::as_str) {
                            if entry.block_type.is_empty() {
                                entry.block_type = "text".into();
                            }
                            append_bounded(&mut entry.text, chunk, &mut entry.chars);
                        }
                        if let Some(chunk) = delta.get("thinking").and_then(Value::as_str) {
                            if entry.block_type.is_empty() {
                                entry.block_type = "thinking".into();
                            }
                            append_bounded(&mut entry.thinking, chunk, &mut entry.chars);
                        }
                        if let Some(chunk) = delta.get("partial_json").and_then(Value::as_str) {
                            if entry.block_type.is_empty() {
                                entry.block_type = "tool_use".into();
                            }
                            append_bounded(&mut entry.input_json, chunk, &mut entry.chars);
                        }
                    }
                }
                "message_delta" => {
                    if let Some(sr) = parsed
                        .get("delta")
                        .and_then(|d| d.get("stop_reason"))
                        .and_then(Value::as_str)
                    {
                        stop_reason = Some(sr.to_owned());
                    }
                    if let Some(u) = parsed.get("usage").and_then(Value::as_object) {
                        for (k, v) in u {
                            if v.is_number() {
                                usage.insert(k.clone(), v.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if parsed.get("object").and_then(Value::as_str) == Some("chat.completion.chunk")
            || parsed.get("choices").and_then(Value::as_array).is_some()
        {
            openai = true;
            if let Some(m) = parsed.get("model").and_then(Value::as_str) {
                model = Some(m.to_owned());
            }
            if let Some(id) = parsed.get("id").and_then(Value::as_str) {
                message_id = Some(id.to_owned());
            }
            if let Some(u) = parsed.get("usage").and_then(Value::as_object) {
                for (k, v) in u {
                    if v.is_number() {
                        usage.insert(k.clone(), v.clone());
                    }
                }
            }
            if let Some(choices) = parsed.get("choices").and_then(Value::as_array) {
                for choice in choices {
                    if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                        stop_reason = Some(fr.to_owned());
                    }
                    if let Some(delta) = choice.get("delta") {
                        if let Some(c) = delta.get("content").and_then(Value::as_str) {
                            append_bounded(&mut openai_text, c, &mut openai_chars);
                        }
                        if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                            for tc in tcs {
                                if let Some(name) = tc
                                    .get("function")
                                    .and_then(|f| f.get("name"))
                                    .and_then(Value::as_str)
                                    && !name.is_empty()
                                    && !tools_used.iter().any(|existing| existing == name)
                                {
                                    tools_used.push(name.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if anthropic {
        let mut content_blocks = Vec::with_capacity(blocks.len());
        for (idx, b) in blocks {
            let mut item = Map::new();
            item.insert("index".into(), json!(idx));
            item.insert("type".into(), json!(b.block_type));
            item.insert("chars".into(), json!(b.chars));
            if let Some(id) = b.id {
                item.insert("id".into(), json!(id));
            }
            if let Some(name) = b.name {
                item.insert("name".into(), json!(name));
            }
            if !redact {
                if !b.text.is_empty() {
                    item.insert("text".into(), json!(b.text));
                }
                if !b.thinking.is_empty() {
                    item.insert("thinking".into(), json!(b.thinking));
                }
                if !b.input_json.is_empty() {
                    let parsed_input = serde_json::from_str::<Value>(&b.input_json)
                        .unwrap_or(Value::String(b.input_json));
                    item.insert("input".into(), parsed_input);
                }
            }
            content_blocks.push(Value::Object(item));
        }
        let mut summary = Map::new();
        summary.insert("format".into(), json!("anthropic-sse"));
        summary.insert("event_count".into(), json!(raw_events.len()));
        if let Some(m) = model {
            summary.insert("model".into(), json!(m));
        }
        if let Some(id) = message_id {
            summary.insert("message_id".into(), json!(id));
        }
        if let Some(sr) = stop_reason {
            summary.insert("stop_reason".into(), json!(sr));
        }
        if !usage.is_empty() {
            summary.insert("usage".into(), Value::Object(usage));
        }
        summary.insert("content_blocks".into(), Value::Array(content_blocks));
        if !tools_used.is_empty() {
            summary.insert("tools_used".into(), json!(tools_used));
        }
        summary.insert("events".into(), Value::Array(raw_events));
        return Some(Value::Object(summary));
    }

    if openai {
        let mut summary = Map::new();
        summary.insert("format".into(), json!("openai-sse"));
        summary.insert("event_count".into(), json!(raw_events.len()));
        if let Some(m) = model {
            summary.insert("model".into(), json!(m));
        }
        if let Some(id) = message_id {
            summary.insert("message_id".into(), json!(id));
        }
        if let Some(sr) = stop_reason {
            summary.insert("stop_reason".into(), json!(sr));
        }
        if !usage.is_empty() {
            summary.insert("usage".into(), Value::Object(usage));
        }
        if !tools_used.is_empty() {
            summary.insert("tools_used".into(), json!(tools_used));
        }
        summary.insert("chars".into(), json!(openai_chars));
        if !redact && !openai_text.is_empty() {
            summary.insert("text".into(), json!(openai_text));
        }
        summary.insert("events".into(), Value::Array(raw_events));
        return Some(Value::Object(summary));
    }

    Some(Value::Array(raw_events))
}

// Forward frames unchanged, including masking and negotiated extensions.
// Record message boundaries and lengths only, never raw message contents.
pub async fn relay(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    mut emit: impl FnMut(u8, u64),
) -> std::io::Result<()> {
    let mut opcode = 0;
    let mut total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let mut h = [0u8; 2];
        if input.read(&mut h[..1]).await? == 0 {
            return output.shutdown().await;
        }
        input.read_exact(&mut h[1..]).await?;
        output.write_all(&h).await?;
        let code = h[0] & 15;
        let n = h[1] & 127;
        let ext = match n {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mut length = [0; 8];
        if ext != 0 {
            input.read_exact(&mut length[8 - ext..]).await?;
            output.write_all(&length[8 - ext..]).await?;
        }
        let size = if ext == 0 {
            u64::from(n)
        } else {
            u64::from_be_bytes(length)
        };
        let mut left = size.saturating_add(if h[1] & 128 != 0 { 4 } else { 0 });
        while left > 0 {
            let end = left.min(buf.len() as u64) as usize;
            let read = input.read(&mut buf[..end]).await?;
            if read == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            output.write_all(&buf[..read]).await?;
            left -= read as u64;
        }
        if code < 8 {
            if code != 0 {
                opcode = code;
                total = 0
            }
            total = total.saturating_add(size);
            if h[0] & 128 != 0 {
                emit(opcode, total);
                total = 0
            }
        } else if code == 8 {
            return output.shutdown().await;
        }
    }
}

#[tokio::test]
async fn fragmented_messages() {
    let data = &[1, 2, 1, 2, 137, 0, 128, 1, 3][..];
    let mut out = vec![];
    let mut events = vec![];
    relay(data, &mut out, |code, n| events.push((code, n)))
        .await
        .unwrap();
    assert_eq!(out, data);
    assert_eq!(events, vec![(1, 3)]);
    assert!(grpc(&[0, 0, 0, 0, 2, 1]).is_none());
    assert_eq!(grpc(&[0, 0, 0, 0, 1, 1]).unwrap()[0]["bytes"], 1);
    assert_eq!(
        sse(b"data: a\r\n\r\ndata: b\n\n", false)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// Resolve present fields from the trusted local schema. Discard values.
pub fn describe(mut bytes: &[u8], descriptor: &prost_reflect::MessageDescriptor) -> Option<Value> {
    let mut envelopes = grpc(bytes)?;
    for item in envelopes.as_array_mut()? {
        let len = item["bytes"].as_u64()? as usize;
        if bytes[0] == 0 {
            let message =
                prost_reflect::DynamicMessage::decode(descriptor.clone(), bytes.get(5..5 + len)?)
                    .ok()?;
            item["message"] = json!(descriptor.full_name());
            item["fields"] = json!(
                message
                    .fields()
                    .map(|(field, _)| field.name().to_owned())
                    .collect::<Vec<_>>()
            );
        }
        bytes = bytes.get(5 + len..)?;
    }
    Some(envelopes)
}
#[test]
fn schema_names_only() {
    use prost_reflect::{ReflectMessage, prost_types::FileDescriptorProto};
    let d = FileDescriptorProto::default().descriptor();
    let result = describe(&[0, 0, 0, 0, 5, 10, 3, 97, 98, 99], &d).unwrap();
    assert_eq!(result[0]["fields"], json!(["name"]));
    assert!(!result.to_string().contains("abc"));
}

#[test]
fn anthropic_sse_unredacted_and_redacted() {
    let stream = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-20250514\",\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":800}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world!\"}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"Bash\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":42}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n"
    );

    let full = sse(stream.as_bytes(), false).unwrap();
    assert_eq!(full["format"], "anthropic-sse");
    assert_eq!(full["model"], "claude-sonnet-4-20250514");
    assert_eq!(full["stop_reason"], "tool_use");
    assert_eq!(full["usage"]["input_tokens"], 1200);
    assert_eq!(full["usage"]["cache_read_input_tokens"], 800);
    assert_eq!(full["usage"]["output_tokens"], 42);
    assert_eq!(full["tools_used"], json!(["Bash"]));
    assert_eq!(full["content_blocks"][0]["text"], "Hello world!");
    assert_eq!(full["content_blocks"][1]["input"]["cmd"], "ls");

    let redacted = sse(stream.as_bytes(), true).unwrap();
    assert_eq!(redacted["format"], "anthropic-sse");
    assert_eq!(redacted["model"], "claude-sonnet-4-20250514");
    assert_eq!(redacted["usage"]["output_tokens"], 42);
    assert_eq!(redacted["tools_used"], json!(["Bash"]));
    assert!(redacted["content_blocks"][0].get("text").is_none());
    assert!(redacted["content_blocks"][1].get("input").is_none());
    assert!(!redacted.to_string().contains("Hello world!"));
}
