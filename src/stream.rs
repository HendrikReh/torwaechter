use serde_json::{Value, json};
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
pub fn sse(bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(bytes)
        .ok()?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut events = vec![];
    for block in text.split("\n\n") {
        let mut size = 0;
        let mut data = false;
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("data:") {
                data = true;
                size += value.trim_start_matches(' ').len()
            }
        }
        if data {
            events.push(json!({"data_bytes":size}));
        }
        if events.len() > 4096 {
            return None;
        }
    }
    Some(Value::Array(events))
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
        sse(b"data: a\r\n\r\ndata: b\n\n")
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
