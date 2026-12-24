use crate::{Client, Mode, PrivateChannel, Request, ToolResult, emit, encode};
use serde_json::Value;
use std::{ffi::OsString, io, process::ExitCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use uuid::Uuid;

impl<C: PrivateChannel> Client<C> {
    /// Run one `aaru-session` invocation. `args` excludes argv[0]. The host
    /// must treat a stream failure as a nonzero exit, not repeat the call.
    pub async fn cli(
        &self,
        args: &[OsString],
        input: impl AsyncRead + Unpin,
        mut output: impl AsyncWrite + Unpin,
    ) -> io::Result<ExitCode> {
        let result = if self.mode != Mode::Cli {
            ToolResult::failure("FORBIDDEN", "CLI is not enabled for this turn")
        } else {
            match parse(args, input, self.limit).await? {
                Ok(request) => self.channel.request(Uuid::new_v4(), request).await,
                Err(error) => error,
            }
        };
        let (bytes, ok) = match encode(&result, self.limit) {
            Ok(bytes) => (bytes, result.ok),
            Err(_) => (
                encode(&ToolResult::too_large(result.operation_id), self.limit)?,
                false,
            ),
        };
        emit(&mut output, &bytes).await?;
        Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }
}

async fn parse(
    args: &[OsString],
    input: impl AsyncRead + Unpin,
    limit: usize,
) -> io::Result<Result<Request, ToolResult>> {
    let invalid = || {
        ToolResult::failure(
            "INVALID_ARGUMENT",
            "Expected list or call <name> and JSON object input",
        )
    };
    let name = match args {
        [list] if list == "list" => None,
        [call, name] if call == "call" => match name.to_str() {
            Some(value) if value.len() <= 128 => Some(value),
            _ => return Ok(Err(invalid())),
        },
        _ => return Ok(Err(invalid())),
    };
    let mut bytes = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Ok(Err(ToolResult::too_large(None)));
    }
    if name.is_none() && bytes.is_empty() {
        return Ok(Ok(Request::List));
    }
    let Ok(Value::Object(arguments)) = crate::input::decode(&bytes) else {
        return Ok(Err(invalid()));
    };
    Ok(match name {
        None if arguments.is_empty() => Ok(Request::List),
        Some(name) => Request::call(name.into(), arguments).ok_or_else(invalid),
        None => Err(invalid()),
    })
}
