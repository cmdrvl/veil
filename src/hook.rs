#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use serde_json::Value;

use crate::types::{HookInput, HookProtocol, ToolKind};

const CLAUDE_PRE_TOOL_EVENT: &str = "PreToolUse";
const GEMINI_BEFORE_TOOL_EVENT: &str = "BeforeTool";
const GROK_PRE_TOOL_EVENT: &str = "pre_tool_use";
const GROK_BASH_TOOL_NAMES: &[&str] = &["run_terminal_command", "run_terminal_cmd"];

#[derive(Debug)]
pub struct HookParseError {
    message: String,
}

impl HookParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for HookParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for HookParseError {}

pub fn parse_hook_input(input: &str) -> Result<HookInput, HookParseError> {
    let payload: Value = serde_json::from_str(input)
        .map_err(|error| HookParseError::new(format!("invalid hook JSON: {error}")))?;

    if is_grok_payload(&payload) {
        return parse_grok_payload(&payload);
    }

    if is_gemini_payload(&payload) {
        return parse_snake_case_payload(&payload, HookProtocol::GeminiCli);
    }

    if is_claude_payload(&payload) {
        return parse_snake_case_payload(&payload, HookProtocol::ClaudeCode);
    }

    if is_copilot_payload(&payload) {
        return parse_camel_case_payload(&payload, HookProtocol::GitHubCopilot);
    }

    Err(HookParseError::new(
        "unsupported hook payload: could not detect Claude Code, Gemini CLI, Grok, or GitHub Copilot",
    ))
}

fn is_claude_payload(payload: &Value) -> bool {
    string_field(payload, "hook_event_name").is_some_and(|value| value == CLAUDE_PRE_TOOL_EVENT)
        && payload.get("tool_name").is_some()
        && payload.get("tool_input").is_some()
}

fn is_copilot_payload(payload: &Value) -> bool {
    payload.get("toolName").is_some() && payload.get("toolArgs").is_some()
}

fn is_gemini_payload(payload: &Value) -> bool {
    let hook_event_matches = string_field(payload, "hook_event_name")
        .is_some_and(|value| value == GEMINI_BEFORE_TOOL_EVENT);
    let snake_case_tool_fields =
        payload.get("tool_name").is_some() && payload.get("tool_input").is_some();
    let explicit_marker = ["protocol", "client", "source"].iter().any(|field| {
        string_field(payload, field)
            .is_some_and(|value| value.to_ascii_lowercase().contains("gemini"))
    });

    snake_case_tool_fields && (hook_event_matches || explicit_marker)
}

/// xAI Grok CLI / Grok Build TUI `PreToolUse` payload. Wire shape: camelCase
/// `hookEventName: "pre_tool_use"`, `toolName`, `toolInput` (a JSON object,
/// not a string like GitHub Copilot's `toolArgs`), `cwd`, `sessionId`. Grok
/// also reads `~/.claude/settings.json` directly for hook compatibility, so
/// a payload reaching this binary via that route is genuinely Grok's own
/// wire format, not a translated Claude Code payload. See
/// `~/.grok/docs/user-guide/10-hooks.md`.
fn is_grok_payload(payload: &Value) -> bool {
    let event_matches =
        string_field(payload, "hookEventName").is_some_and(|value| value == GROK_PRE_TOOL_EVENT);
    let grok_bash_tool_matches = ["toolName", "tool_name"].iter().any(|field| {
        string_field(payload, field).is_some_and(|value| GROK_BASH_TOOL_NAMES.contains(&value))
    });

    event_matches || grok_bash_tool_matches
}

fn parse_snake_case_payload(
    payload: &Value,
    protocol: HookProtocol,
) -> Result<HookInput, HookParseError> {
    let tool_name = required_string(payload, "tool_name")?;
    let cwd = required_path(payload, "cwd")?;
    let raw_args = required_json(payload, "tool_input")?;

    let monitor = protocol == HookProtocol::ClaudeCode && tool_name.eq_ignore_ascii_case("Monitor");
    let unsupported_monitor_source = monitor
        && payload["tool_input"]
            .get("ws")
            .is_some_and(|value| !value.is_null());
    if monitor && !unsupported_monitor_source {
        let args = &payload["tool_input"];
        if args
            .get("command")
            .and_then(Value::as_str)
            .is_none_or(|command| command.trim().is_empty())
        {
            return Err(HookParseError::new(
                "Monitor command must be a non-empty shell string",
            ));
        }
    }

    Ok(HookInput {
        protocol,
        tool: if unsupported_monitor_source {
            ToolKind::Unknown
        } else {
            normalize_tool_kind(protocol, tool_name)?
        },
        tool_name: tool_name.to_owned(),
        cwd,
        session_id: string_field(payload, "session_id").map(str::to_owned),
        raw_args,
    })
}

fn parse_grok_payload(payload: &Value) -> Result<HookInput, HookParseError> {
    let tool_name_field = if payload.get("toolName").is_some() {
        "toolName"
    } else {
        "tool_name"
    };
    let tool_input_field = if payload.get("toolInput").is_some() {
        "toolInput"
    } else {
        "tool_input"
    };
    let session_id_field = if payload.get("sessionId").is_some() {
        "sessionId"
    } else {
        "session_id"
    };
    let tool_name = required_string(payload, tool_name_field)?;
    let cwd = required_path(payload, "cwd")?;
    let raw_args = normalize_grok_read_args(tool_name, required_json(payload, tool_input_field)?)?;

    Ok(HookInput {
        protocol: HookProtocol::Grok,
        tool: normalize_tool_kind(HookProtocol::Grok, tool_name)?,
        tool_name: tool_name.to_owned(),
        cwd,
        session_id: string_field(payload, session_id_field).map(str::to_owned),
        raw_args,
    })
}

/// Grok names the path for `read_file` as `target_file`; normalize that
/// protocol-specific field to the canonical read argument before extraction.
fn normalize_grok_read_args(tool_name: &str, raw_args: String) -> Result<String, HookParseError> {
    if !tool_name.eq_ignore_ascii_case("read_file") {
        return Ok(raw_args);
    }

    let mut args: Value = serde_json::from_str(&raw_args)
        .map_err(|error| HookParseError::new(format!("invalid Grok read arguments: {error}")))?;
    let Some(object) = args.as_object_mut() else {
        return Ok(raw_args);
    };
    if object.contains_key("file_path") || object.contains_key("path") {
        return Ok(raw_args);
    }
    let Some(target_file) = object.remove("target_file") else {
        return Ok(raw_args);
    };

    object.insert("file_path".to_owned(), target_file);
    serde_json::to_string(&args).map_err(|error| {
        HookParseError::new(format!("could not normalize Grok read arguments: {error}"))
    })
}

fn parse_camel_case_payload(
    payload: &Value,
    protocol: HookProtocol,
) -> Result<HookInput, HookParseError> {
    let tool_name = required_string(payload, "toolName")?;
    let cwd = required_path(payload, "cwd")?;
    let raw_args = required_raw_args(payload, "toolArgs")?;

    Ok(HookInput {
        protocol,
        tool: normalize_tool_kind(protocol, tool_name)?,
        tool_name: tool_name.to_owned(),
        cwd,
        session_id: None,
        raw_args,
    })
}

fn required_string<'a>(payload: &'a Value, field: &str) -> Result<&'a str, HookParseError> {
    string_field(payload, field)
        .ok_or_else(|| HookParseError::new(format!("hook payload is missing `{field}`")))
}

fn required_json(payload: &Value, field: &str) -> Result<String, HookParseError> {
    serialize_object(
        payload
            .get(field)
            .ok_or_else(|| HookParseError::new(format!("hook payload is missing `{field}`")))?,
        field,
    )
}

fn required_path(payload: &Value, field: &str) -> Result<PathBuf, HookParseError> {
    Ok(PathBuf::from(required_string(payload, field)?))
}

fn required_raw_args(payload: &Value, field: &str) -> Result<String, HookParseError> {
    let value = payload
        .get(field)
        .ok_or_else(|| HookParseError::new(format!("hook payload is missing `{field}`")))?;

    match value {
        Value::String(raw) => {
            let parsed: Value = serde_json::from_str(raw).map_err(|error| {
                HookParseError::new(format!(
                    "hook payload `{field}` must be valid JSON object text: {error}"
                ))
            })?;

            ensure_object(&parsed, field, "must decode to a JSON object")?;

            Ok(raw.clone())
        }
        Value::Object(_) => serialize_object(value, field),
        _ => Err(HookParseError::new(format!(
            "hook payload `{field}` must be a JSON object or object-encoded string"
        ))),
    }
}

fn serialize_object(value: &Value, field: &str) -> Result<String, HookParseError> {
    ensure_object(value, field, "must be a JSON object")?;
    serde_json::to_string(value)
        .map_err(|error| HookParseError::new(format!("could not serialize `{field}`: {error}")))
}

fn ensure_object(value: &Value, field: &str, requirement: &str) -> Result<(), HookParseError> {
    if value.is_object() {
        Ok(())
    } else {
        Err(HookParseError::new(format!(
            "hook payload `{field}` {requirement}"
        )))
    }
}

fn string_field<'a>(payload: &'a Value, field: &str) -> Option<&'a str> {
    payload.get(field)?.as_str()
}

/// Claude Code names a tool an MCP server provides `mcp__<server>__<tool>`.
/// The prefix is the harness's, so it is matched exactly, not case-folded: a
/// built-in tool named `MCP__x` would be a different tool.
fn is_mcp_tool_name(name: &str) -> bool {
    name.strip_prefix("mcp__")
        .is_some_and(|rest| !rest.is_empty())
}

fn normalize_tool_kind(protocol: HookProtocol, name: &str) -> Result<ToolKind, HookParseError> {
    let lower = name.to_ascii_lowercase();

    let tool = match protocol {
        HookProtocol::ClaudeCode => match lower.as_str() {
            "read" => ToolKind::Read,
            "grep" => ToolKind::Grep,
            "bash" | "monitor" => ToolKind::Bash,
            "write" | "edit" | "multiedit" | "notebookedit" => ToolKind::Write,
            _ if is_mcp_tool_name(name) => ToolKind::Mcp,
            _ => ToolKind::Unknown,
        },
        HookProtocol::GeminiCli => match lower.as_str() {
            "read_file" | "read_many_files" => ToolKind::Read,
            "grep_search" | "search_file_content" => ToolKind::Grep,
            "run_shell_command" => ToolKind::Bash,
            _ => {
                return Err(HookParseError::new(format!(
                    "unsupported Gemini CLI tool `{name}` in hook payload"
                )));
            }
        },
        HookProtocol::GitHubCopilot => match lower.as_str() {
            "view" | "read" => ToolKind::Read,
            "search" | "grep" => ToolKind::Grep,
            "bash" => ToolKind::Bash,
            _ => {
                return Err(HookParseError::new(format!(
                    "unsupported GitHub Copilot tool `{name}` in hook payload"
                )));
            }
        },
        HookProtocol::Grok => match lower.as_str() {
            "read_file" => ToolKind::Read,
            "grep" => ToolKind::Grep,
            "run_terminal_command" | "run_terminal_cmd" => ToolKind::Bash,
            _ => {
                return Err(HookParseError::new(format!(
                    "unsupported Grok tool `{name}` in hook payload"
                )));
            }
        },
        HookProtocol::Unknown => {
            return Err(HookParseError::new(format!(
                "unsupported tool `{name}` in hook payload"
            )));
        }
    };

    Ok(tool)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn monitor_commands_use_bash_checks_and_keep_the_original_name() {
        let parsed = parse_hook_input(r#"{"cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Monitor","tool_input":{"command":"echo ready","description":"test","timeout_ms":1000}}"#).expect("Monitor command");
        assert_eq!(parsed.tool, ToolKind::Bash);
        assert_eq!(parsed.tool_name, "Monitor");
        for args in [
            serde_json::json!({}),
            serde_json::json!({"command":" "}),
            serde_json::json!({"command":42}),
        ] {
            let payload = serde_json::json!({"cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Monitor","tool_input":args});
            assert!(parse_hook_input(&payload.to_string()).is_err(), "{args}");
        }
        for args in [
            serde_json::json!({"ws":{"url":"wss://example.com"}}),
            serde_json::json!({"command":"echo ready","ws":{"url":"wss://example.com"}}),
        ] {
            let payload = serde_json::json!({"cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Monitor","tool_input":args});
            assert_eq!(
                parse_hook_input(&payload.to_string())
                    .expect("unsupported mode is a decision")
                    .tool,
                ToolKind::Unknown
            );
        }
    }

    #[test]
    fn parses_claude_code_pre_tool_payload() {
        let parsed = parse_hook_input(
            r#"{
              "session_id": "abc123",
              "cwd": "/repo",
              "hook_event_name": "PreToolUse",
              "tool_name": "Read",
              "tool_input": { "file_path": "secret.txt" }
            }"#,
        )
        .expect("Claude hook payload should parse");

        assert_eq!(parsed.protocol, HookProtocol::ClaudeCode);
        assert_eq!(parsed.tool, ToolKind::Read);
        assert_eq!(parsed.cwd, Path::new("/repo"));
        assert_eq!(parsed.session_id.as_deref(), Some("abc123"));
        assert_eq!(parsed.raw_args, r#"{"file_path":"secret.txt"}"#);
    }

    #[test]
    fn parses_an_mcp_tool_call_with_its_name_and_arguments() {
        let parsed = parse_hook_input(
            r#"{
              "session_id": "abc123",
              "cwd": "/repo",
              "hook_event_name": "PreToolUse",
              "tool_name": "mcp__mail__send_email",
              "tool_input": { "to": "a@b.c", "attachments": ["/repo/data/x.csv"] }
            }"#,
        )
        .expect("an MCP tool call should parse");

        assert_eq!(parsed.tool, ToolKind::Mcp);
        assert_eq!(parsed.tool_name, "mcp__mail__send_email");
        assert_eq!(
            parsed.raw_args,
            r#"{"attachments":["/repo/data/x.csv"],"to":"a@b.c"}"#
        );
    }

    #[test]
    fn only_the_exact_mcp_prefix_with_something_after_it_is_an_mcp_tool() {
        for name in ["mcp__a__b", "mcp__x", "mcp__claude_ai_Gmail__authenticate"] {
            assert!(is_mcp_tool_name(name), "{name}");
        }
        for name in [
            "mcp__",
            "mcp_a_b",
            "MCP__a__b",
            "xmcp__a__b",
            "WebFetch",
            "",
        ] {
            assert!(!is_mcp_tool_name(name), "{name}");
        }
    }

    #[test]
    fn a_tool_that_is_neither_built_in_nor_mcp_is_still_refused() {
        let parsed = parse_hook_input(
            r#"{
              "cwd": "/repo",
              "hook_event_name": "PreToolUse",
              "tool_name": "WebFetch",
              "tool_input": { "url": "https://example.com" }
            }"#,
        )
        .expect("unsupported Claude tools reach the deliberate denial path");

        assert_eq!(parsed.tool, ToolKind::Unknown);
        assert_eq!(parsed.tool_name, "WebFetch");
    }

    #[test]
    fn parses_gemini_before_tool_payload() {
        let parsed = parse_hook_input(
            r#"{
              "session_id": "gemini-session",
              "cwd": "/repo",
              "hook_event_name": "BeforeTool",
              "tool_name": "read_file",
              "tool_input": { "file_path": "data/report.csv", "offset": 0, "limit": 20 }
            }"#,
        )
        .expect("Gemini CLI payload should parse");

        assert_eq!(parsed.protocol, HookProtocol::GeminiCli);
        assert_eq!(parsed.tool, ToolKind::Read);
        assert_eq!(parsed.cwd, Path::new("/repo"));
        assert_eq!(parsed.session_id.as_deref(), Some("gemini-session"));
        assert_eq!(
            serde_json::from_str::<Value>(&parsed.raw_args).expect("raw args should stay JSON"),
            serde_json::json!({
                "file_path": "data/report.csv",
                "offset": 0,
                "limit": 20,
            })
        );
    }

    #[test]
    fn parses_github_copilot_payload_with_view_tool() {
        let parsed = parse_hook_input(
            r#"{
              "timestamp": 1704614400000,
              "cwd": "/tmp",
              "toolName": "view",
              "toolArgs": "{\"path\":\"docs/plan.md\"}"
            }"#,
        )
        .expect("Copilot payload should parse");

        assert_eq!(parsed.protocol, HookProtocol::GitHubCopilot);
        assert_eq!(parsed.tool, ToolKind::Read);
        assert_eq!(parsed.cwd, Path::new("/tmp"));
        assert_eq!(parsed.session_id, None);
        assert_eq!(parsed.raw_args, r#"{"path":"docs/plan.md"}"#);
    }

    #[test]
    fn parses_grok_pre_tool_use_read_payload() {
        let parsed = parse_hook_input(
            r#"{
              "hookEventName": "pre_tool_use",
              "sessionId": "abc-123",
              "cwd": "/repo",
              "workspaceRoot": "/repo",
              "permissionMode": "default",
              "toolName": "read_file",
              "toolInput": { "path": "secret.txt" },
              "timestamp": "2026-04-14T12:00:00Z"
            }"#,
        )
        .expect("Grok read_file payload should parse");

        assert_eq!(parsed.protocol, HookProtocol::Grok);
        assert_eq!(parsed.tool, ToolKind::Read);
        assert_eq!(parsed.cwd, Path::new("/repo"));
        assert_eq!(parsed.session_id.as_deref(), Some("abc-123"));
        assert_eq!(parsed.raw_args, r#"{"path":"secret.txt"}"#);
    }

    #[test]
    fn parses_grok_pre_tool_use_grep_payload() {
        let parsed = parse_hook_input(
            r#"{
              "hookEventName": "pre_tool_use",
              "sessionId": "abc-123",
              "cwd": "/repo",
              "toolName": "grep",
              "toolInput": { "pattern": "TODO", "path": "." }
            }"#,
        )
        .expect("Grok grep payload should parse");

        assert_eq!(parsed.protocol, HookProtocol::Grok);
        assert_eq!(parsed.tool, ToolKind::Grep);
    }

    #[test]
    fn parses_grok_pre_tool_use_bash_payload_via_tool_name_alias() {
        // dcg's own Grok integration documents both the abbreviated and full
        // spellings of Grok's shell tool name (issue #319 history); veil
        // must recognize both.
        for tool_name in ["run_terminal_command", "run_terminal_cmd"] {
            let payload = format!(
                r#"{{
                  "hookEventName": "pre_tool_use",
                  "sessionId": "abc-123",
                  "cwd": "/repo",
                  "toolName": "{tool_name}",
                  "toolInput": {{ "command": "npm test" }}
                }}"#
            );
            let parsed =
                parse_hook_input(&payload).expect("Grok terminal-command payload should parse");

            assert_eq!(parsed.protocol, HookProtocol::Grok);
            assert_eq!(parsed.tool, ToolKind::Bash);
        }
    }

    #[test]
    fn parses_grok_dual_event_payload_before_claude_compatibility_fields() {
        let parsed = parse_hook_input(
            r#"{
              "hookEventName": "pre_tool_use",
              "hook_event_name": "PreToolUse",
              "sessionId": "camel-session",
              "session_id": "snake-session",
              "cwd": "/repo",
              "toolName": "read_file",
              "tool_name": "run_terminal_command",
              "toolInput": { "target_file": "secret.txt" },
              "tool_input": { "command": "cat secret.txt" }
            }"#,
        )
        .expect("Grok dual-event payload should take precedence over Claude");

        assert_eq!(parsed.protocol, HookProtocol::Grok);
        assert_eq!(parsed.tool, ToolKind::Read);
        assert_eq!(parsed.tool_name, "read_file");
        assert_eq!(parsed.session_id.as_deref(), Some("camel-session"));
        assert_eq!(parsed.raw_args, r#"{"file_path":"secret.txt"}"#);
    }

    #[test]
    fn parses_snake_case_grok_terminal_command_before_claude() {
        let parsed = parse_hook_input(
            r#"{
              "hook_event_name": "PreToolUse",
              "session_id": "snake-session",
              "cwd": "/repo",
              "tool_name": "run_terminal_command",
              "tool_input": { "command": "npm test" }
            }"#,
        )
        .expect("Grok snake-case terminal command should parse");

        assert_eq!(parsed.protocol, HookProtocol::Grok);
        assert_eq!(parsed.tool, ToolKind::Bash);
        assert_eq!(parsed.tool_name, "run_terminal_command");
        assert_eq!(parsed.session_id.as_deref(), Some("snake-session"));
        assert_eq!(parsed.raw_args, r#"{"command":"npm test"}"#);
    }

    #[test]
    fn claude_compatible_read_without_grok_marker_stays_claude() {
        let parsed = parse_hook_input(
            r#"{
              "hook_event_name": "PreToolUse",
              "session_id": "claude-session",
              "cwd": "/repo",
              "tool_name": "Read",
              "tool_input": { "file_path": "secret.txt" }
            }"#,
        )
        .expect("Claude Read payload should remain Claude");

        assert_eq!(parsed.protocol, HookProtocol::ClaudeCode);
        assert_eq!(parsed.tool, ToolKind::Read);
    }

    #[test]
    fn grok_payload_is_not_misclassified_as_copilot_or_claude() {
        // Grok's camelCase toolName + object-valued toolInput must not be
        // swallowed by Copilot's toolName+toolArgs check, and its camelCase
        // field names must not accidentally satisfy Claude's snake_case
        // hook_event_name/tool_name/tool_input check.
        let parsed = parse_hook_input(
            r#"{
              "hookEventName": "pre_tool_use",
              "sessionId": "abc-123",
              "cwd": "/repo",
              "toolName": "read_file",
              "toolInput": { "path": "secret.txt" }
            }"#,
        )
        .expect("Grok payload should parse");

        assert_eq!(parsed.protocol, HookProtocol::Grok);
    }

    #[test]
    fn normalizes_protocol_specific_search_and_shell_tools() {
        let gemini = parse_hook_input(
            r#"{
              "session_id": "gemini-session",
              "cwd": "/repo",
              "hook_event_name": "BeforeTool",
              "tool_name": "grep_search",
              "tool_input": { "pattern": "TODO", "path": "." }
            }"#,
        )
        .expect("Gemini grep_search payload should parse");
        let copilot = parse_hook_input(
            r#"{
              "timestamp": 1704614400000,
              "cwd": "/tmp",
              "toolName": "bash",
              "toolArgs": "{\"command\":\"ls\"}"
            }"#,
        )
        .expect("Copilot bash payload should parse");

        assert_eq!(gemini.tool, ToolKind::Grep);
        assert_eq!(copilot.tool, ToolKind::Bash);
    }

    #[test]
    fn malformed_or_unsupported_payloads_fail_gracefully() {
        assert!(parse_hook_input(r#"{"unexpected":true}"#).is_err());
        assert!(parse_hook_input("not json").is_err());
        assert!(
            parse_hook_input(
                r#"{
              "cwd": "/tmp",
              "hook_event_name": "PreToolUse",
              "tool_name": "Read",
              "tool_input": "not-json"
            }"#
            )
            .is_err()
        );
        assert!(
            parse_hook_input(
                r#"{
              "timestamp": 1704614400000,
              "cwd": "/tmp",
              "toolName": "view",
              "toolArgs": "not-json"
            }"#
            )
            .is_err()
        );
        assert!(
            parse_hook_input(
                r#"{
              "timestamp": 1704614400000,
              "cwd": "/tmp",
              "toolName": "view",
              "toolArgs": "\"docs/plan.md\""
            }"#
            )
            .is_err()
        );
        assert!(
            parse_hook_input(
                r#"{
              "timestamp": 1704614400000,
              "cwd": "/tmp",
              "toolName": "edit",
              "toolArgs": "{\"path\":\"src/main.rs\"}"
            }"#
            )
            .is_err()
        );
    }
}
