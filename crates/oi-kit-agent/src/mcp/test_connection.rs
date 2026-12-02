use super::{ClientContext, ExtensionManager, ExtensionSpec};
use crate::extension::{ExtensionConfig, ExtensionError};
use rmcp::model::ProtocolVersion;
use rmcp::service::ClientInitializeError;
use rmcp::transport::streamable_http_client::StreamableHttpError;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum ConnectionTestError {
    #[error("Sign-in required")]
    SignInRequired,
    #[error("{0}")]
    Failed(String),
}

impl<C: ExtensionSpec> ExtensionManager<C> {
    /// Negotiate once outside any session. The transport belongs to this test.
    pub async fn test_connection(
        self: &Arc<Self>,
        config: &C,
        client: &ClientContext,
        use_stored_grant: bool,
    ) -> Result<ProtocolVersion, ConnectionTestError> {
        let manager = Arc::clone(self);
        let config = config.clone();
        let client = client.clone();
        // rmcp spawns HTTP workers which can outlive a timed-out bootstrap and
        // log raw transport errors. Scope their tasks and tracing to this probe.
        tokio::task::spawn_blocking(move || {
            tracing::dispatcher::with_default(&tracing::Dispatch::none(), || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| {
                        ConnectionTestError::Failed("Could not start the connection test.".into())
                    })?;
                runtime.block_on(manager.probe(&config, &client, use_stored_grant))
            })
        })
        .await
        .map_err(|_| ConnectionTestError::Failed("The connection test was interrupted.".into()))?
    }

    async fn probe(
        &self,
        config: &C,
        client: &ClientContext,
        use_stored_grant: bool,
    ) -> Result<ProtocolVersion, ConnectionTestError> {
        let Some(transport) = config.transport() else {
            return Err(ConnectionTestError::Failed(
                "Only MCP transports can be tested.".into(),
            ));
        };
        let timeout = match transport {
            ExtensionConfig::Stdio { timeout, .. }
            | ExtensionConfig::StreamableHttp { timeout, .. } => self.timeout(*timeout),
        };
        let handshake = async {
            let mut resolved = self.resolve_transport(config).await.map_err(|_| {
                ConnectionTestError::Failed(
                    "Could not resolve the MCP configuration. Check its environment variable references.".into()
                )
            })?;
            if let Some(ExtensionConfig::StreamableHttp {
                uri, name, headers, ..
            }) = &mut resolved
            {
                if use_stored_grant {
                    if let Some(token) = self
                        .host
                        .auth()
                        .and_then(|auth| auth.stored_access_token(name, uri))
                    {
                        headers.insert("Authorization".into(), format!("Bearer {token}"));
                    }
                }
            }
            let sensitive = resolved.as_ref().map(sensitive_values).unwrap_or_default();
            self.start_resolved(config, resolved, None, None, client)
                .await
                .map_err(|error| connection_error(error, &sensitive))
        };
        let extension = tokio::time::timeout(timeout, handshake)
            .await
            .map_err(|_| {
                ConnectionTestError::Failed(format!(
                    "MCP initialization timed out after {} seconds.",
                    timeout.as_secs()
                ))
            })??;
        // Stateful HTTP servers need a DELETE before the test runtime exits.
        let _ = tokio::time::timeout(Duration::from_secs(2), extension.client.shutdown()).await;
        extension
            .server_info
            .map(|info| info.protocol_version)
            .ok_or_else(|| {
                ConnectionTestError::Failed(
                    "The MCP server did not report a protocol version.".into(),
                )
            })
    }
}

// Redact values from the resolved configuration, including keyring references
// and credentials embedded in arguments, headers or the endpoint.
fn sensitive_values(transport: &ExtensionConfig) -> Vec<String> {
    let mut values = Vec::new();
    let envs = match transport {
        ExtensionConfig::Stdio { args, envs, .. } => {
            for arg in args {
                values.push(arg.clone());
                if let Some((_, value)) = arg.split_once('=') {
                    values.push(value.to_owned());
                }
            }
            // A stdio child also inherits Goose's process environment.
            for (_, value) in std::env::vars_os() {
                if let Ok(value) = value.into_string() {
                    if value.contains("://") {
                        if let Ok(url) = url::Url::parse(&value) {
                            values.extend(url.password().map(str::to_owned));
                        }
                    }
                    if value.len() >= 4 {
                        values.push(value);
                    }
                }
            }
            envs
        }
        ExtensionConfig::StreamableHttp {
            uri, envs, headers, ..
        } => {
            values.push(uri.clone());
            if let Ok(url) = url::Url::parse(uri) {
                values.push(url.username().to_owned());
                values.extend(url.password().map(str::to_owned));
                values.extend(url.query_pairs().map(|(_, value)| value.into_owned()));
            }
            for value in headers.values() {
                values.push(value.clone());
                if let Some((_, credential)) = value.split_once(' ') {
                    values.push(credential.trim().to_owned());
                }
            }
            envs
        }
    };
    values.extend(envs.get_env().into_values());
    let mut values: Vec<_> = values
        .into_iter()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty() && value.len() <= 4096)
        .collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    values.dedup();
    values
}

fn with_detail(summary: String, detail: &str, sensitive: &[String]) -> String {
    static CREDENTIAL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?im)(\b(?:bearer|basic)\s+|[\w-]*(?:token|secret|password|api[_-]?key|authorization|cookie)[\w-]*["']?\s*[:=]\s*)[^\r\n]+"#).unwrap()
    });
    let detail = detail.trim();
    // Never truncate an unredacted value in the middle of a secret.
    if detail.is_empty() || detail.len() > 4096 || detail.contains("PRIVATE KEY-----") {
        return summary;
    }
    let mut detail = CREDENTIAL.replace_all(detail, "${1}\0").into_owned();
    for secret in sensitive {
        // A sentinel keeps subsequent short values from matching the replacement text.
        detail = detail.replace(secret, "\0");
    }
    detail.retain(|c| matches!(c, '\n' | '\0') || !c.is_control());
    let detail = detail.replace('\0', "[REDACTED]");
    format!("{summary}\n{detail}")
}

fn connection_error(error: ExtensionError, sensitive: &[String]) -> ConnectionTestError {
    let message = match error {
        ExtensionError::InitializeError(error) => return initialization_error(&error, sensitive),
        ExtensionError::ProcessExit(error) => {
            let cause = initialization_error(&error.source, sensitive);
            with_detail(
                format!("MCP process exited during initialization. {cause}"),
                &error.stderr,
                sensitive,
            )
        }
        ExtensionError::IoError(error) => {
            let cause = error
                .raw_os_error()
                .map(std::io::Error::from_raw_os_error)
                .unwrap_or_else(|| error.kind().into());
            format!("Could not start the MCP transport: {cause}.")
        }
        ExtensionError::ConfigError(detail) => {
            with_detail("Invalid MCP configuration.".into(), &detail, sensitive)
        }
        _ => "Could not start the MCP transport. Check the command or endpoint.".into(),
    };
    ConnectionTestError::Failed(message)
}

fn initialization_error(
    error: &ClientInitializeError,
    sensitive: &[String],
) -> ConnectionTestError {
    use ClientInitializeError::*;
    if let LegacyFallbackFailed { fallback, .. } = error {
        return initialization_error(fallback, sensitive);
    }
    if let Some(challenge) = error.auth_challenge() {
        return if challenge
            .split_ascii_whitespace()
            .next()
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
        {
            ConnectionTestError::SignInRequired
        } else {
            let code = if error.is_authorization_required() {
                401
            } else {
                403
            };
            ConnectionTestError::Failed(format!(
                "The MCP endpoint rejected the configured credentials (HTTP {code})."
            ))
        };
    }
    if error.is_authorization_required() {
        return ConnectionTestError::SignInRequired;
    }
    let message = match error {
        JsonRpcError(data) => with_detail(
            format!(
                "MCP initialization returned JSON-RPC error {}.",
                data.code.0
            ),
            &data.message,
            sensitive,
        ),
        NoCompatibleProtocolVersion { .. } => {
            "The client and server have no compatible MCP protocol version.".into()
        }
        ConnectionClosed(_) => "The MCP server closed the connection during initialization.".into(),
        TransportError { error, .. } => match error
            .error
            .downcast_ref::<StreamableHttpError<reqwest::Error>>()
        {
            Some(StreamableHttpError::HttpStatus(status)) => {
                format!("The MCP endpoint returned HTTP {}.", status.status)
            }
            Some(StreamableHttpError::Client(error)) => match error.status() {
                Some(status) => format!("The MCP endpoint returned HTTP {status}."),
                None if error.is_timeout() => {
                    "The HTTP request to the MCP endpoint timed out.".into()
                }
                None if error.is_builder() => "The MCP endpoint URL is invalid.".into(),
                None => "Could not establish an HTTP connection to the MCP endpoint.".into(),
            },
            Some(StreamableHttpError::UnexpectedContentType(_)) => {
                "The MCP endpoint returned an unexpected content type.".into()
            }
            Some(StreamableHttpError::UnexpectedServerResponse(response)) => {
                let status = response
                    .strip_prefix("HTTP ")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|code| code.parse::<u16>().ok())
                    .and_then(|code| reqwest::StatusCode::from_u16(code).ok());
                match status {
                    Some(status) => format!("The MCP endpoint returned HTTP {status}."),
                    None => "The MCP endpoint returned an invalid response.".into(),
                }
            }
            _ => "Could not connect to the MCP server. Check the endpoint and network connection."
                .into(),
        },
        _ => "The MCP server did not return a valid initialization result.".into(),
    };
    ConnectionTestError::Failed(message)
}
