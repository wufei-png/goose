use super::{streamable_http, ClientContext, ExtensionManager, ExtensionSpec};
use crate::extension::{ExtensionConfig, ExtensionError};
use rmcp::model::ProtocolVersion;
use rmcp::service::ClientInitializeError;
use rmcp::transport::streamable_http_client::StreamableHttpError;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum ConnectionTestError {
    #[error("Sign-in required")]
    SignInRequired,
    #[error("{0}")]
    Failed(String),
}

impl<C: ExtensionSpec> ExtensionManager<C> {
    /// Negotiate once, outside any session, and release the transport on return.
    pub async fn test_connection(
        self: &Arc<Self>,
        config: &C,
        client: &ClientContext,
    ) -> Result<ProtocolVersion, ConnectionTestError> {
        let timeout = match config.transport() {
            Some(
                ExtensionConfig::Stdio { timeout, .. }
                | ExtensionConfig::StreamableHttp { timeout, .. },
            ) => self.timeout(*timeout),
            None => {
                return Err(ConnectionTestError::Failed(
                    "Only MCP transports can be tested.".into(),
                ))
            }
        };
        let extension = tokio::time::timeout(timeout, self.start(config, None, None, client))
            .await
            .map_err(|_| ConnectionTestError::Failed(format!("MCP initialization timed out after {} seconds.", timeout.as_secs())))?
            .map_err(|error| match error {
                ExtensionError::InitializeError(error) => initialization_error(&error),
                ExtensionError::IoError(error) => ConnectionTestError::Failed(format!("Could not start the MCP transport: {}", error.kind())),
                ExtensionError::ProcessExit(_) => ConnectionTestError::Failed("The MCP server process exited before completing initialization.".into()),
                ExtensionError::ConfigError(_) => ConnectionTestError::Failed("Invalid MCP configuration. Check the headers and environment variable references.".into()),
                _ => ConnectionTestError::Failed("Could not start the MCP transport. Check the command or endpoint.".into()),
            })?;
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

// Transport errors can contain the entire URL, response body, or child stderr.
// Only include structured diagnostics in text that may be displayed or copied.
fn initialization_error(error: &ClientInitializeError) -> ConnectionTestError {
    use ClientInitializeError::*;
    if let LegacyFallbackFailed { fallback, .. } = error {
        return initialization_error(fallback);
    }
    if error.is_authorization_required() || streamable_http::is_oauth_auth_failure(error) {
        return ConnectionTestError::SignInRequired;
    }
    let message = match error {
        JsonRpcError(data) => format!(
            "The MCP server returned JSON-RPC error {} during initialization.",
            data.code.0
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
            Some(StreamableHttpError::Client(error)) if error.status().is_some() => format!(
                "The MCP endpoint returned HTTP {}.",
                error.status().unwrap()
            ),
            Some(StreamableHttpError::UnexpectedContentType(_)) => {
                "The MCP endpoint returned an unexpected content type.".into()
            }
            Some(StreamableHttpError::UnexpectedServerResponse(_)) => {
                "The MCP endpoint returned an invalid response.".into()
            }
            _ => "Could not connect to the MCP server. Check the endpoint and network connection."
                .into(),
        },
        _ => "The MCP server did not return a valid initialization result.".into(),
    };
    ConnectionTestError::Failed(message)
}
