use thiserror::Error;

#[derive(Error, Debug)]
pub enum CredentialsError {
    #[error("Not an AWS instance")]
    NotEc2,
    #[error("Config not found")]
    ConfigNotFound,
    #[error("Missing aws_access_key_id section in config")]
    ConfigMissingAccessKeyId,
    #[error("Missing aws_access_key_id section in config")]
    ConfigMissingSecretKey,
    #[error("Neither {0}, nor {1} exists in the environment")]
    MissingEnvVar(String, String),
    #[cfg(feature = "http-credentials")]
    #[error("attohttpc: {0}")]
    Atto(#[from] attohttpc::Error),
    #[error("ini: {0}")]
    Ini(#[from] ini::Error),
    #[error("serde_xml: {0}")]
    SerdeXml(#[from] quick_xml::de::DeError),
    #[error("url parse: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("env var: {0}")]
    Env(#[from] std::env::VarError),
    #[error("Invalid home dir")]
    HomeDir,
    #[error("Could not get valid credentials from STS, ENV, Profile or Instance metadata")]
    NoCredentials,
    #[error("unexpected status code: {0}")]
    UnexpectedStatusCode(u16),
    #[error("STS {code}: {message} (HTTP {status})")]
    Sts {
        status: u16,
        code: String,
        message: String,
    },
}

/// STS error codes that a later retry of the same request can get past.
const TRANSIENT_STS_CODES: &[&str] = &[
    "Throttling",
    "ThrottlingException",
    "IDPCommunicationError",
    "InternalFailure",
    "ServiceUnavailable",
];

impl CredentialsError {
    /// True when retrying later can succeed: transport errors, throttling, STS or identity
    /// provider outages, HTTP 429/5xx and unparseable responses. False for bad tokens or roles.
    pub fn is_transient(&self) -> bool {
        match self {
            #[cfg(feature = "http-credentials")]
            CredentialsError::Atto(_) => true,
            CredentialsError::SerdeXml(_) => true,
            CredentialsError::UnexpectedStatusCode(status) => *status == 429 || *status >= 500,
            CredentialsError::Sts { status, code, .. } => {
                *status == 429 || *status >= 500 || TRANSIENT_STS_CODES.contains(&code.as_str())
            }
            _ => false,
        }
    }
}
