//! # JWS
//!
//! Decodes JWSs (JSON Web Signatures), the three-part signed JWTs
//! (header.payload.signature). Signatures and claims are not verified.

use crate::jw_error::JwtParseError;
use crate::jw_parser::parse_token;
use crate::jw_parser::JWToken;

/// Represents a JWS, composed by a header, a body and a signature
#[derive(Debug, PartialEq, Eq)]
pub struct JwsToken {
    /// the header part of the token
    pub header: serde_json::Value,
    /// the body (or payload) of the token
    pub body: serde_json::Value,
    /// the signature data of the token
    pub signature: Vec<u8>,
}

/// Parses a token from a string.
///
/// For a JWS token, the header and body are decoded and the signature is kept
/// as bytes. JWE inputs are rejected with [`JwtParseError::NotAJws`]; use
/// [`crate::jw_parser::parse_token`] to inspect either token type.
///
/// # Errors
///
/// This function will return a `JwtParseError` if the token cannot be successfully parsed.
pub fn parse<T: AsRef<str>>(token: T) -> Result<JwsToken, JwtParseError> {
    let token = token.as_ref();
    match parse_token(token)? {
        JWToken::Jws(t) => Ok(t),
        JWToken::Jwe(_) => Err(JwtParseError::NotAJws),
    }
}

#[cfg(test)]
mod test;
