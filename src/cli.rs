// The CLI is the intended consumer of the library API.
#[allow(deprecated)]
use jwtinfo::{
    jw_error::{JwtParseError, ParseError},
    jw_output::{stringify, DisplayOptions, TokenOutput},
    jw_parser::{parse_token, JWToken},
    jws,
};

use clap::{error::ErrorKind, Arg, ArgAction, Command};
#[allow(deprecated)]
use jwtinfo::jwe::decrypt_jwe;
use serde_json::Value;
use std::{
    error::Error,
    fs,
    io::{self, IsTerminal, Read},
};

#[doc(hidden)]
fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        // Exit directly rather than returning the error from a Result-typed
        // main: the Termination impl would print it a second time, in Debug
        // form. This is the single error boundary of the CLI: every error is
        // reported once, in Display form.
        std::process::exit(1);
    }
}

/// Runs the CLI, so that every error flows through a single `Display`-form
/// report.
///
/// The CLI is the intended consumer of the library's parsing/decryption
/// entry points, deprecated since 0.7.0 for external users.
#[allow(deprecated)]
fn run() -> Result<(), Box<dyn Error>> {
    let mut cmd = Command::new("jwtinfo")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Shows information about a JWT (JSON Web Token)")
        .args([
            Arg::new("header")
                .short('H')
                .long("header")
                .action(ArgAction::SetTrue)
                .conflicts_with("full")
                .help("Shows the token header rather than the body"),
            Arg::new("full")
                .short('F')
                .long("full")
                .action(ArgAction::SetTrue)
                .conflicts_with("header")
                .help("Shows both the token header and body"),
            Arg::new("pretty")
                .short('P')
                .long("pretty")
                .action(ArgAction::SetTrue)
                .help("Pretty prints the JWT header or body"),
            Arg::new("token")
                .index(1)
                .allow_hyphen_values(true)
                .required(false)
                .help("the JWT/JWE as a string; read from stdin when omitted or \"-\""),
            Arg::new("key")
                .short('K')
                .long("key")
                .help("path to the key file (PEM/DER/JWK or raw bytes) to decrypt a JWE"),
        ]);
    let mut matches = cmd.get_matches_mut();

    let opts = DisplayOptions {
        full: matches.get_flag("full"),
        pretty: matches.get_flag("pretty"),
        header: matches.get_flag("header"),
    };
    let mut token = match matches.remove_one::<String>("token") {
        Some(token) => token,
        // Nothing piped in: report the missing token instead of waiting for typed input.
        None if io::stdin().is_terminal() => cmd
            .error(
                ErrorKind::MissingRequiredArgument,
                "provide a token, or pipe one in",
            )
            .exit(),
        None => "-".to_string(),
    };

    // if the token is "-" read it from stdin
    if token == "-" {
        let mut buffer = String::new();
        io::stdin().read_to_string(&mut buffer)?;
        token = (buffer.trim()).to_string();
        if token.is_empty() {
            return Err("no token found: pass one as an argument or pipe one in".into());
        }
    }

    let output = match parse_token(&token)? {
        JWToken::Jws(t) => {
            // The --key flag is only meaningful for JWE tokens.
            if matches.get_one::<String>("key").is_some() {
                eprintln!("Warning: the --key flag is only applicable to JWE tokens; ignoring it");
            }
            stringify(TokenOutput::Jws(&t), opts)
        }
        JWToken::Jwe(jwe) => {
            let header: Value = serde_json::from_str(jwe.header())
                .map_err(|e| JwtParseError::InvalidHeader(ParseError::InvalidJson(e)))?;
            if let Some(key_path) = matches.get_one::<String>("key") {
                // Decrypt and render. If the payload is a nested JWT we show the
                // outer JWE header together with the inner JWS; otherwise the
                // flags apply to the JWE header and the raw plaintext.
                let key = Some(fs::read(key_path)?);
                let decrypted = decrypt_jwe(&jwe, key)?;
                if decrypted.is_jwt_body {
                    let content = jws::parse(&decrypted.payload_string)?;
                    stringify(
                        TokenOutput::NestedJws {
                            header: &header,
                            token: &content,
                        },
                        opts,
                    )
                } else {
                    stringify(
                        TokenOutput::DecryptedJwe {
                            header: &header,
                            payload: &decrypted.payload_string,
                        },
                        opts,
                    )
                }
            } else {
                // No key: render the JWE header with a placeholder body.
                stringify(TokenOutput::EncryptedJwe { header: &header }, opts)
            }
        }
    };
    println!("{}", output);
    Ok(())
}
