//! Keeps a hardware key across runs by storing its protection and reference in
//! a file.
//!
//! ```sh
//! cargo run --example persist -- create key.bin
//! cargo run --example persist -- sign key.bin "message to sign"
//! cargo run --example persist -- delete key.bin
//! ```
//!
//! The file holds the protection's name, a newline, then the reference bytes
//! verbatim. It only works on the machine that ran `create`.

use std::error::Error as StdError;
use std::fs;
use std::process::ExitCode;

use keygu::{Error, HardwareKey, Protection};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256};

const USAGE: &str = "usage: persist create <file> | sign <file> <message> | delete <file>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["create", path] => create(path),
        ["sign", path, message] => sign(path, message),
        ["delete", path] => delete(path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            match error.downcast_ref::<Error>() {
                Some(Error::Unavailable(message)) => {
                    eprintln!("no usable key hardware on this machine: {message}");
                }
                _ => eprintln!("error: {error}"),
            }
            ExitCode::FAILURE
        }
    }
}

fn create(path: &str) -> Result<(), Box<dyn StdError>> {
    if fs::exists(path)? {
        return Err(format!("{path} already exists; delete it first").into());
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let key = HardwareKey::create(&seed)?;

    let mut stored = key.protection().name().as_bytes().to_vec();
    stored.push(b'\n');
    stored.extend_from_slice(key.reference());
    if let Err(error) = fs::write(path, stored) {
        keygu::delete(key.protection(), key.reference())?;
        return Err(error.into());
    }
    println!(
        "created a {} key and stored it in {path}",
        key.protection().name()
    );
    Ok(())
}

fn sign(path: &str, message: &str) -> Result<(), Box<dyn StdError>> {
    let (protection, reference) = load(path)?;
    let key = HardwareKey::open(protection, &reference)?;

    let digest: [u8; 32] = Sha256::digest(message.as_bytes()).into();
    let signature = key.sign_digest(&digest)?;

    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(key.public_key());
    VerifyingKey::from_sec1_bytes(&sec1)?
        .verify_prehash(&digest, &Signature::from_slice(&signature)?)?;

    println!("public key x || y: {}", hex(key.public_key()));
    println!("signature r || s:  {}", hex(&signature));
    println!("verified");
    Ok(())
}

fn delete(path: &str) -> Result<(), Box<dyn StdError>> {
    let (protection, reference) = load(path)?;
    keygu::delete(protection, &reference)?;
    fs::remove_file(path)?;
    println!("deleted the key and removed {path}");
    Ok(())
}

fn load(path: &str) -> Result<(Protection, Vec<u8>), Box<dyn StdError>> {
    let stored = fs::read(path)?;
    let newline = stored
        .iter()
        .position(|&byte| byte == b'\n')
        .ok_or("the key file is malformed")?;
    let name = std::str::from_utf8(&stored[..newline])?;
    let protection = [Protection::SecureEnclave, Protection::Tpm]
        .into_iter()
        .find(|protection| protection.name() == name)
        .ok_or_else(|| format!("unknown protection {name:?}"))?;
    Ok((protection, stored[newline + 1..].to_vec()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
