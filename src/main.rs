use sha2::{Digest, Sha256, Sha512};
use std::env;
use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;

const BUFFER_SIZE: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum Algorithm {
    Sha256,
    Sha512,
}

impl Algorithm {
    fn parse(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Ok(Self::Sha256),
            "sha512" | "sha-512" => Ok(Self::Sha512),
            _ => Err(format!("unsupported algorithm '{value}'; use sha256 or sha512")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
        }
    }

    fn digest_reader<R: Read>(self, mut reader: R) -> io::Result<Vec<u8>> {
        let mut buffer = [0_u8; BUFFER_SIZE];

        match self {
            Self::Sha256 => {
                let mut hasher = Sha256::new();
                loop {
                    let count = match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    };
                    hasher.update(&buffer[..count]);
                }
                Ok(hasher.finalize().to_vec())
            }
            Self::Sha512 => {
                let mut hasher = Sha512::new();
                loop {
                    let count = match reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => count,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    };
                    hasher.update(&buffer[..count]);
                }
                Ok(hasher.finalize().to_vec())
            }
        }
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 {
        return Err("checksum must contain an even number of hexadecimal characters".into());
    }

    let mut output = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        let high = hex_value(pair[0])
            .ok_or_else(|| "checksum contains a non-hexadecimal character".to_string())?;
        let low = hex_value(pair[1])
            .ok_or_else(|| "checksum contains a non-hexadecimal character".to_string())?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn usage() {
    eprintln!(
        "QG-HashCheck\n\
         Usage:\n\
           qg-hashcheck <sha256|sha512> <FILE>\n\
           qg-hashcheck verify <sha256|sha512> <FILE> <EXPECTED_HEX>\n\
           qg-hashcheck --help\n\
           qg-hashcheck --version"
    );
}

fn run(args: &[String]) -> Result<bool, String> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        usage();
        return Ok(true);
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("qg-hashcheck {}", env!("CARGO_PKG_VERSION"));
        return Ok(true);
    }

    if args.first().map(String::as_str) == Some("verify") {
        if args.len() != 4 {
            usage();
            return Err("verify expects an algorithm, file, and expected checksum".into());
        }

        let algorithm = Algorithm::parse(&args[1])?;
        let expected = decode_hex(&args[3])?;
        let file = File::open(&args[2])
            .map_err(|error| format!("cannot open '{}': {error}", args[2]))?;
        let actual = algorithm
            .digest_reader(file)
            .map_err(|error| format!("cannot read '{}': {error}", args[2]))?;

        if expected.len() != actual.len() {
            return Err(format!(
                "checksum length does not match {} output",
                algorithm.name()
            ));
        }

        if actual == expected {
            println!("OK: {} checksum matches ({})", algorithm.name(), args[2]);
            Ok(true)
        } else {
            println!(
                "MISMATCH: {} checksum does not match ({})",
                algorithm.name(),
                args[2]
            );
            Ok(false)
        }
    } else {
        if args.len() != 2 {
            usage();
            return Err("expected an algorithm and a file".into());
        }

        let algorithm = Algorithm::parse(&args[0])?;
        let file = File::open(&args[1])
            .map_err(|error| format!("cannot open '{}': {error}", args[1]))?;
        let digest = algorithm
            .digest_reader(file)
            .map_err(|error| format!("cannot read '{}': {error}", args[1]))?;

        println!("{}  {}", encode_hex(&digest), args[1]);
        Ok(true)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct InterruptedOnce<R> {
        inner: R,
        interrupted: bool,
    }

    impl<R: Read> Read for InterruptedOnce<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.inner.read(buffer)
        }
    }

    #[test]
    fn parses_supported_algorithms_case_insensitively() {
        assert!(matches!(Algorithm::parse("SHA256"), Ok(Algorithm::Sha256)));
        assert!(matches!(Algorithm::parse("sha-512"), Ok(Algorithm::Sha512)));
        assert!(Algorithm::parse("md5").is_err());
    }

    #[test]
    fn hex_round_trip_and_invalid_input() {
        let bytes = [0x00, 0x12, 0xab, 0xff];
        let encoded = encode_hex(&bytes);
        assert_eq!(encoded, "0012abff");
        assert_eq!(decode_hex(&encoded).unwrap(), bytes);
        assert_eq!(
            decode_hex("0").unwrap_err(),
            "checksum must contain an even number of hexadecimal characters"
        );
        assert!(decode_hex("xz").is_err());
    }

    #[test]
    fn sha256_known_vector() {
        let digest = Algorithm::Sha256.digest_reader(&b"abc"[..]).unwrap();
        assert_eq!(
            encode_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha512_known_vector() {
        let digest = Algorithm::Sha512.digest_reader(&b"abc"[..]).unwrap();
        assert_eq!(
            encode_hex(&digest),
            concat!(
                "ddaf35a193617abacc417349ae204131",
                "12e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd",
                "454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn retries_interrupted_reads() {
        let reader = InterruptedOnce {
            inner: &b"abc"[..],
            interrupted: false,
        };
        let digest = Algorithm::Sha256.digest_reader(reader).unwrap();
        assert_eq!(
            encode_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
