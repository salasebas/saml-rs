//! Raw DEFLATE (RFC 1951) used by the SAML HTTP-Redirect binding.

use std::io::{Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use zlib_rs::DeflateConfig;

use crate::error::{ResourceLimit, SamlError};

pub(crate) const MAX_DEFLATE_RAW_DECODE_BYTES: usize = 1024 * 1024;

pub(crate) fn deflate_raw_encode(input: &[u8]) -> Result<Vec<u8>, SamlError> {
    const SMALL_MESSAGE_BYTES: usize = 2048;
    if input.len() <= SMALL_MESSAGE_BYTES {
        let config = DeflateConfig {
            window_bits: -12,
            mem_level: 5,
            ..DeflateConfig::default()
        };
        let mut output = vec![0; zlib_rs::compress_bound(input.len())];
        let (compressed, status) = zlib_rs::compress_slice(&mut output, input, config);
        if !status.is_ok() {
            return Err(deflate_error(std::io::Error::other(format!(
                "raw DEFLATE failed with {status:?}"
            ))));
        }
        let len = compressed.len();
        output.truncate(len);
        return Ok(output);
    }

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input).map_err(deflate_error)?;
    encoder.finish().map_err(deflate_error)
}

pub(crate) fn deflate_raw_decode(
    input: &[u8],
    max_output_len: usize,
) -> Result<Vec<u8>, SamlError> {
    // Keep flate2's 32 KiB read boundaries so later corruption cannot mask an output limit.
    let decoder = DeflateDecoder::new_with_buf(input, vec![0; input.len().min(32 * 1024)]);
    let mut out = Vec::with_capacity(input.len().min(max_output_len));
    let read_limit = max_output_len.saturating_add(1);
    let mut limited = decoder.take(read_limit as u64);
    limited.read_to_end(&mut out).map_err(deflate_error)?;

    if out.len() > max_output_len {
        return Err(SamlError::LimitExceeded {
            limit: ResourceLimit::InflatedBytes,
            maximum: max_output_len,
        });
    }

    Ok(out)
}

fn deflate_error(source: std::io::Error) -> SamlError {
    SamlError::Deflate {
        source: Box::new(source),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_OUTPUT_LEN: usize = 64;

    #[test]
    fn output_of_exactly_the_limit_is_inflated() -> Result<(), Box<dyn std::error::Error>> {
        let original = [b'A'; MAX_OUTPUT_LEN];
        let compressed = deflate_raw_encode(&original)?;

        assert_eq!(deflate_raw_decode(&compressed, MAX_OUTPUT_LEN)?, original);
        Ok(())
    }

    #[test]
    fn output_one_byte_over_the_limit_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let compressed = deflate_raw_encode(&[b'A'; MAX_OUTPUT_LEN + 1])?;

        match deflate_raw_decode(&compressed, MAX_OUTPUT_LEN) {
            Err(SamlError::LimitExceeded {
                limit: ResourceLimit::InflatedBytes,
                maximum: MAX_OUTPUT_LEN,
            }) => Ok(()),
            other => Err(format!("expected an InflatedBytes limit, got {other:?}").into()),
        }
    }
}
