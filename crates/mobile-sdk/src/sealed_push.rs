// Copyright (c) 2026 Pingolin LLC
//
// This file is part of Pingolin Mobile SDK.
//
// Pingolin Mobile SDK is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Pingolin Mobile SDK is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Pingolin Mobile SDK. If not, see <https://www.gnu.org/licenses/>.

//! A push sealed for one install's X-Wing push key (post-quantum). push-server seals the
//! banner's words and the keys the relays carry to the install's X-Wing key
//! (`providers::sealed`, data key `sealed_xwing`) when the install registered
//! one (`device_kem_public_key`), in place of the HPKE seal to its X25519 key, which a quantum
//! computer could open later from the public key. The install keeps a 32-byte seed in its
//! keychain; these two derive its public key for the registration and open a seal in the
//! notification extension. The seal is pingolin-crypto's X-Wing seal under the context below,
//! with no aad: X-Wing binds the ciphertext to the recipient's key, and the context to this use.

use base64::Engine as _;
use pingolin_crypto::pq::{open_from_xwing, XWingSecretKey};
use zeroize::Zeroizing;

use crate::types::MobileError;

/// The X-Wing seal context of a sealed push (push-server `SEALED_PUSH_XWING_CONTEXT`).
pub const SEALED_PUSH_XWING_CONTEXT: &str = "pingolin.sealed_push.xwing.v1";

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn seed_of(seed_base64: &str) -> Result<XWingSecretKey, MobileError> {
    let bytes = Zeroizing::new(B64.decode(seed_base64.trim()).map_err(|_| MobileError::InvalidKey)?);
    XWingSecretKey::try_from_slice(&bytes).map_err(|_| MobileError::InvalidKey)
}

/// The X-Wing public key (standard base64, 1216 bytes) of an install's push key, from its
/// 32-byte seed (standard base64): the device registration's `device_kem_public_key`.
#[uniffi::export]
pub fn push_kem_public_key(seed_base64: String) -> Result<String, MobileError> {
    let seed_base64 = Zeroizing::new(seed_base64);
    let secret = seed_of(&seed_base64)?;
    Ok(B64.encode(secret.public_key().as_bytes()))
}

/// A push sealed to this install's X-Wing push key (`sealed_xwing`, standard base64), opened
/// with its seed: the sealed JSON object's text. `DecryptionFailed` when it does not open (a seal
/// for another install, or a damaged one).
#[uniffi::export]
pub fn open_sealed_push(seed_base64: String, sealed_base64: String) -> Result<String, MobileError> {
    let seed_base64 = Zeroizing::new(seed_base64);
    let secret = seed_of(&seed_base64)?;
    let sealed = B64.decode(sealed_base64.trim()).map_err(|_| MobileError::DecryptionFailed)?;
    let plain = open_from_xwing(&secret, &sealed, SEALED_PUSH_XWING_CONTEXT, b"")
        .map_err(|_| MobileError::DecryptionFailed)?;
    String::from_utf8(plain.to_vec()).map_err(|_| MobileError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// The vector push-server and the iOS app pin too: seed 32 x 0x44, payload
    /// {"title":"Sam arrived","body":"Home"}, sealed by pingolin-crypto with randomness 64 x 0x55
    /// and nonce 24 x 0x66.
    const SEALED_B64: &str = "AXZtY/Y2YZ0n0zhKrz4Sn8B02SOaV6Endu0ZGiSbzi3W4AeBp0Mr8+Q0xsMwo99tFvtKrGPyjxEYnUehMEbbF5cK0QLQnSu3V0VipeunoD9arB+RvXFbIFsihOXg83at9ZwNvx1b2E2b8vlMTXWY5Vyi+5kMFQy7nEEupsCTBmoQQV+ywDbr6/18qlBA2Yonc0RJv11RfG7FUmKEDosfLhdD4AIiji1BHpsf/FA+fUoJLRrhrRjO6Hw9K/XBET2XLtgfWT4oH/BU0rUSeYVak102WOIYQGYFQfQEFPqVR6WG8Mq3Shdxzf+FRyjzRZYKBEHqobBmLXi+F3D3HRD9tjdkUHAWe5wG6b8XzzldSfwgirq9lTrGQEc50VLee9VWntbm7vWOzFK3aNuCUaBGVxXkXwyI2TRDCFFLMx19ISR17xgNiSHeWJGArU5QorF/j5zpIJ0KmcNtQVQZGmfmQ3TrRk+qsifrqFYjgJU9UCiFqq9OuGTEcgNIoHcUyejYAH2hhrVx/4h6v+H0X63bITp9O991uyzPKmNmtA4NSedPcAvWpEcLGS90m24Coa3FHg6wlRki6vFimfQm/S2cKjYo9OA0349FZN5uwnj202m5VW/2xTu2wgNvQalOedZuc4T4YRp8POLjd2fSxZVMAR2Jh6Y/VO3OockciUYWfhy+dmDzBLiZRvRN78MS/IrJntnhoQEvx6DMwPzkhjI0n6AK2adFyeAkvOHHfDrzsoP8Norl4tjD3Qvq+uu91jtUrkVEf/e0Tke7TDitbWRH3JWWTFc9nd5Hd0IKHxgPcG7ITEfydc9tu+cXQqJ2cPHL01n6g+kjeeROcozP6AEYYrXuPUeSx6Af/DxXVlUoQz4bsL8grOLE1SFF5DeU7WNbYoINi1OJdDD6Uoiow01WrMg3TK7NkbA5w5NvMGyjmkhO2430ijaYN4IMO2tbjwzACFMMSnLWKK7ABUBiYW2pUPpQNjQAOuDNFZxA1tRmnTJWigpm8/i7FZSL4YzxMqRCcO1Sn2r4L15Dx6SD4GhpW1HlpsgRz95qaejjHEGzYfe/d4M4tFmhf7sZINFGfjf4cbTQMYGOeSZNctsvB1K1Ift0U8SK+T1TAh0DG+IFtwzWO+Qx6IqM9FHGkblfLr6Sf/sMbiqY0s6/cyfPT2P4zRBYXfWswJhJlHM5pBFJ7L3n62Vh+FYMacObIMALA8/dW1I6jFUsGozielojbwj+ef5wQOIKrXvNz0hK8rGGVzpBMJmL4Likm58kFOvzAt/CuSWew6tFIUWx1NQfJKtFPWw01zg4YgVMT+R2L0cyY7W5BuCquCHEg3jZ3RrcFVpQgApV7gbKw6qxjvzYs+Qt+3LzDD9hsBvXFSCaI3miOGkJ9l4Dnb8SP9zNzNXiUPnJUGZAgxSI04XHlEfAlguS3I3Dq33bltT06+XrG/rqx3JsOKtmS9hvd9fma92a4HkpE6lP2LM6EmACfktGwfSITGdmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY0Khfy+FzUCR2lVeMq9N28Y/m5uykO5M57NO0+BOYxBnfFw5Z7hoJNDUbuiLxxV52OPU6Ihg==";

    fn seed() -> String {
        B64.encode([0x44u8; 32])
    }

    #[test]
    fn the_public_key_from_the_seed() {
        let public = B64.decode(push_kem_public_key(seed()).unwrap()).unwrap();
        assert_eq!(public.len(), 1216);
        assert_eq!(
            hex::encode(Sha256::digest(&public)),
            "0d952cc4e7f6d0c663756af1e9bd03f3df4112f62909eb8e8ea575703a130809"
        );
    }

    #[test]
    fn the_vector_opens_to_its_words() {
        let sealed = B64.decode(SEALED_B64).unwrap();
        assert_eq!(sealed.len(), 1198);
        assert_eq!(
            hex::encode(Sha256::digest(&sealed)),
            "082ab1798a32eb238128a9185f441a2d310dc64230f93911cfbc529b11f4b0b1"
        );
        assert_eq!(open_sealed_push(seed(), SEALED_B64.into()).unwrap(), r#"{"title":"Sam arrived","body":"Home"}"#);
    }

    #[test]
    fn another_installs_seed_or_a_damaged_seal_opens_nothing() {
        let other = B64.encode([0x45u8; 32]);
        assert!(matches!(open_sealed_push(other, SEALED_B64.into()), Err(MobileError::DecryptionFailed)));
        let mut damaged = B64.decode(SEALED_B64).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(matches!(open_sealed_push(seed(), B64.encode(&damaged)), Err(MobileError::DecryptionFailed)));
        assert!(matches!(open_sealed_push(seed(), "not base64!".into()), Err(MobileError::DecryptionFailed)));
        assert!(matches!(push_kem_public_key(B64.encode([1u8; 31])), Err(MobileError::InvalidKey)));
    }
}
