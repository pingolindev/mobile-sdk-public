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

//! The operating system's CSPRNG for the crates on
//! rand_core 0.10 (x25519-dalek 3, ed25519-dalek 3,
//! sid-voprf). Every byte comes from rand 0.8's `OsRng`;
//! only the trait it is offered through differs.

use rand::RngCore;
use zeroize::Zeroizing;

/// A fresh X25519 static secret: 32 bytes from the OS, exactly what
/// `StaticSecret::random_from_rng` stores. The buffer is wiped on drop and the
/// secret wipes its own copy.
pub(crate) fn random_static_secret() -> x25519_dalek::StaticSecret {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *bytes);
    x25519_dalek::StaticSecret::from(*bytes)
}

/// A fresh Ed25519 signing key: a 32-byte seed from the OS, exactly what
/// `SigningKey::generate` draws. The buffer is wiped on drop and the key
/// wipes its own copy. Only tests mint signing keys here.
#[cfg(test)]
pub(crate) fn random_signing_key() -> ed25519_dalek::SigningKey {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *seed);
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

/// rand 0.8's `OsRng` offered through rand_core 0.10's traits, for the VOPRF
/// crate's blinding and proofs.
pub(crate) struct OsRng010;

impl rand_core_010::TryRng for OsRng010 {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand::rngs::OsRng.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand::rngs::OsRng.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rand::rngs::OsRng.fill_bytes(dst);
        Ok(())
    }
}

impl rand_core_010::TryCryptoRng for OsRng010 {}
