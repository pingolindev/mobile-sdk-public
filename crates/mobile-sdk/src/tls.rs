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

//! TLS for the SDK's own downloads (geocoding files).
//!
//! The location upload channel is tonic's, which builds its own TLS config:
//! it takes the same provider through the `tls-aws-lc` feature (Cargo.toml),
//! and location.rs tests what its ClientHello offers.
//!
//! rustls on aws-lc-rs, the provider whose key exchange includes the
//! post-quantum hybrid group X25519MLKEM768; the `prefer-post-quantum`
//! feature puts it first, so every ClientHello carries its key share. With a
//! provider that has only classical groups, such as `ring`, a recording of
//! these connections (which areas a user downloads) could be decrypted once
//! X25519 falls. A server without the hybrid answers the X25519 share.
//!
//! The config is handed to reqwest instead of installed as the process
//! default: an app embeds the SDK, and a library should not change TLS for
//! everything else in the process. The trusted roots are those of the
//! webpki-roots store.

use std::sync::Arc;

/// A reqwest builder with this module's TLS. Every client the SDK builds starts here.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(client_config())
}

fn client_config() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first group is the one a ClientHello carries a key share for: if
    /// it stops being the hybrid, downloads go back to classical X25519.
    #[test]
    fn downloads_lead_with_the_post_quantum_hybrid() {
        let config = client_config();
        assert_eq!(config.crypto_provider().kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert!(http_client_builder().build().is_ok());
    }
}
