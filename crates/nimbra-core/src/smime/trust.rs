//! The certificate authorities a signature is trusted through: the system's own where an
//! app can read them, as the user's other mail apps see them. Gathered once a run.
//!
//! - Linux: OpenSSL's default places, the distribution's bundle (`/etc/ssl/certs`). Most
//!   distributions build it from Mozilla's list of authorities trusted for websites
//!   (TLS server roots).
//! - macOS: the system's roots and those an administrator or the user added, less any
//!   the user set to never trust.
//! - Windows: the user's trusted roots.
//! - iOS and Android: Mozilla's TLS server roots, compiled in (`webpki-root-certs`, the
//!   ones the TLS connections trust too), as Linux effectively uses: neither system lets
//!   an app read its trust store for this, and without any every intact signature would
//!   be `Untrusted`. An authority Mozilla trusts only for mail is not among them, and its
//!   signatures are `Untrusted`.
//!
//! Whichever roots, `PKCS7_verify` (`cms::verify`) still holds the signer's certificate
//! to the S/MIME signing purpose (its key usage and extended key usage), so a root
//! trusted for websites does not make a certificate only for websites sign mail.

use std::sync::OnceLock;

use openssl::x509::store::{X509Store, X509StoreBuilder};

/// The system's authorities, or `None` when there are none to be had.
pub(super) fn store() -> Option<&'static X509Store> {
    static STORE: OnceLock<Option<X509Store>> = OnceLock::new();
    STORE.get_or_init(|| build().ok().flatten()).as_ref()
}

fn build() -> anyhow::Result<Option<X509Store>> {
    let mut builder = X509StoreBuilder::new()?;
    // Tests trust their own authority alone, never the machine's.
    #[cfg(test)]
    let added = builder
        .add_cert(super::tests::authority().cert.clone())
        .is_ok();
    #[cfg(not(test))]
    let added = add_system_roots(&mut builder)?;
    Ok(added.then(|| builder.build()))
}

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    builder.set_default_paths()?;
    Ok(true)
}

#[cfg(target_os = "macos")]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
    let mut added = false;
    for domain in [Domain::System, Domain::Admin, Domain::User] {
        let settings = TrustSettings::new(domain);
        let Ok(certs) = settings.iter() else {
            continue;
        };
        for cert in certs {
            let denied = domain != Domain::System
                && matches!(
                    settings.tls_trust_settings_for_certificate(&cert),
                    Ok(Some(TrustSettingsForCertificate::Deny))
                );
            if denied {
                continue;
            }
            if let Ok(cert) = openssl::x509::X509::from_der(&cert.to_der()) {
                // The same root may be in more than one domain: OpenSSL refuses the second.
                added |= builder.add_cert(cert).is_ok();
            }
        }
    }
    Ok(added)
}

#[cfg(target_os = "windows")]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    let mut added = false;
    for cert in schannel::cert_store::CertStore::open_current_user("ROOT")?.certs() {
        if let Ok(cert) = openssl::x509::X509::from_der(cert.to_der()) {
            added |= builder.add_cert(cert).is_ok();
        }
    }
    Ok(added)
}

#[cfg(any(target_os = "ios", target_os = "android"))]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    Ok(add_mozilla_roots(builder))
}

/// Adds Mozilla's roots (`webpki-root-certs`) to `builder`. Whether any was added.
#[cfg(any(target_os = "ios", target_os = "android", test))]
fn add_mozilla_roots(builder: &mut X509StoreBuilder) -> bool {
    let mut added = false;
    for root in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = openssl::x509::X509::from_der(root.as_ref()) {
            added |= builder.add_cert(cert).is_ok();
        }
    }
    added
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "windows",
    target_os = "ios",
    target_os = "android"
)))]
#[cfg_attr(test, allow(dead_code))]
fn add_system_roots(_builder: &mut X509StoreBuilder) -> anyhow::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use openssl::stack::Stack;
    use openssl::x509::store::X509StoreBuilder;
    use openssl::x509::{X509, X509Ref, X509StoreContext};

    fn verifies(store: &openssl::x509::store::X509Store, cert: &X509Ref) -> bool {
        let mut context = X509StoreContext::new().unwrap();
        let chain = Stack::new().unwrap();
        context
            .init(store, cert, &chain, |context| context.verify_cert())
            .unwrap()
    }

    #[test]
    fn mobile_trusts_mozillas_roots_and_not_an_authority_outside_them() {
        let mut builder = X509StoreBuilder::new().unwrap();
        assert!(super::add_mozilla_roots(&mut builder));
        let store = builder.build();
        // Every root is there (each one is its own chain), well over a hundred of them.
        let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
        assert!(roots.len() > 100);
        let parsed: Vec<X509> = roots
            .iter()
            .filter_map(|root| X509::from_der(root.as_ref()).ok())
            .collect();
        assert!(parsed.len() > 100);
        assert!(
            parsed.iter().filter(|root| verifies(&store, root)).count() > 100,
            "Mozilla's roots verify against the store"
        );
        // The tests' own authority (and what it issued) is not one of them.
        let ours = &super::super::tests::authority().cert;
        assert!(!verifies(&store, ours));
    }
}
