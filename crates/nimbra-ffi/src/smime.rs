//! `Engine`: S/MIME, as the Mac does it (`nimbra_core::smime`): the account's certificate
//! and private key, imported from a PKCS#12 file (`.p12`, `.pfx`), and the certificates
//! people sent in trusted signatures, which mail to them is encrypted to.
//!
//! The certificate and key are kept in the app's Keychain (`SecretStore`, service `nimbra`,
//! item `smime-{account}`, PEM, a few KB), never in a file; the file's password is never
//! kept, and the key never leaves the engine. A signature is trusted through Mozilla's
//! certificate authorities on iOS and Android, the system's on the desktop. Nothing here
//! goes to the network.

use nimbra_core::smime;

use crate::engine::Engine;
use crate::error::Result;
use crate::security::SecurityCertificate;

#[uniffi::export]
impl Engine {
    /// The account's S/MIME certificate, if it has one on this device. Keychain (the first
    /// time a run).
    pub fn smime_certificate(&self, account_id: String) -> Result<Option<SecurityCertificate>> {
        self.known_account(&account_id)?;
        Ok(smime::certificate(&account_id)?
            .as_ref()
            .map(SecurityCertificate::from))
    }

    /// Imports a PKCS#12 file as the account's certificate, in place of any it had, once it
    /// is checked: `password` opens it, it holds the certificate's private key, and the
    /// certificate is for mail, for the account's address or one of its aliases, and not
    /// expired (`KeyImport` says which it is not). The file and its password are never
    /// kept. Keychain and disk.
    pub fn import_smime_certificate(
        &self,
        account_id: String,
        p12: Vec<u8>,
        password: String,
    ) -> Result<SecurityCertificate> {
        let account = self.known_account(&account_id)?;
        let certificate = smime::import(&account.id, &account.addresses(), &p12, &password)?;
        Ok((&certificate).into())
    }

    /// Forgets the account's certificate and key on this device, with its S/MIME defaults
    /// and its choice between S/MIME and OpenPGP. Keychain and disk.
    pub fn remove_smime_certificate(&self, account_id: String) -> Result<()> {
        self.known_account(&account_id)?;
        smime::remove(&account_id);
        self.forget_defaults(&account_id, nimbra_core::protection::Scheme::Smime)
    }

    /// Which of `addresses` (the recipients, as typed or bare) mail cannot be encrypted to
    /// with S/MIME yet: no trusted signature from them brought a certificate that is still
    /// valid. Disk.
    pub fn missing_smime_certificates(&self, addresses: Vec<String>) -> Vec<String> {
        smime::missing_certificates(&addresses)
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::tests::engine_over;
    use crate::error::NimbraError;

    #[test]
    fn an_unknown_account_has_no_certificate_to_ask_the_keychain_for() {
        let engine = engine_over(nimbra_core::settings::Settings::default());
        assert!(matches!(
            engine.smime_certificate("nobody".into()),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(matches!(
            engine.import_smime_certificate("nobody".into(), Vec::new(), String::new()),
            Err(NimbraError::Invalid { .. })
        ));
    }

    #[test]
    fn a_file_that_is_not_pkcs12_is_refused_as_a_wrong_password_and_nothing_is_kept() {
        crate::engine::tests::engine();
        let id = format!("smime-{}", nimbra_core::mail::random_hex(6).unwrap());
        let mut settings = nimbra_core::settings::Settings::default();
        settings
            .accounts
            .push(crate::engine::tests::imap_account(&id, "ana@smime.example"));
        let engine = engine_over(settings);
        assert!(matches!(
            engine.import_smime_certificate(id.clone(), b"not a p12".to_vec(), "pw".into()),
            Err(NimbraError::KeyImport {
                problem: crate::security::KeyImportProblem::WrongPassphrase
            })
        ));
        assert_eq!(engine.smime_certificate(id.clone()).unwrap(), None);
        let security = engine.account_security(id.clone()).unwrap();
        assert!(!security.has_smime_certificate);
        assert_eq!(security.scheme, None);
        // With neither standard there is nothing to choose, and nothing is changed.
        let before = engine.settings.lock().unwrap().clone();
        assert!(matches!(
            engine.choose_security_scheme(id, crate::security::SecurityScheme::OpenPgp),
            Err(NimbraError::Invalid { .. })
        ));
        assert_eq!(*engine.settings.lock().unwrap(), before);
    }
}
