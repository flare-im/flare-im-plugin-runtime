//! Issues short-lived plugin listener certificates from the pool CA.

use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};
use time::{Duration, OffsetDateTime};

use crate::domain::ports::{PluginTlsIdentity, PluginTlsIssuer};
use crate::error::{Result, RunnerError};

pub struct PoolTlsIssuer(Issuer<'static, KeyPair>);

impl PoolTlsIssuer {
    pub fn new(certificate: &str, private_key: &str) -> Result<Self> {
        let key = KeyPair::from_pem(private_key)
            .map_err(|_| RunnerError::Files("invalid plugin TLS CA private key".into()))?;
        let issuer = Issuer::from_ca_cert_pem(certificate, key)
            .map_err(|_| RunnerError::Files("invalid plugin TLS CA certificate".into()))?;
        Ok(Self(issuer))
    }
}

impl PluginTlsIssuer for PoolTlsIssuer {
    fn issue(&self, host: &str) -> Result<PluginTlsIdentity> {
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(issue_failed)?;
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(7);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let key = KeyPair::generate().map_err(issue_failed)?;
        let cert = params.signed_by(&key, &self.0).map_err(issue_failed)?;
        Ok(PluginTlsIdentity {
            certificate: cert.pem().into_bytes(),
            private_key: key.serialize_pem().into_bytes(),
            renew_after_unix: (now + Duration::days(6)).unix_timestamp(),
        })
    }
}

fn issue_failed(_: rcgen::Error) -> RunnerError {
    RunnerError::Files("could not issue plugin TLS certificate".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instances_receive_distinct_keys() {
        let mut params = CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let issuer = PoolTlsIssuer::new(&cert.pem(), &key.serialize_pem()).unwrap();
        let first = issuer.issue("127.0.0.1").unwrap();
        let second = issuer.issue("127.0.0.1").unwrap();
        assert_ne!(first.certificate, second.certificate);
        assert_ne!(first.private_key, second.private_key);
        assert!(first.renew_after_unix > OffsetDateTime::now_utc().unix_timestamp());
    }
}
