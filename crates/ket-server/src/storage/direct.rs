//! Direct transfers use short-lived signed URLs. PUTs only address staging objects.
//! A bounded verification pass precedes an ETag-conditional S3-side copy.

use super::{
    format_amz_timestamps, percent_encode_query, unix_now, ObjectStore, S3ObjectStore, StorageError,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::io::Read;

type Result<T> = std::result::Result<T, StorageError>;

impl S3ObjectStore {
    #[must_use]
    pub const fn with_presigning(mut self, enabled: bool) -> Self {
        self.direct = enabled;
        self
    }

    pub(crate) const fn presigning(&self) -> bool {
        self.direct
    }

    fn stage_key(&self, ns: &str, key: &str, checksum: &str, len: u64) -> Result<String> {
        let target = self.full_key(ns, key)?;
        let id = hex::encode(Sha256::digest(format!("{target}:{checksum}:{len}")));
        Ok(format!("ket-staging/{id}"))
    }

    pub(crate) fn download_url(&self, ns: &str, key: &str) -> Result<Option<String>> {
        match self.object_size(ns, key)? {
            Some(0..=262_143) => return Ok(None),
            Some(262_144..=33_554_432) => {}
            _ => return Err(StorageError::NotFound("large chunk unavailable".into())),
        }
        self.sign_url(unix_now(), "GET", &self.full_key(ns, key)?, None)
            .map(Some)
    }

    pub(crate) fn upload_url(
        &self,
        ns: &str,
        key: &str,
        checksum: &str,
        len: u64,
    ) -> Result<String> {
        self.sign_url(
            unix_now(),
            "PUT",
            &self.stage_key(ns, key, checksum, len)?,
            Some((checksum, len)),
        )
    }

    fn sign_url(
        &self,
        at: u64,
        method: &str,
        key: &str,
        upload: Option<(&str, u64)>,
    ) -> Result<String> {
        let (url, uri, host) = self.build_url_and_uri(key)?;
        let (date, time) = format_amz_timestamps(at);
        let scope = format!("{date}/{}/s3/aws4_request", self.config.region);
        let (headers, names) = if let Some((checksum, len)) = upload {
            (
                format!("content-length:{len}\nhost:{host}\nx-amz-checksum-sha256:{checksum}\n"),
                "content-length;host;x-amz-checksum-sha256",
            )
        } else {
            (format!("host:{host}\n"), "host")
        };
        let mut params = BTreeMap::from([
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
            (
                "X-Amz-Credential",
                format!("{}/{scope}", self.config.access_key_id),
            ),
            ("X-Amz-Date", time.clone()),
            ("X-Amz-Expires", "120".to_owned()),
            ("X-Amz-SignedHeaders", names.to_owned()),
        ]);
        if let Some(token) = &self.config.session_token {
            params.insert("X-Amz-Security-Token", token.clone());
        }
        let query = params
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode_query(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let canonical = format!("{method}\n{uri}\n{query}\n{headers}\n{names}\nUNSIGNED-PAYLOAD");
        let string = format!(
            "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical))
        );
        let signature = self.signature(&date, &string)?;
        Ok(format!("{url}?{query}&X-Amz-Signature={signature}"))
    }

    pub(crate) fn finish_upload(
        &self,
        ns: &str,
        hash: &str,
        checksum: &str,
        len: u64,
        missing: bool,
    ) -> Result<bool> {
        let key = format!("chunk-{hash}.bin");
        let stage = self.stage_key(ns, &key, checksum, len)?;
        let (url, uri, host) = self.build_url_and_uri(&stage)?;
        let mut req = self.agent.get(&url);
        for (k, v) in self.sign_sigv4_headers("GET", &uri, "", &host, &[], unix_now())? {
            req = req.header(k, v);
        }
        let error = || StorageError::Remote("S3 staged chunk verification failed".into());
        let mut resp = req.call().map_err(|_| error())?;
        if resp.status().as_u16() != 200 {
            return Err(error());
        }
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(error)?
            .to_owned();
        let mut reader = resp.body_mut().as_reader().take(len + 1);
        let mut short = Sha256::new();
        let mut long = Sha512::new();
        let mut total = 0;
        let mut buffer = [0; 16384];
        loop {
            let n = reader.read(&mut buffer).map_err(|_| error())?;
            if n == 0 {
                break;
            }
            short.update(&buffer[..n]);
            long.update(&buffer[..n]);
            total += n as u64;
        }
        if total != len
            || STANDARD.encode(short.finalize()) != checksum
            || hex::encode(long.finalize()) != hash
        {
            return Err(error());
        }
        if missing {
            let (dest, path, authority) = self.build_url_and_uri(&self.full_key(ns, &key)?)?;
            let source = format!("/{}/{stage}", self.config.bucket);
            let headers = self.sign_sigv4_headers_with_extra(
                "PUT",
                &path,
                "",
                &authority,
                &[],
                unix_now(),
                &[
                    ("x-amz-copy-source", &source),
                    ("x-amz-copy-source-if-match", &etag),
                ],
            )?;
            let mut copy = self.agent.put(dest);
            for (k, v) in headers {
                copy = copy.header(k, v);
            }
            let mut response = copy.send(&[] as &[u8]).map_err(|_| error())?;
            if response.status().as_u16() != 200
                || !response
                    .body_mut()
                    .read_to_string()
                    .map_err(|_| error())?
                    .contains("<CopyObjectResult")
            {
                return Err(error());
            }
        }
        let mut delete = self.agent.delete(url);
        for (k, v) in self.sign_sigv4_headers("DELETE", &uri, "", &host, &[], unix_now())? {
            delete = delete.header(k, v);
        }
        let _ = delete.call();
        Ok(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::S3Config;

    /// Expected signatures generated independently with botocore `S3SigV4QueryAuth`.
    #[test]
    fn query_signing_binds_checksum_length_and_temporary_credentials() {
        let store = S3ObjectStore::new(S3Config {
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            bucket: "ket-test".into(),
            prefix: String::new(),
            access_key_id: "test".into(),
            secret_access_key: "test-secret".into(),
            session_token: Some("session+/=".into()),
            path_style: true,
        });
        for (method, upload, signature) in [
            (
                "GET",
                None,
                "3d632061151b594cffbd9b5945f05471fde750bc3231c13e418c73846ca89113",
            ),
            (
                "PUT",
                Some(("AQID", 300_000)),
                "64b0cc2d31fd2c89c34f0f34c8ae2b56267e376e5fe6a51fba89643a543a9dd9",
            ),
        ] {
            let url = store
                .sign_url(1_700_000_000, method, "test/key", upload)
                .unwrap();
            assert!(url.ends_with(signature));
        }
    }
}
