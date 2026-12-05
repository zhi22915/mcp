// Copyright 2024 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use super::S3Client;
use super::copy_source::copy_source_header;
use super::head_object::HeadObjectResult;
use super::upload_options::parse_amz_date;

/// Options for server-side object copy.
#[derive(Debug, Clone, Default)]
pub struct CopyObjectOptions {
    pub content_type: Option<String>,
    pub storage_class: Option<String>,
    pub cache_control: Option<String>,
    /// Copy this specific version of the source object (the latest one when
    /// unset), e.g. to roll back to an earlier version.
    pub source_version_id: Option<String>,
    /// User metadata to store on the copy instead of the source's.
    pub metadata: Option<std::collections::HashMap<String, String>>,
    pub content_disposition: Option<String>,
    pub content_encoding: Option<String>,
    pub content_language: Option<String>,
    /// Copy only when the source object's ETag matches; the copy answers
    /// PreconditionFailed otherwise.
    pub copy_source_if_match: Option<String>,
    /// Copy only when the source object's ETag differs.
    pub copy_source_if_none_match: Option<String>,
    /// Copy only when the source object was modified after this moment
    /// (ISO 8601); the copy answers PreconditionFailed otherwise.
    pub copy_source_if_modified_since: Option<String>,
    /// Copy only when the source object was not modified after this moment.
    pub copy_source_if_unmodified_since: Option<String>,
    /// Server-side encryption of the copy (`AES256`, `aws:kms`,
    /// `aws:kms:dsse`).
    pub server_side_encryption: Option<String>,
    /// KMS key to encrypt the copy with; needs `server_side_encryption` of
    /// `aws:kms` or `aws:kms:dsse`.
    pub kms_key_id: Option<String>,
    /// URL-encoded tag set to store on the copy, e.g. `tier=critical`.
    pub tagging: Option<String>,
    /// Whether the copy keeps (`COPY`, the S3 default) or replaces
    /// (`REPLACE`) the source tags; `tagging` needs `REPLACE`.
    pub tagging_directive: Option<String>,
}

/// Validate the copy options that S3 would otherwise refuse on the wire,
/// before anything is sent: the encryption and its key, the tag set with
/// its directive, and the source-conditional dates.
pub(super) fn validate_copy_options(options: &CopyObjectOptions) -> Result<()> {
    if let Some(encryption) = &options.server_side_encryption {
        super::upload_options::validate_server_side_encryption(encryption)?;
    }

    if options.kms_key_id.is_some()
        && !matches!(
            options.server_side_encryption.as_deref(),
            Some("aws:kms" | "aws:kms:dsse")
        )
    {
        anyhow::bail!(
            "kms_key_id requires server_side_encryption to be \"aws:kms\" or \"aws:kms:dsse\""
        );
    }

    if let Some(tagging) = &options.tagging {
        super::upload_options::validate_tagging(tagging)?;
    }

    if let Some(directive) = &options.tagging_directive
        && !matches!(directive.as_str(), "COPY" | "REPLACE")
    {
        anyhow::bail!(
            "Invalid tagging_directive '{directive}': the source tags are kept with \
             \"COPY\" or replaced with \"REPLACE\""
        );
    }

    // A tag set only reaches the copy with the REPLACE directive: with COPY
    // S3 stores no tags at all, and backends that enforce the pair answer
    // InvalidRequest.
    if options.tagging.is_some() && options.tagging_directive.as_deref() != Some("REPLACE") {
        anyhow::bail!(
            "tagging requires tagging_directive to be \"REPLACE\": with \"COPY\" the copy \
             carries no tags"
        );
    }

    // The dates take the same two spellings as everywhere else.
    if let Some(date) = &options.copy_source_if_modified_since {
        parse_amz_date(date).context("Invalid copy_source_if_modified_since")?;
    }
    if let Some(date) = &options.copy_source_if_unmodified_since {
        parse_amz_date(date).context("Invalid copy_source_if_unmodified_since")?;
    }

    Ok(())
}

/// Result payload for server-side object copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyObjectResultData {
    pub source_bucket: String,
    pub source_key: String,
    pub destination_bucket: String,
    pub destination_key: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub version_id: Option<String>,
    pub content_type: Option<String>,
    pub storage_class: Option<String>,
    /// How the copy is encrypted at rest, when the storage backend reports
    /// it (AES256, aws:kms, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_side_encryption: Option<String>,
}

/// Metadata values to apply on a REPLACE copy: overrides win, everything
/// else falls back to the source object's current values.
#[derive(Debug, Clone, PartialEq)]
struct EffectiveCopyMetadata {
    content_type: Option<String>,
    cache_control: Option<String>,
    content_encoding: Option<String>,
    content_disposition: Option<String>,
    content_language: Option<String>,
    user_metadata: std::collections::HashMap<String, String>,
}

/// Compute the metadata applied when copying with the REPLACE directive,
/// preserving source headers and user metadata that are not overridden.
fn effective_copy_metadata(
    options: &CopyObjectOptions,
    source: &HeadObjectResult,
) -> EffectiveCopyMetadata {
    EffectiveCopyMetadata {
        content_type: options
            .content_type
            .clone()
            .or_else(|| source.content_type.clone()),
        cache_control: options
            .cache_control
            .clone()
            .or_else(|| source.cache_control.clone()),
        content_encoding: options
            .content_encoding
            .clone()
            .or_else(|| source.content_encoding.clone()),
        content_disposition: options
            .content_disposition
            .clone()
            .or_else(|| source.content_disposition.clone()),
        content_language: options
            .content_language
            .clone()
            .or_else(|| source.content_language.clone()),
        user_metadata: options
            .metadata
            .clone()
            .unwrap_or_else(|| source.user_metadata.clone()),
    }
}

impl S3Client {
    /// Copy an object server-side within or across buckets.
    pub async fn copy_object(
        &self,
        source_bucket: &str,
        source_key: &str,
        destination_bucket: &str,
        destination_key: &str,
        options: CopyObjectOptions,
    ) -> Result<CopyObjectResultData> {
        info!(
            "Copying object: s3://{}/{} -> s3://{}/{}",
            source_bucket, source_key, destination_bucket, destination_key
        );

        let copy_source = copy_source_header(
            source_bucket,
            source_key,
            options.source_version_id.as_deref(),
        );

        validate_copy_options(&options)?;

        let mut request = self
            .client
            .copy_object()
            .bucket(destination_bucket)
            .key(destination_key)
            .copy_source(copy_source);

        // The source conditionals apply whatever the metadata directives do.
        // The dates were validated with the rest of the options, so the `?`
        // only spells out which field failed.
        if let Some(if_match) = &options.copy_source_if_match {
            request = request.copy_source_if_match(if_match);
        }
        if let Some(if_none_match) = &options.copy_source_if_none_match {
            request = request.copy_source_if_none_match(if_none_match);
        }
        if let Some(if_modified_since) = &options.copy_source_if_modified_since {
            request = request.copy_source_if_modified_since(
                parse_amz_date(if_modified_since)
                    .context("Failed to parse copy_source_if_modified_since date")?,
            );
        }
        if let Some(if_unmodified_since) = &options.copy_source_if_unmodified_since {
            request = request.copy_source_if_unmodified_since(
                parse_amz_date(if_unmodified_since)
                    .context("Failed to parse copy_source_if_unmodified_since date")?,
            );
        }

        // The copy's own encryption and tags, applied on the destination.
        if let Some(sse) = &options.server_side_encryption {
            request = request.server_side_encryption(sse.as_str().into());
        }
        if let Some(kms_key_id) = &options.kms_key_id {
            request = request.ssekms_key_id(kms_key_id);
        }
        if let Some(directive) = &options.tagging_directive {
            request = request.tagging_directive(directive.as_str().into());
        }
        if let Some(tagging) = &options.tagging {
            request = request.tagging(tagging);
        }

        // Metadata overrides require the REPLACE directive, which resets all
        // metadata. Storage class, however, is applied independently of the
        // directive and does not affect metadata.
        let mut effective = None;
        if options.content_type.is_some()
            || options.cache_control.is_some()
            || options.metadata.is_some()
            || options.content_disposition.is_some()
            || options.content_encoding.is_some()
            || options.content_language.is_some()
        {
            // Read the source version's current headers so that anything not
            // overridden is preserved instead of being reset by REPLACE.
            let source_meta = self
                .head_object(
                    source_bucket,
                    source_key,
                    options.source_version_id.as_deref(),
                )
                .await
                .context(format!(
                    "Failed to read source metadata from s3://{source_bucket}/{source_key} before applying copy overrides"
                ))?;

            let metadata = effective_copy_metadata(&options, &source_meta);

            request = request.metadata_directive(aws_sdk_s3::types::MetadataDirective::Replace);

            if let Some(ref content_type) = metadata.content_type {
                request = request.content_type(content_type);
            }
            if let Some(ref cache_control) = metadata.cache_control {
                request = request.cache_control(cache_control);
            }
            if let Some(ref content_encoding) = metadata.content_encoding {
                request = request.content_encoding(content_encoding);
            }
            if let Some(ref content_disposition) = metadata.content_disposition {
                request = request.content_disposition(content_disposition);
            }
            if let Some(ref content_language) = metadata.content_language {
                request = request.content_language(content_language);
            }
            for (key, value) in &metadata.user_metadata {
                request = request.metadata(key, value);
            }

            effective = Some(metadata);
        }

        if let Some(storage_class) = &options.storage_class {
            request = request.storage_class(storage_class.as_str().into());
        }

        debug!("Executing S3 copy_object request");
        let response = request.send().await.context(format!(
            "Failed to copy s3://{source_bucket}/{source_key} to s3://{destination_bucket}/{destination_key}"
        ))?;

        let copy_result = response.copy_object_result();
        let result = CopyObjectResultData {
            source_bucket: source_bucket.to_string(),
            source_key: source_key.to_string(),
            destination_bucket: destination_bucket.to_string(),
            destination_key: destination_key.to_string(),
            etag: copy_result.and_then(|r| r.e_tag()).map(|e| e.to_string()),
            last_modified: copy_result.and_then(|r| r.last_modified()).and_then(|dt| {
                dt.fmt(aws_sdk_s3::primitives::DateTimeFormat::DateTime)
                    .ok()
            }),
            version_id: response.version_id().map(|v| v.to_string()),
            // CopyObjectOutput does not echo these back; report what was applied.
            content_type: effective.as_ref().and_then(|m| m.content_type.clone()),
            storage_class: options.storage_class,
            server_side_encryption: response
                .server_side_encryption()
                .map(|sse| sse.as_str().to_string()),
        };

        info!(
            "Object copied successfully: s3://{}/{} -> s3://{}/{}",
            source_bucket, source_key, destination_bucket, destination_key
        );

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_copy_object_options_default() {
        let options = CopyObjectOptions::default();
        assert!(options.content_type.is_none());
        assert!(options.storage_class.is_none());
        assert!(options.cache_control.is_none());
        assert!(options.source_version_id.is_none());
    }

    #[test]
    fn test_effective_copy_metadata_preserves_source() {
        let source = HeadObjectResult {
            bucket: "src".to_string(),
            key: "data.gz".to_string(),
            size: Some(1024),
            last_modified: None,
            etag: None,
            content_type: Some("application/octet-stream".to_string()),
            cache_control: Some("max-age=60".to_string()),
            content_encoding: Some("gzip".to_string()),
            content_disposition: Some("attachment".to_string()),
            content_language: Some("en-US".to_string()),
            storage_class: Some("STANDARD".to_string()),
            server_side_encryption: None,
            version_id: None,
            user_metadata: std::collections::HashMap::from([(
                "owner".to_string(),
                "rustfs".to_string(),
            )]),
            object_lock_mode: None,
            object_lock_retain_until: None,
            object_lock_legal_hold: None,
            restore_in_progress: None,
            restore_expiry: None,
            parts_count: None,
        };

        // Overrides take precedence; unspecified fields fall back to the source.
        let options = CopyObjectOptions {
            content_type: Some("text/plain".to_string()),
            cache_control: None,
            storage_class: Some("REDUCED_REDUNDANCY".to_string()),
            source_version_id: None,
            metadata: None,
            content_disposition: None,
            content_encoding: None,
            content_language: None,
            copy_source_if_match: None,
            copy_source_if_none_match: None,
            ..CopyObjectOptions::default()
        };
        let effective = effective_copy_metadata(&options, &source);

        assert_eq!(effective.content_type, Some("text/plain".to_string()));
        assert_eq!(effective.cache_control, Some("max-age=60".to_string()));
        assert_eq!(effective.content_encoding, Some("gzip".to_string()));
        assert_eq!(
            effective.user_metadata.get("owner"),
            Some(&"rustfs".to_string())
        );

        // No content-type/cache-control overrides keeps source values as-is.
        let options = CopyObjectOptions::default();
        let effective = effective_copy_metadata(&options, &source);

        assert_eq!(
            effective.content_type,
            Some("application/octet-stream".to_string())
        );
        assert_eq!(effective.cache_control, Some("max-age=60".to_string()));
    }

    #[test]
    fn test_validate_copy_options_refuses_unusable_combinations() {
        let kms_without_sse = CopyObjectOptions {
            kms_key_id: Some("key-123".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(validate_copy_options(&kms_without_sse).is_err());

        let aes_with_kms_key = CopyObjectOptions {
            server_side_encryption: Some("AES256".to_string()),
            kms_key_id: Some("key-123".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(validate_copy_options(&aes_with_kms_key).is_err());

        let tagging_without_replace = CopyObjectOptions {
            tagging: Some("tier=critical".to_string()),
            tagging_directive: Some("COPY".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(validate_copy_options(&tagging_without_replace).is_err());

        let unknown_directive = CopyObjectOptions {
            tagging_directive: Some("replace".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(validate_copy_options(&unknown_directive).is_err());

        let valid = CopyObjectOptions {
            server_side_encryption: Some("aws:kms".to_string()),
            kms_key_id: Some("key-123".to_string()),
            tagging: Some("tier=critical".to_string()),
            tagging_directive: Some("REPLACE".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(validate_copy_options(&valid).is_ok());
    }

    /// An unknown encryption, a tag set that is no set of pairs, and a date
    /// that is no date are refused by naming the field.
    #[test]
    fn test_validate_copy_options_names_the_refused_field() {
        fn refusal(options: &CopyObjectOptions) -> String {
            let error = validate_copy_options(options).expect_err("the options are refused");
            format!("{error:#}")
        }

        let bad_encryption = CopyObjectOptions {
            server_side_encryption: Some("aes256".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(
            refusal(&bad_encryption).contains("Invalid server_side_encryption 'aes256'"),
            "{}",
            refusal(&bad_encryption)
        );

        for tagging in ["tier", "=critical", "tier=critical&env", "a=b%2"] {
            let bad_tags = CopyObjectOptions {
                tagging: Some(tagging.to_string()),
                tagging_directive: Some("REPLACE".to_string()),
                ..CopyObjectOptions::default()
            };
            let error = refusal(&bad_tags);
            assert!(
                error.contains(&format!("Invalid tagging '{tagging}'")),
                "{error}"
            );
        }

        let bad_date = CopyObjectOptions {
            copy_source_if_modified_since: Some("yesterday".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(
            refusal(&bad_date).contains("Invalid copy_source_if_modified_since"),
            "{}",
            refusal(&bad_date)
        );
        let bad_date = CopyObjectOptions {
            copy_source_if_unmodified_since: Some("yesterday".to_string()),
            ..CopyObjectOptions::default()
        };
        assert!(refusal(&bad_date).contains("Invalid copy_source_if_unmodified_since"));

        // What the fields accept: the three algorithms, encoded pairs, and
        // the two date spellings.
        for encryption in ["AES256", "aws:kms", "aws:kms:dsse"] {
            let options = CopyObjectOptions {
                server_side_encryption: Some(encryption.to_string()),
                ..CopyObjectOptions::default()
            };
            assert!(validate_copy_options(&options).is_ok(), "{encryption}");
        }
        for tagging in [
            "tier=critical%20data&env=prod&note=",
            // The value may carry a '=' and an encoded one.
            "filter=a=b&where=x%3Dy",
        ] {
            let tagged = CopyObjectOptions {
                tagging: Some(tagging.to_string()),
                tagging_directive: Some("REPLACE".to_string()),
                ..CopyObjectOptions::default()
            };
            assert!(validate_copy_options(&tagged).is_ok(), "{tagging}");
        }
        for date in ["2030-01-05T00:00:00Z", "Sat, 05 Jan 2030 00:00:00 GMT"] {
            let options = CopyObjectOptions {
                copy_source_if_modified_since: Some(date.to_string()),
                ..CopyObjectOptions::default()
            };
            assert!(validate_copy_options(&options).is_ok(), "{date}");
        }
    }

    /// The copy's encryption, tags, and source date conditionals travel as
    /// request headers, the way the wire expects them.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_encrypted_tagged_conditional_copy_travels_as_headers() {
        use crate::s3_client::fake_s3::{Answer, FakeS3};

        let endpoint = FakeS3::start(|_| {
            Answer::ok("<CopyObjectResult><ETag>\"e\"</ETag></CopyObjectResult>")
        });
        let client = S3Client::for_endpoint(endpoint.endpoint());

        client
            .copy_object(
                "src",
                "doc.txt",
                "dst",
                "copy.txt",
                CopyObjectOptions {
                    server_side_encryption: Some("aws:kms".to_string()),
                    kms_key_id: Some("key-123".to_string()),
                    tagging: Some("tier=critical".to_string()),
                    tagging_directive: Some("REPLACE".to_string()),
                    copy_source_if_modified_since: Some("2026-01-01T00:00:00Z".to_string()),
                    copy_source_if_unmodified_since: Some("2030-01-01T00:00:00Z".to_string()),
                    ..CopyObjectOptions::default()
                },
            )
            .await
            .unwrap();

        let request = &endpoint.requests()[0];
        assert_eq!(
            request.header("x-amz-server-side-encryption"),
            Some("aws:kms")
        );
        assert_eq!(
            request.header("x-amz-server-side-encryption-aws-kms-key-id"),
            Some("key-123")
        );
        assert_eq!(request.header("x-amz-tagging"), Some("tier=critical"));
        assert_eq!(request.header("x-amz-tagging-directive"), Some("REPLACE"));
        assert!(
            request
                .header("x-amz-copy-source-if-modified-since")
                .is_some(),
            "the source date conditional travels as a header"
        );
        assert!(
            request
                .header("x-amz-copy-source-if-unmodified-since")
                .is_some()
        );
    }
}
