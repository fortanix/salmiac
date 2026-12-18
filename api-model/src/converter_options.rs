/* Copyright (c) Fortanix, Inc.
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Describes the information required to access CCM
#[derive(Clone, Eq, PartialEq, Debug)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(remote = "Self"))]
pub struct CcmConfiguration {
    pub ccm_url: String,
}

impl Default for CcmConfiguration {
    fn default() -> Self {
        CcmConfiguration {
            ccm_url: "https://api.armor.fortanix.com:443".to_string(),
        }
    }
}

#[cfg(feature = "serde")]
fn validate_and_fix_ccm_url(ccm_url: &str) -> Result<String, String> {
    let prefixed_url = if ccm_url.contains("://") {
        ccm_url.to_string()
    } else {
        format!("https://{}", ccm_url)
    };

    let url = url::Url::parse(&prefixed_url)
        .map_err(|e| format!("ccm_url is not a valid URL : {:?}", e))?;

    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.password().is_some()
        || !url.username().is_empty()
    {
        return Err("ccm_url must a https url with only a host and optional port".into());
    }
    Ok(prefixed_url)
}
#[cfg(feature = "serde")]
impl<'de> Deserialize<'de> for CcmConfiguration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut config = Self::deserialize(deserializer)?;
        config.ccm_url =
            validate_and_fix_ccm_url(&config.ccm_url).map_err(serde::de::Error::custom)?;
        Ok(config)
    }
}

#[cfg(feature = "serde")]
impl Serialize for CcmConfiguration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        CcmConfiguration::serialize(self, serializer)
    }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_ccm_configuration() -> () {
        // Test 1 - Test valid inputs
        let valid_test_cases = [
            ("ccm.fortanix.com:443", "https://ccm.fortanix.com:443"),
            ("https://fortanix.com", "https://fortanix.com"),
            (
                "https://armor.fortanix.com:443/",
                "https://armor.fortanix.com:443/",
            ),
            ("127.0.0.1:8080", "https://127.0.0.1:8080"),
            ("[::1]", "https://[::1]"),
        ];

        for (valid_input, valid_expected) in valid_test_cases {
            let json_input = format!(r#"{{"ccm_url":"{}"}}"#, valid_input);
            let config: CcmConfiguration = serde_json::from_str(json_input.as_str()).unwrap();
            assert_eq!(config.ccm_url, valid_expected);
        }

        // Test 2 - Test invalid CCM configuration set
        let invalid_test_cases = [
            ("", "ccm_url is not a valid URL : EmptyHost"),
            ("https://", "ccm_url is not a valid URL : EmptyHost"),
            (
                "ftp://fortanix.com/",
                "ccm_url must a https url with only a host and optional port",
            ),
            (
                "https://fortanix.com/nonRootpath",
                "ccm_url must a https url with only a host and optional port",
            ),
            (
                "ccm.fortanix.com:abc",
                "ccm_url is not a valid URL : InvalidPort",
            ),
            (
                "https://fortanix.com?query=",
                "ccm_url must a https url with only a host and optional port",
            ),
        ];
        for (invalid_input, expected_err) in invalid_test_cases {
            let json_input = format!(r#"{{"ccm_url":"{}"}}"#, invalid_input);
            let res = serde_json::from_str::<CcmConfiguration>(json_input.as_str())
                .unwrap_err()
                .to_string();
            assert_eq!(res, expected_err.to_string());
        }
    }
}
