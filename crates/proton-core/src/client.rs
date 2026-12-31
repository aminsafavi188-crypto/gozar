//! Proton client identity and Android device challenge-frame payloads.
//!
//! Wire compatibility pinned to ProtonVPN/android-app 316a3d499e12
//! (5.20.74.0) and Proton Core 36.8.0 sources. Android platform facts may be
//! supplied as JSON from the host; otherwise a fixed synthetic Android context
//! is used so account/guest flows remain consistent across platforms.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const ANDROID_COMPAT_VERSION: &str = "5.20.74.0";
const ANDROID_FRAME_KEY: &str = "vpn-android-v4-challenge-0";
const DEVICE_TYPE: &str = "me.proton.core.challenge.data.frame.ChallengeFrame.Device";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiIdentity {
    pub app_version: String,
    pub user_agent: String,
    #[serde(default)]
    pub locale: String,
}

impl ApiIdentity {
    pub fn validate(&self) -> Result<(), String> {
        for (value, limit) in [(&self.app_version, 128), (&self.user_agent, 512)] {
            if value.is_empty()
                || value.len() > limit
                || !value.bytes().all(|byte| (32..=126).contains(&byte))
            {
                return Err("invalid_client_context".into());
            }
        }
        if self.locale.len() > 35
            || !self
                .locale
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("invalid_client_context".into());
        }
        Ok(())
    }
}

impl Default for ApiIdentity {
    fn default() -> Self {
        Self::for_android("15", "google", "Pixel 8", "en")
    }
}

impl ApiIdentity {
    fn for_android(os_release: &str, brand: &str, model: &str, locale: &str) -> Self {
        let user_agent: String = format!(
            "ProtonVPN/{ANDROID_COMPAT_VERSION} (Android {}; {} {})",
            os_release, brand, model
        )
        .encode_utf16()
        .map(|c| if c < 128 { c as u8 as char } else { '?' })
        .collect();
        Self {
            app_version: format!("android-vpn@{ANDROID_COMPAT_VERSION}+apk"),
            user_agent,
            locale: locale.to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientConfig {
    pub identity: ApiIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<AndroidContext>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidContext {
    pub os_release: String,
    pub brand: String,
    pub model: String,
    pub locale: String,
    #[serde(default)]
    pub is_tv: bool,
    pub device: AndroidDevice,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidDevice {
    #[serde(rename = "appLang")]
    pub app_language: String,
    pub timezone: String,
    #[serde(rename = "deviceName")]
    pub device_name: i64,
    #[serde(rename = "regionCode")]
    pub region_code: String,
    #[serde(rename = "timezoneOffset")]
    pub timezone_offset: i32,
    #[serde(rename = "isJailbreak")]
    pub rooted: bool,
    #[serde(rename = "preferredContentSize")]
    pub font_size: String,
    #[serde(rename = "storageCapacity")]
    pub storage: f64,
    #[serde(rename = "isDarkmodeOn")]
    pub dark_mode: bool,
    #[serde(default)]
    pub keyboards: Vec<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self::synthetic_android()
    }
}

impl ClientConfig {
    pub fn synthetic_android() -> Self {
        Self::from_android_context(AndroidContext {
            os_release: "15".into(),
            brand: "google".into(),
            model: "Pixel 8".into(),
            locale: "en".into(),
            is_tv: false,
            device: AndroidDevice {
                app_language: "en".into(),
                timezone: "UTC".into(),
                device_name: device_hash("Pixel 8/google shiba"),
                region_code: "US".into(),
                timezone_offset: 0,
                rooted: false,
                font_size: "1.0".into(),
                storage: 128.0,
                dark_mode: false,
                keyboards: Vec::new(),
            },
        })
        .expect("valid synthetic context")
    }

    pub fn android(raw: &str) -> Result<Self, String> {
        if raw.len() > 32 * 1024 {
            return Err("invalid_client_context".into());
        }
        let context: AndroidContext =
            serde_json::from_str(raw).map_err(|_| "invalid_client_context".to_string())?;
        Self::from_android_context(context)
    }

    pub fn from_android_context(context: AndroidContext) -> Result<Self, String> {
        let device = &context.device;
        for value in [
            &context.os_release,
            &context.brand,
            &context.model,
            &context.locale,
            &device.app_language,
            &device.timezone,
            &device.region_code,
            &device.font_size,
        ] {
            if value.len() > 256 || value.chars().any(char::is_control) {
                return Err("invalid_client_context".into());
            }
        }
        if context.os_release.is_empty()
            || device.timezone.is_empty()
            || !(-24 * 60..=24 * 60).contains(&device.timezone_offset)
            || !device.storage.is_finite()
            || !(0.0..=1_000_000_000.0).contains(&device.storage)
            || device
                .font_size
                .parse::<f32>()
                .ok()
                .is_none_or(|size| !size.is_finite() || size <= 0.0 || size > 100.0)
            || device.keyboards.len() > 128
            || device
                .keyboards
                .iter()
                .any(|name| name.is_empty() || name.len() > 256 || name.chars().any(char::is_control))
        {
            return Err("invalid_client_context".into());
        }
        let user_agent: String = format!(
            "ProtonVPN/{ANDROID_COMPAT_VERSION} (Android {}; {} {})",
            context.os_release, context.brand, context.model
        )
        .encode_utf16()
        .map(|c| if c < 128 { c as u8 as char } else { '?' })
        .collect();
        let client = if context.is_tv {
            "android_tv-vpn"
        } else {
            "android-vpn"
        };
        let identity = ApiIdentity {
            app_version: format!("{client}@{ANDROID_COMPAT_VERSION}+apk"),
            user_agent,
            locale: context.locale.clone(),
        };
        identity.validate()?;
        Ok(Self {
            identity,
            device: Some(context),
        })
    }

    pub fn payload(&self, login: bool) -> Value {
        if let Some(context) = &self.device {
            let mut device = serde_json::to_value(&context.device).expect("finite Android device");
            device["v"] = json!("2.0.7");
            if login {
                device["type"] = json!(DEVICE_TYPE);
            }
            return json!({ "Payload": { ANDROID_FRAME_KEY: device } });
        }
        let platform = std::env::consts::OS;
        let description = format!("{platform}/gozar {}", std::env::consts::ARCH);
        let device = device_hash(&description);
        json!({
            "Payload": {
                format!("gozar-{platform}-v4-challenge-0"): {
                    "v": "2.0.7",
                    "deviceName": device
                }
            }
        })
    }
}

pub fn device_hash(description: &str) -> i64 {
    let mut weight = 1i64;
    let mut device = 0i64;
    for byte in description.bytes() {
        device += (byte as i8 as i64) * weight;
        weight = weight * 7 % 100000007;
    }
    device
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_android_identity_matches_proton_headers() {
        let cfg = ClientConfig::synthetic_android();
        assert_eq!(cfg.identity.app_version, "android-vpn@5.20.74.0+apk");
        assert_eq!(
            cfg.identity.user_agent,
            "ProtonVPN/5.20.74.0 (Android 15; google Pixel 8)"
        );
        let payload = cfg.payload(true);
        assert_eq!(payload["Payload"]["vpn-android-v4-challenge-0"]["v"], "2.0.7");
        assert_eq!(
            payload["Payload"]["vpn-android-v4-challenge-0"]["type"],
            DEVICE_TYPE
        );
        let guest_payload = cfg.payload(false);
        assert!(guest_payload["Payload"]["vpn-android-v4-challenge-0"].get("type").is_none());
    }

    #[test]
    fn android_context_json_roundtrips() {
        let raw = serde_json::to_string(&ClientConfig::synthetic_android().device.unwrap()).unwrap();
        let parsed = ClientConfig::android(&raw).unwrap();
        assert_eq!(parsed.identity, ClientConfig::synthetic_android().identity);
    }
}
