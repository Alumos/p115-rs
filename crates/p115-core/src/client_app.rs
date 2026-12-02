//! 115 Cloud client app (`ssoent`) identifiers for multi-session isolation.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Supported 115 login endpoints (`ssoent` client codes) to avoid session eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientApp {
    Web,
    Ios,
    Ios115,
    Android,
    Android115,
    Ipad,
    Ipad115,
    Tv,
    AppleTv,
    QAndroid,
    QIos,
    QIpad,
    OsWindows,
    OsMac,
    OsLinux,
    WechatMini,
    AlipayMini,
    Harmony,
}

const ALL_APPS: [ClientApp; 18] = [
    ClientApp::Web,
    ClientApp::Ios,
    ClientApp::Ios115,
    ClientApp::Android,
    ClientApp::Android115,
    ClientApp::Ipad,
    ClientApp::Ipad115,
    ClientApp::Tv,
    ClientApp::AppleTv,
    ClientApp::QAndroid,
    ClientApp::QIos,
    ClientApp::QIpad,
    ClientApp::OsWindows,
    ClientApp::OsMac,
    ClientApp::OsLinux,
    ClientApp::WechatMini,
    ClientApp::AlipayMini,
    ClientApp::Harmony,
];

impl ClientApp {
    /// Returns the 115 `ssoent` identifier corresponding to this client app.
    #[must_use]
    pub const fn ssoent(self) -> &'static str {
        match self {
            Self::Web => "A1",
            Self::Ios => "D1",
            Self::Ios115 => "D3",
            Self::Android => "F1",
            Self::Android115 => "F3",
            Self::Ipad => "H1",
            Self::Ipad115 => "H3",
            Self::Tv => "I1",
            Self::AppleTv => "I2",
            Self::QAndroid => "M1",
            Self::QIos => "N1",
            Self::QIpad => "O1",
            Self::OsWindows => "P1",
            Self::OsMac => "P2",
            Self::OsLinux => "P3",
            Self::WechatMini => "R1",
            Self::AlipayMini => "R2",
            Self::Harmony => "S1",
        }
    }

    /// Returns the canonical snake-case string name for this client app.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Ios => "ios",
            Self::Ios115 => "115ios",
            Self::Android => "android",
            Self::Android115 => "115android",
            Self::Ipad => "ipad",
            Self::Ipad115 => "115ipad",
            Self::Tv => "tv",
            Self::AppleTv => "apple_tv",
            Self::QAndroid => "qandroid",
            Self::QIos => "qios",
            Self::QIpad => "qipad",
            Self::OsWindows => "os_windows",
            Self::OsMac => "os_mac",
            Self::OsLinux => "os_linux",
            Self::WechatMini => "wechatmini",
            Self::AlipayMini => "alipaymini",
            Self::Harmony => "harmony",
        }
    }

    /// Resolves a [`ClientApp`] from a 115 `ssoent` code (ASCII case-insensitive).
    #[must_use]
    pub fn from_ssoent(code: &str) -> Option<Self> {
        match code.trim().to_ascii_uppercase().as_str() {
            "A1" => Some(Self::Web),
            "D1" => Some(Self::Ios),
            "D3" => Some(Self::Ios115),
            "F1" => Some(Self::Android),
            "F3" => Some(Self::Android115),
            "H1" => Some(Self::Ipad),
            "H3" => Some(Self::Ipad115),
            "I1" => Some(Self::Tv),
            "I2" => Some(Self::AppleTv),
            "M1" => Some(Self::QAndroid),
            "N1" => Some(Self::QIos),
            "O1" => Some(Self::QIpad),
            "P1" => Some(Self::OsWindows),
            "P2" => Some(Self::OsMac),
            "P3" => Some(Self::OsLinux),
            "R1" => Some(Self::WechatMini),
            "R2" => Some(Self::AlipayMini),
            "S1" => Some(Self::Harmony),
            _ => None,
        }
    }

    /// Returns a static slice of all 18 supported client applications.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &ALL_APPS
    }
}

impl fmt::Display for ClientApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
