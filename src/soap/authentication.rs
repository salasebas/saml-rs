use crate::binding::sign_soap_message;
use crate::entity::EntitySetting;
use crate::error::SamlError;
use crate::xml::protocol_element::SamlElement;

use super::{has_signature, SoapChannel};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SoapAuthentication {
    Channel,
    Signature,
}

impl SoapAuthentication {
    pub(crate) fn for_channel(channel: SoapChannel) -> Self {
        if channel.authenticates_peer() {
            Self::Channel
        } else {
            Self::Signature
        }
    }

    pub(crate) fn require_signed(self, message: &SamlElement) -> Result<(), SamlError> {
        match self {
            Self::Signature if !has_signature(message) => Err(SamlError::SoapChannelProtection),
            Self::Channel | Self::Signature => Ok(()),
        }
    }

    pub(crate) fn protect(self, setting: &EntitySetting, xml: String) -> Result<String, SamlError> {
        match self {
            Self::Channel => Ok(xml),
            Self::Signature => sign_soap_message(setting, &xml),
        }
    }
}
