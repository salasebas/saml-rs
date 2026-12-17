use super::{IdpConfigBuilder, SpConfigBuilder};

impl SpConfigBuilder {
    /// Replace the login and discovery information in this role's extensions.
    pub fn ui_info(mut self, value: crate::UiInfo) -> Self {
        self.metadata.ui_info = value;
        self
    }
}

impl IdpConfigBuilder {
    /// Replace the login and discovery information in this role's extensions.
    pub fn ui_info(mut self, value: crate::UiInfo) -> Self {
        self.metadata.ui_info = value;
        self
    }

    /// Replace the discovery suggestions in this role's extensions.
    pub fn disco_hints(mut self, value: crate::DiscoHints) -> Self {
        self.metadata.disco_hints = value;
        self
    }
}
