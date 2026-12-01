//! Classified credentials require explicit access before authentication or wire output.

use data_privacy::{
    Classified, DataClass, RedactedToString, Sensitive,
    simple_redactor::{SimpleRedactor, SimpleRedactorMode},
};
use std::{borrow::Cow, fmt};

pub(crate) const MASK: &str = "REDACTED";
const CLASS: DataClass = DataClass::new("azuifer", "credential");
const REDACTOR: SimpleRedactor =
    SimpleRedactor::with_mode(SimpleRedactorMode::Insert(Cow::Borrowed(MASK)));

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Credential<T>(Sensitive<T>);

impl<T> Credential<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Sensitive::new(value, CLASS))
    }

    pub(crate) fn expose(&self) -> &T {
        self.0.declassify_ref()
    }
}

impl<T: fmt::Display> Credential<T> {
    pub(crate) fn redacted(&self) -> String {
        self.0.to_redacted_string(&REDACTOR)
    }
}

impl<T> Classified for Credential<T> {
    fn data_class(&self) -> &DataClass {
        self.0.data_class()
    }
}

impl<T> fmt::Display for Credential<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(MASK)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_classified_and_never_implicitly_formatted_as_raw_values() {
        fn classified(value: &impl Classified) -> &DataClass {
            value.data_class()
        }

        for raw in [
            "synthetic-account-key",
            "synthetic-sas-signature",
            "synthetic-pop-receipt",
            "synthetic-cpk",
            "synthetic-bearer-token",
        ] {
            let credential = Credential::new(raw.to_owned());
            assert_eq!(classified(&credential), &CLASS);
            assert_eq!(credential.expose(), raw);
            for output in [
                format!("{credential:?}"),
                format!("{credential:#?}"),
                credential.to_string(),
                credential.redacted(),
            ] {
                assert!(!output.contains(raw), "{output}");
            }
            assert_eq!(credential.redacted(), MASK);
        }
        let bytes = Credential::new(b"synthetic-key-bytes".to_vec());
        assert_eq!(bytes.expose(), b"synthetic-key-bytes");
        assert!(!format!("{bytes:?}").contains("115, 121, 110"));
    }
}
