use crate::Result;
use rocket::{
    data::{ByteUnit, Data},
    http::Status,
    tokio::time::timeout,
    Request,
};
use std::{future::Future, time::Duration};

/// Register with Rocket's `manage` to bound each SAML form or SOAP data guard read.
/// By default the adapter imposes no deadline. Rocket can peek at forms before routing.
pub struct BodyReadTimeout(Duration);

impl BodyReadTimeout {
    /// Set the maximum time the guard can spend reading the body.
    ///
    /// # Errors
    /// Rejects zero and durations outside the monotonic clock's range.
    pub fn new(duration: Duration) -> std::result::Result<Self, saml_rs::SamlError> {
        if duration.is_zero() || std::time::Instant::now().checked_add(duration).is_none() {
            return Err(saml_rs::SamlError::Invalid(
                "invalid body read timeout".into(),
            ));
        }
        Ok(Self(duration))
    }
}

async fn within_deadline<T>(req: &Request<'_>, read: impl Future<Output = T>) -> Result<T> {
    match req.rocket().state::<BodyReadTimeout>() {
        Some(deadline) => timeout(deadline.0, read)
            .await
            .map_err(|_| Status::RequestTimeout),
        None => Ok(read.await),
    }
}

pub(super) async fn read(req: &Request<'_>, data: Data<'_>, limit: ByteUnit) -> Result<Vec<u8>> {
    let bytes = within_deadline(req, data.open(limit).into_bytes())
        .await?
        .map_err(|_| Status::BadRequest)?;
    if !bytes.is_complete() {
        return Err(Status::PayloadTooLarge);
    }
    Ok(bytes.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::{
        data::{Limits, ToByteUnit},
        http::ContentType,
        local::asynchronous::Client,
        post, routes,
    };

    #[post("/", data = "<soap>")]
    fn accept(soap: crate::SoapRequest) -> Status {
        drop(soap);
        Status::NoContent
    }

    #[rocket::async_test]
    async fn soap_limit_and_stalled_read() -> std::result::Result<(), Box<dyn std::error::Error>> {
        assert!(matches!(
            BodyReadTimeout::new(Duration::ZERO),
            Err(saml_rs::SamlError::Invalid(_))
        ));
        assert!(matches!(
            BodyReadTimeout::new(Duration::MAX),
            Err(saml_rs::SamlError::Invalid(_))
        ));
        let app = rocket::custom(rocket::Config {
            limits: Limits::default().limit("saml-soap", 4.bytes()),
            ..rocket::Config::debug_default()
        })
        .manage(BodyReadTimeout::new(Duration::from_millis(5))?)
        .mount("/", routes![accept]);
        let client = Client::untracked(app).await?;
        for (xml, status) in [
            ("<a/>", Status::NoContent),
            ("<a />", Status::PayloadTooLarge),
        ] {
            assert_eq!(
                client
                    .post("/")
                    .header(ContentType::XML)
                    .body(xml)
                    .dispatch()
                    .await
                    .status(),
                status
            );
        }
        let request = client.post("/");
        assert_eq!(
            timeout(
                Duration::from_secs(5),
                within_deadline(request.inner(), std::future::pending::<()>())
            )
            .await?,
            Err(Status::RequestTimeout)
        );
        Ok(())
    }
}
