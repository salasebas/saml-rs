use super::{invalid, query, Result};
use futures_util::{Stream, StreamExt};
use saml_rs::{constants::Binding, FormField, Inbound};
use std::time::Duration;
use url::form_urlencoded;
use warp::{
    http::{header, HeaderMap, StatusCode},
    Buf, Filter,
};

/// Limits for a complete form or SOAP request body.
#[derive(Debug, Copy, Clone)]
pub struct BodyLimits {
    bytes: usize,
    timeout: Option<Duration>,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            bytes: 1024 * 1024,
            timeout: None,
        }
    }
}

impl BodyLimits {
    pub(super) fn soap(self) -> Self {
        Self {
            bytes: self.bytes.min(saml_rs_web::ARTIFACT_LIMIT),
            ..self
        }
    }

    /// Set the byte limit and an optional deadline for reading the whole body.
    /// Enable the Tokio time driver when setting a deadline.
    ///
    /// # Errors
    /// Rejects zero limits and values outside the buffer or clock range.
    pub fn new(
        bytes: usize,
        timeout: Option<Duration>,
    ) -> std::result::Result<Self, saml_rs::SamlError> {
        if bytes == 0 || bytes > isize::MAX as usize {
            return Err(saml_rs::SamlError::Invalid(
                "invalid body byte limit".into(),
            ));
        }
        if timeout
            .is_some_and(|t| t.is_zero() || std::time::Instant::now().checked_add(t).is_none())
        {
            return Err(saml_rs::SamlError::Invalid(
                "invalid body read timeout".into(),
            ));
        }
        Ok(Self { bytes, timeout })
    }
}

pub(super) fn form<M: saml_rs_web::LoginMessage + Send + 'static>(
    path: String,
    binding: Binding,
    limits: BodyLimits,
) -> impl Filter<Extract = (Result<(HeaderMap, Inbound<M>)>,), Error = warp::Rejection> + Clone {
    fields(limits, path).map(move |input: Result<(HeaderMap, Vec<FormField>)>| {
        let (headers, fields) = input?;
        let input = saml_rs_web::login_form(binding, fields).map_err(invalid)?;
        Ok((headers, input))
    })
}

pub(super) use saml_rs_web::LoginInput as Login;

pub(super) type Input<M> = Result<(HeaderMap, Login<M>)>;

pub(super) fn artifact<M: Send + 'static>(
    path: String,
    limits: BodyLimits,
) -> warp::filters::BoxedFilter<(Input<M>,)> {
    let post = fields(limits, path.clone()).map(|input: Result<(HeaderMap, Vec<FormField>)>| {
        let (headers, fields) = input?;
        Ok((
            headers,
            Login::Artifact(saml_rs_web::artifact_form(&fields).map_err(invalid)?),
        ))
    });
    warp::get()
        .and(warp::path::full())
        .and(query())
        .and(warp::header::headers_cloned())
        .map(move |actual: warp::path::FullPath, raw: String, headers| {
            if actual.as_str() != path {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok((
                headers,
                Login::Artifact(saml_rs_web::artifact_query(&raw).map_err(invalid)?),
            ))
        })
        .or(post)
        .unify()
        .boxed()
}

pub(super) fn fields(
    limits: BodyLimits,
    path: String,
) -> impl Filter<Extract = (Result<(HeaderMap, Vec<FormField>)>,), Error = warp::Rejection> + Clone
{
    warp::post()
        .and(warp::path::full())
        .and(query())
        .and(warp::header::headers_cloned())
        .and(warp::body::stream())
        .then(
            move |actual: warp::path::FullPath, raw: String, headers: HeaderMap, stream| {
                let valid = actual.as_str() == path && raw.is_empty();
                async move {
                    if !valid {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let body = read(
                        limits,
                        &headers,
                        stream,
                        "application/x-www-form-urlencoded",
                    )
                    .await?;
                    let input = decode(&body)?;
                    Ok((headers, input))
                }
            },
        )
}

pub(super) async fn read(
    limits: BodyLimits,
    req: &HeaderMap,
    stream: impl Stream<Item = std::result::Result<impl Buf, warp::Error>>,
    expected: &str,
) -> Result<Vec<u8>> {
    let mut types = req.get_all(header::CONTENT_TYPE).iter();
    if !types.next().and_then(|v| v.to_str().ok()).is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(expected))
    }) || types.next().is_some()
        || req.contains_key(header::CONTENT_ENCODING)
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let collect = async {
        let mut body = Vec::new();
        futures_util::pin_mut!(stream);
        while let Some(chunk) = stream.next().await {
            let mut chunk = chunk.map_err(invalid)?;
            if chunk.remaining() > limits.bytes - body.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        Ok(body)
    };
    match limits.timeout {
        Some(t) => tokio::time::timeout(t, collect)
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?,
        None => collect.await,
    }
}

fn decode(body: &[u8]) -> Result<Vec<FormField>> {
    percent_encoding::percent_decode(body)
        .decode_utf8()
        .map_err(invalid)?;
    Ok(form_urlencoded::parse(body)
        .take(33)
        .map(|(name, value)| FormField::new(name, value))
        .collect())
}
