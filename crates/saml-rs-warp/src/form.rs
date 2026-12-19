use super::{invalid, query, Result};
use futures_util::{Stream, StreamExt};
use saml_rs::{Inbound, PostMessage};
use url::form_urlencoded;
use warp::{
    http::{header, HeaderMap, StatusCode},
    Buf, Filter,
};

#[derive(Clone, Copy)]
pub(super) enum Binding {
    Post,
    SimpleSign,
}

pub(super) fn form<M: PostMessage + Send + 'static>(
    path: String,
    binding: Binding,
    expected: &'static str,
) -> impl Filter<Extract = (Result<(HeaderMap, Inbound<M>)>,), Error = warp::Rejection> + Clone {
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
                    let input = read(&headers, stream, binding, expected).await?;
                    Ok((headers, input))
                }
            },
        )
}

async fn read<M: PostMessage>(
    req: &HeaderMap,
    stream: impl Stream<Item = std::result::Result<impl Buf, warp::Error>>,
    binding: Binding,
    expected: &str,
) -> Result<Inbound<M>> {
    let mut types = req.get_all(header::CONTENT_TYPE).iter();
    if !types.next().and_then(|v| v.to_str().ok()).is_some_and(|v| {
        v.split(';').next().is_some_and(|t| {
            t.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    }) || types.next().is_some()
        || req.contains_key(header::CONTENT_ENCODING)
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut body = Vec::new();
    futures_util::pin_mut!(stream);
    while let Some(chunk) = stream.next().await {
        let mut chunk = chunk.map_err(invalid)?;
        if chunk.remaining() > 1024 * 1024 - body.len() {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    percent_encoding::percent_decode(&body)
        .decode_utf8()
        .map_err(invalid)?;
    let fields: Vec<_> = form_urlencoded::parse(&body).take(33).collect();
    saml_rs_web::check_form(
        matches!(binding, Binding::SimpleSign),
        expected,
        fields.iter().map(|(k, v)| (k.as_ref(), v.as_ref())),
    )
    .map_err(invalid)?;
    Ok(match binding {
        Binding::Post => Inbound::post_pairs(fields),
        Binding::SimpleSign => Inbound::simple_sign_pairs(fields),
    })
}
