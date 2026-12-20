use super::{invalid, query, Result};
use futures_util::{Stream, StreamExt};
use saml_rs::{FormField, Inbound, PostMessage};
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
    fields(path).map(move |input: Result<(HeaderMap, Vec<FormField>)>| {
        let (headers, fields) = input?;
        saml_rs_web::check_form(
            matches!(binding, Binding::SimpleSign),
            expected,
            fields.iter().map(|f| (f.name(), f.value())),
        )
        .map_err(invalid)?;
        let input = match binding {
            Binding::Post => Inbound::post(fields),
            Binding::SimpleSign => Inbound::simple_sign(fields),
        };
        Ok((headers, input))
    })
}

pub(super) use saml_rs_web::LoginInput as Login;

pub(super) type Input<M> = Result<(HeaderMap, Login<M>)>;

pub(super) fn artifact<M: Send + 'static>(path: String) -> warp::filters::BoxedFilter<(Input<M>,)> {
    let post = fields(path.clone()).map(|input: Result<(HeaderMap, Vec<FormField>)>| {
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
                    let body = read(&headers, stream, "application/x-www-form-urlencoded").await?;
                    let input = decode(&body)?;
                    Ok((headers, input))
                }
            },
        )
}

pub(super) async fn read(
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
    let mut body = Vec::new();
    futures_util::pin_mut!(stream);
    while let Some(chunk) = stream.next().await {
        let mut chunk = chunk.map_err(invalid)?;
        if chunk.remaining() > 1024 * 1024 - body.len() {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(body)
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
