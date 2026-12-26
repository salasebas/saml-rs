use super::*;

impl Sp {
    /// Start Redirect login with an optional local return_to path.
    pub fn login(self: &Arc<Self>) -> BoxedFilter<(Response,)> {
        self.login_with(StartSso::redirect())
    }

    /// Start a login with the host's authentication and binding options.
    /// A fresh correlation token replaces any supplied RelayState.
    pub fn login_with(self: &Arc<Self>, options: StartSso) -> BoxedFilter<(Response,)> {
        self.login_filter(options, warp::any().map(|| None).boxed())
    }

    /// Extract a private operation ID of 1 to 1024 bytes from a trusted host filter.
    /// Mount this in place of [Self::login] so rejection cannot retry a plain login.
    pub fn login_with_context<F>(
        self: &Arc<Self>,
        options: StartSso,
        context: F,
    ) -> BoxedFilter<(Response,)>
    where
        F: Filter<Extract = (String,)> + Send + Sync + 'static,
        F::Error: Into<warp::Rejection>,
    {
        self.login_filter(options, context.map(Some).boxed())
    }

    fn login_filter(
        self: &Arc<Self>,
        options: StartSso,
        context: BoxedFilter<(Option<String>,)>,
    ) -> BoxedFilter<(Response,)> {
        let state = self.clone();
        warp::path!("login")
            .and(warp::get())
            .and(query())
            .and(context)
            .then(move |raw, context_id| {
                let state = state.clone();
                let options = options.clone();
                async move {
                    let result = state.start(raw, options, context_id).await;
                    reply(state.complete(Stage::Login, result, Outcome::Started))
                }
            })
            .boxed()
    }

    async fn start(
        self: &Arc<Self>,
        raw: String,
        options: StartSso,
        context_id: Option<String>,
    ) -> Exchange<Response> {
        if context_id
            .as_deref()
            .is_some_and(|id| !saml_web::valid_context_id(id))
        {
            return Err(invalid(()).into());
        }
        let mut paths = form_urlencoded::parse(raw.as_bytes())
            .filter(|(name, _)| name == "return_to")
            .map(|(_, v)| v);
        let path = paths.next().unwrap_or("/".into());
        if paths.next().is_some() || path.contains('\u{fffd}') || path.len() > 4096 {
            return Err(invalid(()).into());
        }
        saml_web::local_return(&self.base, &path).map_err(invalid)?;
        let permit = self.permit()?;
        let key = relay()?;
        let app = self.clone();
        let nonce = key.clone();
        let started = spawn_blocking(move || {
            let _permit = permit;
            app.artifacts.start(
                app.options,
                app.base.as_str(),
                &app.sp,
                &app.idp.current(),
                options,
                nonce,
            )
        })
        .await
        .map_err(internal)?
        .map_err(|err| match err {
            SamlError::ArtifactStoreUnavailable { .. } => Failure::storage(),
            err => Failure::start(err),
        })?;
        save(
            self.sp.now(),
            &self.logins,
            key,
            LoginAttempt(
                started.pending.into_snapshot(),
                path.into_owned(),
                context_id,
            ),
            outbound(&started.outbound, local_http(&self.base))?,
        )
        .await
    }
}
