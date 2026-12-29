use super::*;

impl Sp {
    /// Start login with the default local store and a local return path.
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Fails for unsafe targets, disabled bindings or unavailable pending storage.
    pub fn login(&self, jar: &CookieJar<'_>, path: &str, options: StartSso) -> Result<Delivery> {
        let result = self.0.acquire().map_err(Failure::from).and_then(|_permit| {
            let (delivery, relay, snapshot) = self.start_login(path, options)?;
            self.0.logins.save_local(
                self.0.sp.now(),
                jar,
                relay,
                LoginAttempt(snapshot, path.to_owned(), None),
            )?;
            Ok((delivery, Outcome::Started))
        });
        self.complete(Stage::Login, result)
    }

    /// Start login with local or application-supplied storage.
    ///
    /// On Tokio, up to six login preparations run on blocking threads across
    /// all tenants. The connection cap rejects excess requests with 503.
    /// Admitted requests wait asynchronously for a worker. Request artifacts
    /// stay inline because issuance writes to the artifact store. Outside
    /// Tokio, preparation runs inline for all bindings.
    ///
    /// The adapter replaces any supplied RelayState with a fresh correlation token.
    ///
    /// # Errors
    /// Fails for unsafe targets, disabled bindings or unavailable pending storage.
    pub async fn login_async(
        &self,
        jar: &CookieJar<'_>,
        path: &str,
        options: StartSso,
    ) -> Result<Delivery> {
        self.login_attempt(jar, path, options, None).await
    }

    /// Start login with a private, host-selected operation ID of 1 to 1024 bytes.
    /// Supports both local and shared storage.
    ///
    /// # Errors
    /// Rejects invalid IDs and the same failures as [Self::login_async].
    pub async fn login_with_context(
        &self,
        jar: &CookieJar<'_>,
        path: &str,
        options: StartSso,
        context_id: String,
    ) -> Result<Delivery> {
        self.login_attempt(jar, path, options, Some(context_id))
            .await
    }

    async fn login_attempt(
        &self,
        jar: &CookieJar<'_>,
        path: &str,
        options: StartSso,
        context_id: Option<String>,
    ) -> Result<Delivery> {
        let result = async {
            if context_id
                .as_deref()
                .is_some_and(|id| !saml_web::valid_context_id(id))
            {
                return Err(Status::BadRequest.into());
            }
            static SIGNING: Semaphore = Semaphore::const_new(6);

            let slot = self.0.acquire()?;
            let (_slot, prepared) =
                if let (None, Ok(runtime)) = (options.artifact_delivery(), Handle::try_current()) {
                    return_to(&endpoint(&self.0.base)?, path)?;
                    let permit = SIGNING
                        .acquire()
                        .await
                        .map_err(|_| Status::InternalServerError)?;
                    let sp = self.clone();
                    runtime
                        .spawn_blocking(move || {
                            let _permit = permit;
                            (slot, sp.prepare_login(options))
                        })
                        .await
                        .map_err(|_| Status::InternalServerError)?
                } else {
                    (slot, self.start_login(path, options))
                };
            let (delivery, relay, snapshot) = prepared?;
            self.0
                .logins
                .save(
                    self.0.sp.now(),
                    jar,
                    relay,
                    LoginAttempt(snapshot, path.to_owned(), context_id),
                )
                .await?;
            Ok((delivery, Outcome::Started))
        }
        .await;
        self.complete(Stage::Login, result)
    }

    fn start_login(
        &self,
        path: &str,
        options: StartSso,
    ) -> Step<(Delivery, RelayState, PendingAuthnRequestSnapshot)> {
        return_to(&endpoint(&self.0.base)?, path)?;
        self.prepare_login(options)
    }

    fn prepare_login(
        &self,
        options: StartSso,
    ) -> Step<(Delivery, RelayState, PendingAuthnRequestSnapshot)> {
        let c = &self.0;
        let relay = RelayState::try_new(token()?)?;
        let started = c
            .artifacts
            .start(
                c.options,
                &c.base,
                &c.sp,
                &c.idp.current(),
                options,
                relay.clone(),
            )
            .map_err(|error| match error {
                SamlError::ArtifactStoreUnavailable { .. } => STORAGE,
                error => error.into(),
            })?;
        let delivery = Delivery::new(&started.outbound)?;
        Ok((delivery, relay, started.pending.into_snapshot()))
    }
}
