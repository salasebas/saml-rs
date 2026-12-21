use super::{LogoutReply, Sp};
use rocket::{
    response::{self, Redirect, Responder},
    Either, Request,
};
use std::sync::Arc;

pub(super) type Completion =
    Arc<dyn Fn(Option<Redirect>, &Request<'_>) -> response::Result<'static> + Send + Sync>;

pub(super) struct HostReply(Completion, Option<Redirect>);

impl<'r> Responder<'r, 'static> for HostReply {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        (self.0)(self.1, request)
    }
}

pub(super) type SloReply = Either<LogoutReply, HostReply>;

impl Sp {
    /// Choose the response after a verified, complete SP-initiated logout.
    ///
    /// Rocket runs the callback after the session store's completion hook.
    /// It receives the validated local redirect, or `None` without a return path.
    /// Return an explicit response to keep cookie changes. Rocket discards
    /// them if the responder invokes an error catcher.
    #[must_use]
    pub fn on_logout_complete<R>(
        mut self,
        respond: impl Fn(Option<Redirect>) -> R + Send + Sync + 'static,
    ) -> Self
    where
        R: for<'r> Responder<'r, 'static>,
    {
        Arc::make_mut(&mut self.0).completion = Some(Arc::new(move |target, request| {
            respond(target).respond_to(request)
        }));
        self
    }
}

pub(super) fn success(completion: &Option<Completion>, target: Option<Redirect>) -> SloReply {
    match completion {
        Some(respond) => Either::Right(HostReply(respond.clone(), target)),
        None => {
            Either::Left(target.map_or(LogoutReply::Complete("Signed out"), LogoutReply::Return))
        }
    }
}
