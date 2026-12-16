import secrets
import sys
from pathlib import Path
from wsgiref.simple_server import make_server

import django
from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.core.management import call_command
from django.core.wsgi import get_wsgi_application
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse
from django.urls import path
from django.views.decorators.http import require_POST
from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.constants import OneLogin_Saml2_Constants
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser
from onelogin.saml2.settings import OneLogin_Saml2_Settings

BASE = "http://127.0.0.1:3100"
IDP = "http://127.0.0.1:3101/metadata"
KEYS = Path(__file__).resolve().parents[3] / "tests/fixtures/key/sp"
SAML = {
    "strict": True,
    "sp": {
        "entityId": f"{BASE}/metadata",
        "assertionConsumerService": {"url": f"{BASE}/acs"},
        "NameIDFormat": OneLogin_Saml2_Constants.NAMEID_EMAIL_ADDRESS,
        "x509cert": (KEYS / "cert.unencrypted.pkcs8.cer").read_text(),
        "privateKey": (KEYS / "privkey.unencrypted.pkcs8.pem").read_text(),
    },
    "security": {
        "authnRequestsSigned": True,
        "wantAssertionsSigned": True,
        "wantMessagesSigned": True,
        "requestedAuthnContext": False,
    },
}


def auth(request: HttpRequest) -> OneLogin_Saml2_Auth:
    return OneLogin_Saml2_Auth(
        {
            "http_host": request.get_host(),
            "script_name": request.path,
            "get_data": request.GET.dict(),
            "post_data": request.POST.dict(),
        },
        SAML,
    )


def start(request: HttpRequest) -> HttpResponse:
    saml = auth(request)
    relay = secrets.token_hex(16)
    url = saml.login(return_to=relay)
    request.session["pending"] = [relay, saml.get_last_request_id()]
    return HttpResponseRedirect(url)


@require_POST
def acs(request: HttpRequest) -> HttpResponse:
    pending = request.session.pop("pending", None)
    if not pending or request.POST.get("RelayState") != pending[0]:
        return HttpResponse(status=400)
    saml = auth(request)
    saml.process_response(request_id=pending[1])
    if not saml.is_authenticated():
        return HttpResponse(
            saml.get_last_error_reason(), status=403, content_type="text/plain"
        )
    if saml.get_last_response_in_response_to() != pending[1]:
        return HttpResponse(status=400)
    (mail,) = saml.get_attributes()["mail"]
    user, _ = get_user_model().objects.update_or_create(
        username=saml.get_nameid(), defaults={"email": mail}
    )
    login(request, user)
    return HttpResponseRedirect("/me")


def me(request: HttpRequest) -> JsonResponse:
    from django.contrib.auth.models import User

    user = request.user
    if not isinstance(user, User) or not user.is_authenticated:
        return JsonResponse({"authenticated": False})
    return JsonResponse(
        {"authenticated": True, "username": user.username, "email": user.email}
    )


urlpatterns = [path("login", start), path("acs", acs), path("me", me)]

if sys.argv[1:] == ["metadata"]:
    sys.stdout.buffer.write(
        OneLogin_Saml2_Settings(SAML, sp_validation_only=True).get_sp_metadata()
    )
else:
    SAML["idp"] = OneLogin_Saml2_IdPMetadataParser.parse_remote(
        IDP, entity_id=IDP, timeout=5
    )["idp"]
    settings.configure(
        SECRET_KEY=secrets.token_hex(32),
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "django.contrib.sessions",
        ],
        MIDDLEWARE=[
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
        ],
        DATABASES={
            "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
        },
    )
    django.setup()
    call_command("migrate", verbosity=0)
    with make_server("127.0.0.1", 3100, get_wsgi_application()) as server:
        server.serve_forever()
