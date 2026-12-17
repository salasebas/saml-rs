using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using System.Xml.Linq;
using ITfoxtec.Identity.Saml2;
using Microsoft.IdentityModel.Tokens.Saml2;

using var key = X509Certificate2.CreateFromPemFile(
    "/keys/cert.unencrypted.pkcs8.cer", "/keys/privkey.unencrypted.pkcs8.pem");
var idp = new Saml2Configuration {
    Issuer = "https://idp.example.com/metadata",
    SigningCertificate = key
};
var login = new Saml2AuthnResponse(idp) {
    InResponseTo = new Saml2Id(args[0]),
    Destination = new Uri("https://sp.example.com/acs/artifact"),
    NameId = new Saml2NameIdentifier("user@example.com") {
        Format = new Uri("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    },
    ClaimsIdentity = new ClaimsIdentity([new Claim(ClaimTypes.Email, "user@example.com")])
};
login.CreateSecurityToken("https://sp.example.com/metadata");
var signed = new Saml2PostBinding().Bind(login).XmlDocument;
var wrapper = new Saml2ArtifactResponse(idp, new SignedLogin(idp, signed)) {
    InResponseTo = new Saml2Id(args[1])
};
var soap = new Saml2SoapEnvelope().Bind(wrapper).SoapResponseXml;
if (args[2] == "header")
{
    var envelope = XElement.Parse(soap, LoadOptions.PreserveWhitespace);
    XNamespace ext = "urn:test:extension";
    envelope.AddFirst(new XElement(envelope.Name.Namespace + "Header",
        new XElement(ext + "Body"), new XElement(ext + "Fault")));
    soap = envelope.ToString(SaveOptions.DisableFormatting);
}
Console.Write(soap);

class SignedLogin(Saml2Configuration config, XmlDocument signed) : Saml2AuthnResponse(config)
{
    public override XmlDocument ToXml() => signed;
}
