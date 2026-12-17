import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;

import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

class Authenticate {
    static X509Certificate certificate(String path) throws Exception {
        try (var stream = Files.newInputStream(Path.of(path))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(stream);
        }
    }

    public static void main(String[] args) throws Exception {
        var pem = Files.readString(Path.of("/keys/sp/privkey.unencrypted.pkcs8.pem"))
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "");
        var key = KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(pem)));
        var decrypt = Saml2X509Credential.decryption(key, certificate("/keys/sp/cert.unencrypted.pkcs8.cer"));
        var verify = Saml2X509Credential.verification(certificate("/keys/idp/cert.cer"));
        var registration = RelyingPartyRegistration.withRegistrationId("rust")
                .entityId("https://sp.example.com/metadata")
                .assertionConsumerServiceLocation("https://sp.example.com/acs")
                .decryptionX509Credentials(keys -> keys.add(decrypt))
                .assertingPartyMetadata(idp -> idp.entityId("https://idp.example.com/metadata")
                        .singleSignOnServiceLocation("https://idp.example.com/sso")
                        .verificationX509Credentials(keys -> keys.add(verify)))
                .build();

        var xml = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        var token = new Saml2AuthenticationToken(registration, xml);
        var result = new OpenSaml5AuthenticationProvider().authenticate(token);
        if (!(result instanceof Saml2AssertionAuthentication auth) || !auth.isAuthenticated()) {
            throw new AssertionError("Spring did not authenticate the response");
        }
        var assertion = auth.getCredentials();
        if (!"alice".equals(auth.getName())
                || !List.of("alice@example.com").equals(assertion.getAttribute("mail"))
                || !List.of("reader", "editor").equals(assertion.getAttribute("role"))) {
            throw new AssertionError("Unexpected principal or attributes for " + auth.getName()
                    + ": " + assertion.getAttributes());
        }
    }
}
