import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.saml2.provider.service.authentication.logout.OpenSaml5LogoutResponseValidator;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutResponseValidatorParameters;
import org.springframework.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.saml2.provider.service.web.authentication.logout.OpenSaml5LogoutRequestResolver;
import org.springframework.security.saml2.provider.service.web.authentication.logout.Saml2LogoutResponseFilter;
import org.springframework.security.saml2.provider.service.web.authentication.logout.Saml2RelyingPartyInitiatedLogoutSuccessHandler;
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
                .singleLogoutServiceLocation("https://sp.example.com/logout/saml2/slo")
                .singleLogoutServiceBinding(Saml2MessageBinding.REDIRECT)
                .signingX509Credentials(keys -> keys.add(Saml2X509Credential.signing(key, decrypt.getCertificate())))
                .decryptionX509Credentials(keys -> keys.add(decrypt))
                .assertingPartyMetadata(idp -> idp.entityId("https://idp.example.com/metadata")
                        .singleSignOnServiceLocation("https://idp.example.com/sso")
                        .singleLogoutServiceLocation("https://idp.example.com/slo")
                        .singleLogoutServiceBinding(Saml2MessageBinding.REDIRECT)
                        .verificationX509Credentials(keys -> keys.add(verify)))
                .build();

        var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        var xml = new String(Base64.getDecoder().decode(input.readLine()), StandardCharsets.UTF_8);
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

        var registrations = new InMemoryRelyingPartyRegistrationRepository(registration);
        var resolver = new OpenSaml5LogoutRequestResolver(registrations);
        var start = new MockHttpServletRequest("POST", "/logout");
        var redirect = new MockHttpServletResponse();
        new Saml2RelyingPartyInitiatedLogoutSuccessHandler(resolver).onLogoutSuccess(start, redirect, auth);
        System.out.println(URI.create(redirect.getRedirectedUrl()).getRawQuery());

        var reply = URI.create(input.readLine());
        var request = new MockHttpServletRequest("GET", reply.getPath());
        request.setSession(start.getSession());
        request.setQueryString(reply.getRawQuery());
        for (var pair : reply.getRawQuery().split("&")) {
            var parts = pair.split("=", 2);
            request.setParameter(parts[0], URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        var validator = new OpenSaml5LogoutResponseValidator();
        var filter = new Saml2LogoutResponseFilter(registrations, parameters -> {
            var wrongKey = registration.mutate().assertingPartyMetadata(idp ->
                    idp.verificationX509Credentials(keys -> {
                        keys.clear();
                        keys.add(Saml2X509Credential.verification(decrypt.getCertificate()));
                    })).build();
            var untrusted = new Saml2LogoutResponseValidatorParameters(parameters.getLogoutResponse(),
                    parameters.getLogoutRequest(), wrongKey);
            if (!validator.validate(untrusted).hasErrors()) {
                throw new AssertionError("Spring accepted a response with the wrong verification key");
            }
            var other = resolver.resolve(start, auth);
            var mismatch = new Saml2LogoutResponseValidatorParameters(parameters.getLogoutResponse(),
                    other, registration);
            if (!validator.validate(mismatch).hasErrors()) {
                throw new AssertionError("Spring accepted a response for another request");
            }
            return validator.validate(parameters);
        }, (req, res, authentication) -> res.sendRedirect("/login?logout"));
        var response = new MockHttpServletResponse();
        filter.doFilter(request, response, (req, res) -> {
            throw new AssertionError("Spring skipped the logout response");
        });
        if (!"/login?logout".equals(response.getRedirectedUrl())) {
            throw new AssertionError("Logout failed: " + response.getErrorMessage());
        }
    }
}
