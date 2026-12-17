import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;

import net.shibboleth.shared.xml.SerializeSupport;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.signature.support.SignatureSupport;
import org.springframework.security.saml2.core.OpenSamlInitializationService;
import org.springframework.security.saml2.core.Saml2X509Credential;
import org.springframework.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

import static org.opensaml.xmlsec.signature.support.SignatureConstants.*;

class Capture {
    static final String IDP = "https://idp.example.com/metadata";
    static final String SP = "https://sp.example.com/metadata";
    static final String ACS = "https://sp.example.com/acs/post";

    static String assertion(String role, Instant now) {
        return """
            <Assertion ID="_%1$s" Version="2.0" IssueInstant="%2$s">
              <Issuer>%3$s</Issuer>
              <Subject>
                <NameID>alice@example.com</NameID>
                <SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                  <SubjectConfirmationData Recipient="%4$s" NotOnOrAfter="%5$s"/>
                </SubjectConfirmation>
              </Subject>
              <Conditions NotOnOrAfter="%5$s">
                <AudienceRestriction><Audience>%6$s</Audience></AudienceRestriction>
              </Conditions>
              <AuthnStatement AuthnInstant="%2$s" SessionIndex="session-%1$s">
                <AuthnContext>
                  <AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</AuthnContextClassRef>
                </AuthnContext>
              </AuthnStatement>
              <AttributeStatement>
                <Attribute Name="role"><AttributeValue>%1$s</AttributeValue></Attribute>
              </AttributeStatement>
            </Assertion>
            """.formatted(role, now, IDP, ACS, now.plusSeconds(300), SP);
    }

    public static void main(String[] args) throws Exception {
        OpenSamlInitializationService.initialize();
        var keys = Path.of("../../key/sp");
        X509Certificate cert;
        try (var input = Files.newInputStream(keys.resolve("cert.unencrypted.pkcs8.cer"))) {
            cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
        var pem = Files.readString(keys.resolve("privkey.unencrypted.pkcs8.pem"))
                .replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "");
        var key = KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getMimeDecoder().decode(pem)));
        var signing = new SignatureSigningParameters();
        signing.setSigningCredential(new BasicX509Credential(cert, key));
        signing.setSignatureAlgorithm(ALGO_ID_SIGNATURE_RSA_SHA256);
        signing.setSignatureReferenceDigestMethod(ALGO_ID_DIGEST_SHA256);
        signing.setSignatureCanonicalizationAlgorithm(ALGO_ID_C14N_EXCL_OMIT_COMMENTS);

        var registration = RelyingPartyRegistration.withRegistrationId("test")
                .entityId(SP).assertionConsumerServiceLocation(ACS)
                .assertingPartyMetadata(party -> party.entityId(IDP)
                        .singleSignOnServiceLocation("https://idp.example.com/sso/post")
                        .verificationX509Credentials(c -> c.add(Saml2X509Credential.verification(cert))))
                .build();
        var provider = new OpenSaml5AuthenticationProvider();
        var now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Files.writeString(Path.of("issued.txt"), now + "\n");
        var reader = assertion("reader", now);
        var editor = assertion("editor", now);
        for (var first : List.of("reader", "editor")) {
            var xml = """
                <p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"
                    xmlns="urn:oasis:names:tc:SAML:2.0:assertion"
                    ID="_response_%s" Version="2.0" IssueInstant="%s" Destination="%s">
                  <Issuer>%s</Issuer>
                  <p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>
                  %s
                </p:Response>
                """.formatted(first, now, ACS, IDP, first.equals("reader") ? reader + editor : editor + reader);
            var response = (Response) XMLObjectSupport.unmarshallFromReader(
                    XMLObjectProviderRegistrySupport.getParserPool(), new StringReader(xml));
            SignatureSupport.signObject(response, signing);
            var signed = SerializeSupport.nodeToString(response.getDOM());
            var token = new Saml2AuthenticationToken(registration, signed);
            var session = ((Saml2AssertionAuthentication) provider.authenticate(token)).getCredentials();
            if (!List.of(first).equals(session.getAttribute("role"))
                    || !List.of("session-" + first).equals(session.getSessionIndexes())) {
                throw new AssertionError(session.getAttributes() + " " + session.getSessionIndexes());
            }
            System.out.println(now + " " + session.getAttributes() + " " + session.getSessionIndexes());
            Files.writeString(Path.of(first + "-first.xml"), signed);
        }
    }
}
