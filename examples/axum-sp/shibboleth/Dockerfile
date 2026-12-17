FROM tomcat:11-jdk21@sha256:7f8a0c39c6f4d3c9105b186ca8e80866c8d83db58353d67c135c7bcfca35148d
ADD --checksum=sha256:ab24334cddbd155f72af1ec8d5285f9cdcf092da4228c46504a585759dea1468 https://shibboleth.net/downloads/identity-provider/5.3.0/shibboleth-identity-provider-5.3.0.tar.gz /tmp/idp.tar.gz
RUN mkdir /dist && tar xf /tmp/idp.tar.gz -C /dist --strip-components=1 && \
    /dist/bin/install.sh --noPrompt -t /opt/shibboleth-idp -h localhost \
    -e https://localhost:8447/idp --scope example.org -kp password -sp password

WORKDIR /opt/shibboleth-idp
RUN cp war/idp.war "$CATALINA_HOME/webapps/" && \
    sed -i '/<Service name="Catalina">/a\    <Connector port="8447" SSLEnabled="true" scheme="https" secure="true"><SSLHostConfig><Certificate certificateKeystoreFile="/opt/shibboleth-idp/credentials/idp-backchannel.p12" certificateKeystorePassword="password" /></SSLHostConfig></Connector>' "$CATALINA_HOME/conf/server.xml" && \
    sed -i 's|https://localhost/idp|https://localhost:8447/idp|g; s|SOAP/Redirect/SLO|Redirect/SLO|' metadata/idp-metadata.xml && \
    sed -i 's|<ref bean="shibboleth.LDAPValidator" />|<bean parent="shibboleth.HTPasswdValidator" p:resource="%{idp.home}/credentials/demo.htpasswd" />|' conf/authn/password-authn-config.xml && \
    sed -i 's/SAML2TransientGenerator/SAML2PersistentGenerator/' conf/saml-nameid.xml && \
    echo 'idp.nameid.saml2.default = urn:oasis:names:tc:SAML:2.0:nameid-format:persistent' >> conf/saml-nameid.properties && \
    echo 'idp.persistentId.sourceAttribute = uid' >> conf/saml-nameid.properties && \
    echo 'idp.persistentId.salt = test-only-persistent-id-salt' >> credentials/secrets.properties && \
    sed -i 's|<ref bean="SAML2.SSO" />|<bean parent="SAML2.SSO" p:encryptAssertions="false" p:signResponses="true" />|' conf/relying-party.xml && \
    sed -i '/^<\/MetadataProvider>/i\    <MetadataProvider id="axum" indexesRef="ArtifactIndices" xsi:type="FilesystemMetadataProvider" metadataFile="%{idp.home}/metadata/sp.xml" />' conf/metadata-providers.xml
COPY demo.htpasswd credentials/
COPY attribute-filter.xml conf/
RUN sed -i '/<\/md:IDPSSODescriptor>/i\        <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="https://localhost:8447/idp/profile/SAML2/Artifact/SSO" />' metadata/idp-metadata.xml
RUN sed -i '/<\/beans>/i\    <util:list id="ArtifactIndices"><ref bean="shibboleth.Metadata.Index.SAMLArtifact" /></util:list>' conf/global.xml
