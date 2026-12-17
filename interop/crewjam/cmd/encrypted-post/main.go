package main

import (
	"crypto/tls"
	"encoding/base64"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

func main() {
	const keys = "../../tests/fixtures/key/"
	pair, err := tls.LoadX509KeyPair(keys+"idp/cert.cer", keys+"idp/provider_matrix_privkey.pkcs8.pem")
	if err != nil {
		log.Fatal(err)
	}
	spPair, err := tls.LoadX509KeyPair(keys+"sp/cert.unencrypted.pkcs8.cer", keys+"sp/privkey.unencrypted.pkcs8.pem")
	if err != nil {
		log.Fatal(err)
	}
	sp := saml.ServiceProvider{
		EntityID:    "https://sp.example.com/metadata",
		Certificate: spPair.Leaf,
		AcsURL:      url.URL{Scheme: "https", Host: "sp.example.com", Path: "/acs/post"},
	}
	metadata := sp.Metadata()
	now := time.Unix(1797465880, 0).UTC()
	enc := xmlenc.OAEP_SHA256()
	enc.BlockCipher = xmlenc.AES256GCM
	idp := saml.IdentityProvider{
		MetadataURL:        url.URL{Scheme: "https", Host: "idp.example.com", Path: "/metadata"},
		Key:                pair.PrivateKey,
		Certificate:        pair.Leaf,
		Clock:              dsig.NewFakeClockAt(now),
		SignatureMethod:    dsig.RSASHA256SignatureMethod,
		AssertionEncrypter: enc,
	}
	req := saml.IdpAuthnRequest{
		IDP:                     &idp,
		Now:                     now,
		HTTPRequest:             &http.Request{},
		ServiceProviderMetadata: metadata,
		SPSSODescriptor:         &metadata.SPSSODescriptors[0],
		ACSEndpoint:             &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: sp.AcsURL.String()},
	}
	session := saml.Session{
		ID:         "session",
		Index:      "index",
		CreateTime: now,
		ExpireTime: now.Add(time.Hour),
		NameID:     "alice-42",
		Groups:     []string{"member", "staff"},
	}
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(&req, &session); err != nil {
		log.Fatal(err)
	}
	form, err := req.PostBinding()
	if err != nil {
		log.Fatal(err)
	}
	xml, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("../../tests/fixtures/interop/crewjam-0.6.3/response.xml", xml, 0644); err != nil {
		log.Fatal(err)
	}
}
