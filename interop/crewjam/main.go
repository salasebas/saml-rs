package main

import (
	"crypto"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/russellhaering/goxmldsig"
)

type registry struct{ sp saml.EntityDescriptor }

func (r registry) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if id != r.sp.EntityID {
		return nil, os.ErrNotExist
	}
	return &r.sp, nil
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	const binding = saml.HTTPPostSimpleSignBinding
	const keys = "../../tests/fixtures/key/"
	data, err := io.ReadAll(os.Stdin)
	check(err)
	input, err := url.ParseQuery(string(data))
	check(err)
	var peer saml.EntityDescriptor
	check(xml.Unmarshal([]byte(input.Get("metadata")), &peer))
	state := input.Get("state")
	id := input.Get("id")
	fields := input
	fields.Del("metadata")
	fields.Del("state")
	fields.Del("id")
	if os.Args[1] != "start" && (fields.Get("RelayState") != state || fields.Get("Signature") == "" || fields.Get("SigAlg") != dsig.RSASHA256SignatureMethod) {
		log.Fatal("unexpected SimpleSign controls")
	}
	if os.Args[1] == "answer" {
		key, err := tls.LoadX509KeyPair(keys+"idp/cert.cer", keys+"idp/provider_matrix_privkey.pkcs8.pem")
		check(err)
		idp := saml.IdentityProvider{
			Key:                     key.PrivateKey,
			Certificate:             key.Leaf,
			MetadataURL:             url.URL{Scheme: "https", Host: "idp.example.org", Path: "/metadata"},
			SSOURL:                  url.URL{Scheme: "https", Host: "idp.example.org", Path: "/sso"},
			ServiceProviderProvider: registry{peer},
			WantAuthnRequestsSigned: true,
		}
		req, err := saml.NewIdpAuthnRequest(&idp, post(idp.SSOURL, fields))
		check(err)
		check(req.Validate())
		if req.RelayState != state || req.Request.ID != id {
			log.Fatal("request mismatch")
		}
		check(saml.DefaultAssertionMaker{}.MakeAssertion(req, &saml.Session{ID: "session", NameID: "alice", CreateTime: time.Now()}))
		form, err := req.SimpleSignBinding()
		check(err)
		fmt.Print(url.Values{"SAMLResponse": {form.SAMLResponse}, "RelayState": {form.RelayState}, "SigAlg": {form.SigAlg}, "Signature": {form.Signature}}.Encode())
		return
	}
	key, err := tls.LoadX509KeyPair(keys+"sp/cert.unencrypted.pkcs8.reissued.cer", keys+"sp/privkey.unencrypted.pkcs8.pem")
	check(err)
	sp := saml.ServiceProvider{
		Key:                              key.PrivateKey.(crypto.Signer),
		Certificate:                      key.Leaf,
		EntityID:                         "https://sp.example.org/metadata",
		AcsURL:                           url.URL{Scheme: "https", Host: "sp.example.org", Path: "/acs"},
		IDPMetadata:                      &peer,
		SignatureMethod:                  dsig.RSASHA256SignatureMethod,
		AssertionConsumerServiceBindings: []string{binding},
		IgnoreCertificateExpiry:          true,
	}
	switch os.Args[1] {
	case "start":
		req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(binding), binding, binding)
		check(err)
		form, err := req.SimpleSign(state, &sp)
		check(err)
		var body struct {
			Inputs []struct {
				Name  string `xml:"name,attr"`
				Value string `xml:"value,attr"`
			} `xml:"input"`
		}
		check(xml.Unmarshal(form, &body))
		values := url.Values{}
		for _, field := range body.Inputs {
			if field.Name != "" {
				values.Add(field.Name, field.Value)
			}
		}
		fmt.Println(req.ID)
		fmt.Print(values.Encode())
	case "finish":
		assertion, err := sp.ParseResponse(post(sp.AcsURL, fields), []string{id})
		check(err)
		if assertion.Subject.NameID.Value != "alice" || assertion.Signature == nil {
			log.Fatal("expected signed assertion for alice")
		}
	default:
		log.Fatal("unknown operation")
	}
}

func post(endpoint url.URL, fields url.Values) *http.Request {
	req := httptest.NewRequest(http.MethodPost, endpoint.String(), strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	check(req.ParseForm())
	return req
}
