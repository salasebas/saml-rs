"use strict";

const { readFileSync } = require("node:fs");
const { Strategy } = require("@node-saml/passport-saml");

const issuer = "https://sp.example.com/metadata";
const strategy = new Strategy(
  {
    issuer,
    callbackUrl: "https://sp.example.com/acs",
    entryPoint: "https://idp.example.com/sso/post",
    logoutUrl: "https://idp.example.com/slo/redirect",
    idpCert: readFileSync("tests/fixtures/key/idp/cert.cer", "utf8"),
    privateKey: readFileSync("tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem", "utf8"),
    signatureAlgorithm: "sha256",
  },
  () => {},
);

const user = {
  nameID: "pairwise-alice",
  nameIDFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
  nameQualifier: "https://idp.example.com/metadata",
  spNameQualifier: issuer,
  sessionIndex: "_node_session",
};

strategy.logout({ user }, (error, url) => {
  if (error) throw error;
  console.log(new URL(url).search.slice(1));
});
