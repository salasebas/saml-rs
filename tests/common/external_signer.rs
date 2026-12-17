pub(crate) fn sign(data: &[u8]) -> Result<Vec<u8>, bergshamra::Error> {
    let key = bergshamra::keys::loader::load_pem_auto(
        include_bytes!("../fixtures/key/sp/privkey.unencrypted.pkcs8.pem"),
        None,
    )?;
    let algorithm =
        bergshamra::crypto::sign::from_uri("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")?;
    algorithm.sign(
        &key.to_signing_key()?
            .ok_or_else(|| bergshamra::Error::Key("missing fixture key".into()))?,
        data,
    )
}
