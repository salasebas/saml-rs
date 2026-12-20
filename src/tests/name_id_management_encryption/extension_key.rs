use super::*;
use crate::tests::typed_sso::with_extension_key;

#[test]
fn signed_redirect_resolves_both_identifier_keys_in_extensions() -> TestResult {
    let sp = sp()?;
    let idp = idp()?;
    let change = NameIdChange::NewId("alice-2".into());
    let started = idp.start_name_id_management_redirect(
        &sp_descriptor(&sp)?,
        &alice(),
        &change,
        encrypted(),
    )?;
    let xml = redirect_message_xml(&started.outbound)?;
    let (current, new) = encrypted_identifier_and_new_value(&xml)?;
    let (key, current) = with_extension_key(current)?;
    let (new_key, new) = with_extension_key(new)?;
    let new_key = new_key.replace("_peer_key", "_new_key");
    let new = new.replace("_peer_key", "_new_key");
    let content = format!("<samlp:Extensions>{key}{new_key}</samlp:Extensions>{current}{new}");
    let NameIdManagementReceipt::Request(request) = sp.receive_name_id_management_redirect(
        &idp_descriptor(&idp)?,
        idp_request_input(&content)?,
        ReceiveNameIdManagement::new(),
        validation(),
    )?
    else {
        return Err("the request with keys in Extensions was refused".into());
    };
    assert_eq!(request.message().name_id(), &alice());
    assert_eq!(request.message().change(), &change);
    Ok(())
}
