use super::*;

#[test]
fn finish_slo_accepts_a_soap_logout_response_destination_that_is_not_an_http_url(
) -> Result<(), Box<dyn std::error::Error>> {
    for receiver_role in LOCAL_SLO_ROLES {
        let completed = finish_custom_logout_response(
            receiver_role,
            LogoutBinding::Soap,
            Some("urn:example:sp"),
            ResponseProtection::Signed,
            validation(),
        )?;
        assert_eq!(
            completed.response().destination(),
            None,
            "{receiver_role:?}"
        );
    }
    Ok(())
}
