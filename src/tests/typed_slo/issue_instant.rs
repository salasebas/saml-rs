use super::*;

#[test]
fn receive_slo_reads_a_logout_request_issued_in_a_leap_second_or_with_whitespace(
) -> Result<(), Box<dyn std::error::Error>> {
    for (issue_instant, read) in [
        ("2024-01-01T00:00:60Z", "2024-01-01T00:00:60Z"),
        (" \t\n\r2000-01-01T00:00:00Z \t\n\r", "2000-01-01T00:00:00Z"),
        (
            "&#x9;&#xA;&#xD;2000-01-01T00:00:00Z&#x20;&#x9;",
            "2000-01-01T00:00:00Z",
        ),
    ] {
        let xml = logout_request_xml(
            "_issue_instant",
            SP_ENTITY_ID,
            Some(LocalSloRole::Idp.endpoint(LogoutBinding::Redirect)),
        )
        .replace(
            r#"IssueInstant="2000-01-01T00:00:00Z""#,
            &format!(r#"IssueInstant="{issue_instant}""#),
        );

        let received = receive_crafted_logout_request(
            &xml,
            LogoutBinding::Redirect,
            LocalSloRole::Idp,
            RequestProtection::Signed,
            validation(),
        )?;
        assert_eq!(
            received.message().issue_instant().as_str(),
            read,
            "{issue_instant:?}"
        );
    }
    Ok(())
}
