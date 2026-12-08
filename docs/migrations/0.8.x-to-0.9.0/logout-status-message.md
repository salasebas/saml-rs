# Send logout status messages with visible text

This upgrade changes how Single Logout responses carry a status message. No
signature changes.

## A logout status message needs visible text

`RespondSlo::status_message` with only spaces, tabs, carriage returns, and
line feeds now makes `respond_slo` and `respond_slo_refusal` on either role
return `SamlError::Invalid`. Before, the response carried that text. An empty
string now leaves `StatusMessage` out. Before, the response carried an empty
`StatusMessage`.

To upgrade, leave the status message unset when you have no text.
