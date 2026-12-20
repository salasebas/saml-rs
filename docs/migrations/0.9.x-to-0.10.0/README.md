# How to upgrade from 0.9 to 0.10

For `saml-rs` and `opensaml`, see how to [update deprecated attribute
lookups and handle the new errors](attribute-lookups.md).

## Check redistribution terms

`saml-rs` and `opensaml` now use [MPL-2.0](../../../LICENSE). If you distribute
binaries, tell recipients how to obtain the covered source, including your
changes to covered files. Preserve the [prior MIT notice](../../../LICENSE-MIT).
Separate files containing no MPL code can keep their own license. See
[Mozilla's distribution FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/).

## Service provider requests

[Send an entity NameID without qualifiers](entity-name-id.md) for logout and
name identifier management.

## Enhanced Client/Proxy login

If you kept an ECP endpoint on 0.8, [move it to the PAOS operations](paos.md).
Browser login requires no change.
