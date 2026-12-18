use super::dom::Element;

pub(crate) fn saml_signature_candidates<N, A>(
    root: &Element<N, A>,
) -> impl Iterator<Item = &Element<N, A>> {
    root.children_named("Signature").chain(
        root.children_named("Assertion")
            .flat_map(|assertion| assertion.children_named("Signature")),
    )
}
