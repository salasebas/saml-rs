export const axumSpCommand = process.env.SAML_RS_AXUM_ADAPTER === "1"
  ? "cargo run --locked -p axum-sp --features adapter"
  : "cargo run --locked -p axum-sp";
