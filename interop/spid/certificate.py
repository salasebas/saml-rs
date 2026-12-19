from pathlib import Path

from spid_compliant_certificates.generator.generate import gen_private_key, gen_self_signed

if __name__ == "__main__":
    gen_self_signed(
        gen_private_key(2048, Path("/tmp/public.key")),
        {
            "sector": "public",
            "common_name": "Comune di Esempio",
            "org_name": "Comune di Esempio",
            "org_id": "PA:IT-testpa",
            "entity_id": "https://localhost/saml/metadata",
            "locality_name": "Roma",
            "days": 1,
        },
        {"md_alg": "sha256", "crt_out": "/tmp/public.crt"},
    )
