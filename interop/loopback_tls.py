import subprocess
from pathlib import Path


def certificate(directory: Path, name: str, san: str, usage: str) -> tuple[str, str]:
    cert = str(directory / f"{name}.pem")
    key = str(directory / f"{name}.key")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-days",
            "1",
            "-subj",
            f"/CN={name}",
            "-addext",
            f"subjectAltName={san}",
            "-addext",
            f"extendedKeyUsage={usage}",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
    )
    return cert, key
