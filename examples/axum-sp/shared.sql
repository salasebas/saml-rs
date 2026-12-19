CREATE TABLE tenants (
    tenant text PRIMARY KEY,
    base_url text NOT NULL,
    issuer text NOT NULL,
    metadata text NOT NULL
);

CREATE TABLE sessions (
    tenant text REFERENCES tenants,
    id text,
    issuer text NOT NULL,
    subject text NOT NULL,
    expires timestamptz NOT NULL,
    PRIMARY KEY (tenant, id)
);
