import { once } from "node:events";
import { readFileSync } from "node:fs";
import { connect } from "node:net";
import { createServer } from "node:tls";

const host = "127.0.0.1";
const contract = process.argv[4] === "--contract";
const offset = contract ? Number(process.env.SAML_CONTRACT_OFFSET ?? 0) : 0;
const options = {
  key: readFileSync(process.argv[2]),
  cert: readFileSync(process.argv[3]),
};

async function forward(port: number) {
  const server = createServer(options, (client) => {
    const upstream = connect({ host, port });
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
    client.on("close", () => upstream.destroy());
    upstream.on("close", () => client.destroy());
    client.pipe(upstream).pipe(client);
  });
  server.listen(contract ? port + 10000 : 0, host);
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected a TCP listener");
  return `https://${host}:${address.port}`;
}

const urls = await Promise.all([forward(3100 + offset), forward(3101 + offset)]);
process.stdout.write(urls.join(" ") + "\n");
