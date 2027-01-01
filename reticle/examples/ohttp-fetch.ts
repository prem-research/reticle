import { AttestedHttp, ClientBuilder } from "../pkg/reticle";

const [, , gatewayUrl, backendUrl] = Bun.argv;
if (!gatewayUrl || !backendUrl) {
    throw new Error("Usage: bun reticle/examples/ohttp-fetch.ts <gateway-url> <backend-url>");
}

const client = await new ClientBuilder(gatewayUrl).build();
const attestation = await client.attest();
const ohttpFetch = new AttestedHttp(attestation).fetch_client();

const response = await ohttpFetch(backendUrl);
console.log(response.status, await response.text());
