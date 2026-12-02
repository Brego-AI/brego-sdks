// Type-checked against the built package (dist), as a consumer sees it, by
// the "Built package types" step of .github/workflows/partner-sdks.yaml.
import { BregoPartnerClient } from "../../dist/index.js";
import type { components } from "../../dist/index.js";

type ConnectionInfo = components["schemas"]["ConnectionInfo"];

export const connectionOrganization = async (
  client: BregoPartnerClient,
  accessToken: string,
): Promise<string> => {
  const connection: ConnectionInfo = await client.getConnection(accessToken);
  return connection.organization.organizationId;
};
