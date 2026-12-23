// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Cypher for the built-in identity analyses (server-side).
import { readGraph } from "./db";
import { GraphPayload } from "./graph";
import { IdentityInBuiltAnalysis } from "./identity";

// Domain Admins = the group whose SID ends with RID 512 (name is localised).
const DA = "g.objectid ENDS WITH '-512'";

// Edge types an attacker can traverse (BloodHound semantics).
export const ATTACK_EDGES = [
  "MemberOf", "AdminTo", "HasSession", "GenericAll", "GenericWrite", "WriteDacl",
  "WriteOwner", "Owns", "ForceChangePassword", "AddMember", "AllExtendedRights",
  "AddSelf", "CanRDP", "CanPSRemote", "ExecuteDCOM", "AllowedToDelegate",
  "AllowedToAct", "ReadLAPSPassword", "ReadGMSAPassword", "DCSync", "SQLAdmin",
  "HasSIDHistory", "AddKeyCredentialLink", "WriteSPN", "AddAllowedToAct",
  // Entra ID (AzureHound), and the AD user ↔ Entra user link: on-prem to cloud.
  "AZMemberOf", "AZOwns", "AZHasRole", "AZRunsAs", "SyncedToEntraUser",
  // AWS: group membership, role assumption, an instance's role; a scanned host or agent machine that is an EC2 instance.
  "AWSMemberOf", "AWSCanAssume", "AWSInstanceRole", "CLOUD_INSTANCE",
  // Azure RBAC on subscriptions, resource groups and resources, and a VM's managed identity.
  "AZOwner", "AZContributor", "AZUserAccessAdministrator", "AZVMContributor", "AZKeyVaultContributor", "AZVMAdminLogin",
  "AZManagedIdentity",
  // GCP IAM on organizations, folders, projects and service accounts, and an instance's service account.
  "GCPOwner", "GCPEditor", "GCPIAMAdmin", "GCPCanImpersonate", "GCPRunsAs",
].join("|");

const QUERIES: Record<IdentityInBuiltAnalysis, string> = {
  find_all_domain_admins: `
    MATCH p = (n:User)-[:MemberOf *1..6]->(g:Group) WHERE ${DA}
    RETURN p`,
  shortest_path_to_domain_admins: `
    MATCH (g:Group) WHERE ${DA}
    MATCH p = (u:User {enabled: true})-[:${ATTACK_EDGES} *BFS ..12]->(g)
    RETURN p ORDER BY size(relationships(p)) ASC LIMIT 500`,
  users_with_dcsync: `
    MATCH p = (u)-[:MemberOf *0..3]->(x)-[:DCSync|GetChangesAll]->(d:Domain)
    WHERE u:User OR u:Computer
    RETURN p LIMIT 500`,
  kerberoastable_to_da: `
    MATCH (g:Group) WHERE ${DA}
    MATCH p = (u:User {hasspn: true})-[:${ATTACK_EDGES} *BFS ..12]->(g)
    WHERE coalesce(u.enabled, true) AND NOT u.name STARTS WITH 'KRBTGT@'
    RETURN p LIMIT 500`,
  domain_admin_sessions: `
    MATCH (g:Group) WHERE ${DA}
    MATCH p1 = (c:Computer)-[:HasSession]->(u:User)
    MATCH p2 = (u)-[:MemberOf *1..6]->(g)
    RETURN p1, p2 LIMIT 500`,
  asrep_roastable: `
    MATCH (u:User {dontreqpreauth: true})
    OPTIONAL MATCH p = (u)-[:MemberOf]->(:Group)
    RETURN u, p`,
  unconstrained_delegation: `
    MATCH (n) WHERE (n:Computer OR n:User) AND n.unconstraineddelegation = true
    OPTIONAL MATCH p = (n)-[:MemberOf]->(:Group)
    RETURN n, p`,
  privileged_pwd_never_expires: `
    MATCH (u:User {admincount: true, pwdneverexpires: true})
    OPTIONAL MATCH p = (u)-[:MemberOf]->(:Group)
    RETURN u, p`,
};

export function runIdentityAnalysis(id: IdentityInBuiltAnalysis): Promise<GraphPayload> {
  return readGraph(QUERIES[id]);
}
