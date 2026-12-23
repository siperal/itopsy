// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/** English texts of the findings in lib/findings.ts. */

const plural = (n: number, w: string) =>
  `${n} ${n === 1 ? w : /[^aeiou]y$/.test(w) ? w.slice(0, -1) + "ies" : w + "s"}`;
/** Verb agreeing with a count: vb(1, "is", "are") → "is". */
const vb = (n: number, one: string, many: string) => (n === 1 ? one : many);

export const findingsEn = {
  /** "ALICE on SQL01": a user logged on to a computer. */
  userOn: (user: string, computer: string) => `${user} on ${computer}`,

  vuln: {
    upgrade: (pkg: string, version: string, fix: string) =>
      `Upgrade ${pkg} ${version} → ${fix}`,
    noFix: (pkg: string, version: string) => `No fix yet for ${pkg} ${version}`,
    summary: (n: number, ids: string) =>
      `${plural(n, "known vulnerability")} (${ids}). `,
    kev: " Listed in CISA KEV: exploited in the wild.",
    fixSteps: (pkg: string, fixes: string[]) => [
      `Upgrade ${pkg} to ${fixes.join(" or ")} (or later) and rebuild / redeploy the affected application.`,
      "Re-run the agent (syft + grype) to confirm the finding is gone.",
    ],
    noFixSteps: [
      "No upstream fix is available yet: limit exposure of the affected service (network policy, WAF, feature flags).",
      "Track the advisory and replace the dependency if it is unmaintained.",
    ],
  },
  smbSigning: {
    title: "SMB signing not required",
    summary: (hosts: number) =>
      `${plural(hosts, "host")} accept${hosts === 1 ? "s" : ""} unsigned SMB sessions, so captured NTLM authentications can be relayed to ${hosts === 1 ? "it" : "them"} (NTLM relay).`,
    onPath: " Domain Admins have sessions on some of these machines: relaying an administrator's authentication there exposes those credentials.",
    remediation: [
      "Require SMB signing on servers and clients (Group Policy: \"Microsoft network server: Digitally sign communications (always)\").",
      "Disable NTLM where possible, and enable Extended Protection for Authentication on services that still use it.",
    ],
  },
  controls: {
    evidence: (computer: string, laps: boolean, signing: string) =>
      `${computer}: LAPS ${laps ? "yes" : "no"}, SMB signing ${signing || "unknown"}`,
    weak: " Some of these computers have neither LAPS nor required SMB signing, which makes taking them over, and the credentials in memory, easier.",
    lapsOnPath: " Domain Admins log on to some of these computers.",
  },
  ai: {
    services: {
      ray: {
        title: "Ray dashboard or job API reachable",
        why: "Ray's job API runs arbitrary code by design and has no authentication; exposed clusters have been mass-exploited (ShadowRay).",
        fix: [
          "Bind the Ray dashboard (8265) to localhost or put it behind an authenticating proxy.",
          "Allow access only from the hosts that submit jobs, and check the cluster for unknown jobs.",
        ],
      },
      ollama: {
        title: "Ollama API reachable without authentication",
        why: "Anyone who reaches it can run, pull, copy or delete models and use the GPU.",
        fix: [
          "Bind Ollama to localhost (OLLAMA_HOST=127.0.0.1) or put it behind a proxy that requires authentication.",
          "Allow port 11434 only from the applications that need it.",
        ],
      },
      jupyter: {
        title: "Jupyter notebook server reachable",
        why: "A notebook server is a remote shell: a missing or weak token gives code execution as the notebook user.",
        fix: [
          "Require a token or password, and serve it over TLS behind a proxy.",
          "Restrict access to the users who need it; prefer JupyterHub with single sign-on.",
        ],
      },
      llmApi: {
        title: "LLM inference APIs on the network",
        why: "Inference servers (vLLM, TGI, llama.cpp, LiteLLM…) often run without authentication: anyone can use the models, read prompts in logs or exhaust the GPU.",
        fix: [
          "Require an API key or put the server behind an authenticating gateway.",
          "Allow access only from the applications that call it.",
        ],
      },
      mlflow: {
        title: "MLflow tracking server reachable",
        why: "MLflow has no authentication by default and has had path traversal and remote code execution flaws; it holds models and experiment data.",
        fix: [
          "Enable MLflow authentication or put it behind an authenticating proxy.",
          "Keep MLflow up to date and restrict access to the ML team.",
        ],
      },
      mlUi: {
        title: "ML demo interfaces reachable (Gradio / ComfyUI / Streamlit)",
        why: "Demo UIs are rarely hardened: they expose models, uploaded files and sometimes the file system.",
        fix: [
          "Add authentication, or bind them to localhost and reach them through a VPN or proxy.",
          "Remove demo apps that are no longer used.",
        ],
      },
      vectorDb: {
        title: "Vector databases reachable",
        why: "Vector stores (Qdrant, Milvus, Chroma, Weaviate) often run without authentication and hold embedded copies of internal documents.",
        fix: [
          "Enable API keys or authentication, and TLS.",
          "Allow access only from the applications that use them.",
        ],
      },
    } as Record<string, { title: string; why: string; fix: string[] }>,
    vulnerable: {
      title: (n: number) => `${n} AI/ML ${n === 1 ? "package has" : "packages have"} serious vulnerabilities`,
      summary:
        "AI frameworks and SDKs load models, run tools and handle untrusted prompts: their vulnerabilities often lead to code execution. These packages are also listed under Vulnerability.",
      remediation: [
        "Upgrade the packages listed below, starting with those in CISA KEV.",
        "Load models only from trusted sources, and prefer safetensors over pickle-based formats.",
      ],
    },
    inventory: {
      title: (pkgs: number, devices: number) => `AI software on ${devices} ${devices === 1 ? "device" : "devices"} (${pkgs} ${pkgs === 1 ? "package" : "packages"})`,
      summary:
        "An inventory of AI/ML frameworks, LLM SDKs, MCP libraries and vector store clients found in SBOMs. Check that each use is known and approved.",
      remediation: [
        "Confirm that these applications are approved and that their data flows (prompts, documents, API keys) are known.",
        "Keep AI SDKs in the regular dependency update process.",
      ],
    },
  },
  vex: {
    title: (n: number) => `${n} vulnerability ${n === 1 ? "match" : "matches"} suppressed by VEX`,
    summary:
      "VEX statements mark these matches as not affected or fixed, so they are left out of the other findings. Review them when the software or the statements change.",
    remediation: [
      "Check that each statement still holds for the version you run.",
      "To bring a match back, import a newer VEX statement with status affected or under_investigation.",
    ],
    status: {
      not_affected: "not affected",
      fixed: "fixed",
      affected: "affected",
      under_investigation: "under investigation",
    } as Record<string, string>,
    underInvestigation: " · VEX: under investigation",
  },
  lowVulns: {
    title: (n: number) =>
      `Patch ${plural(n, "package")} with low-severity vulnerabilities`,
    summary:
      "Low or negligible risk on their own, but worth folding into regular dependency updates.",
    remediation: [
      "Schedule routine dependency updates (Renovate / Dependabot) for these packages.",
    ],
  },

  services: {
    shell: {
      title: "Clear-text remote shells exposed (Telnet / r-services)",
      why: "Credentials and sessions travel unencrypted and can be sniffed or hijacked.",
      fix: [
        "Disable telnet / r-services and use SSH with key authentication.",
        "Block TCP 23 and 512-514 at the network edge.",
      ],
    },
    ftp: {
      title: "Unencrypted file transfer (FTP / TFTP)",
      why: "FTP sends credentials in clear text; TFTP has no authentication at all.",
      fix: [
        "Replace with SFTP / FTPS or HTTPS uploads.",
        "If FTP must stay, disable anonymous login and restrict source networks.",
      ],
    },
    datastore: {
      title: "Data stores / daemons reachable without a gateway",
      why: "Redis, Elasticsearch, MongoDB, Memcached and the Docker API are frequently deployed without authentication.",
      fix: [
        "Bind these services to localhost or a private segment.",
        "Enable authentication / TLS and firewall the ports.",
      ],
    },
    database: {
      title: "Databases directly reachable on the network",
      why: "Direct database exposure widens the attack surface for credential stuffing and exploits.",
      fix: [
        "Allow database ports only from application servers.",
        "Enforce TLS and strong, rotated credentials.",
      ],
    },
    remote: {
      title: "Remote desktop / remote management exposed",
      why: "RDP, VNC and WinRM are prime targets for brute force and lateral movement.",
      fix: [
        "Expose remote management only via VPN or a bastion host.",
        "Require NLA / MFA and lock out repeated failures.",
      ],
    },
    smb: {
      title: "SMB file sharing exposed",
      why: "SMB is used for lateral movement and relay attacks (and historically wormable exploits).",
      fix: [
        "Disable SMBv1, require SMB signing.",
        "Restrict TCP 139/445 to the hosts that need it.",
      ],
    },
    snmp: {
      title: "SNMP exposed",
      why: "SNMP v1/v2c uses clear-text community strings that often stay at defaults (public / private).",
      fix: [
        "Move to SNMPv3 with authPriv.",
        "Change default community strings and restrict sources.",
      ],
    },
  },
  serviceSummary: (services: number, hosts: number, why: string) =>
    `${plural(services, "service")} on ${plural(hosts, "host")}. ${why}`,
  unidentified: {
    title: "Services without version fingerprint",
    summary: (n: number) =>
      `${plural(n, "open port")} could not be fingerprinted, so ${vb(n, "it", "they")} cannot be matched against vulnerability data.`,
    remediation: [
      "Run the agent with nmap service detection (-sV) from a host that can reach these ports.",
      "Close ports that are not needed.",
    ],
  },

  dcsync: {
    title: "Principals able to DCSync the domain",
    summary: (n: number) =>
      `${plural(n, "principal")} can replicate directory secrets (all password hashes, including krbtgt).`,
    remediation: [
      "Remove 'Replicating Directory Changes (All)' rights from every principal that is not a domain controller or a vetted sync account.",
      "Monitor event 4662 with the DS-Replication GUIDs for unexpected replication.",
    ],
  },
  kerberoast: {
    title: "Kerberoastable accounts",
    summary: (n: number) =>
      `${plural(n, "enabled user")} with an SPN: anyone in the domain can request a ticket and crack the password offline.`,
    withPath: (withPath: number, total: number) =>
      ` ${withPath === total && withPath > 1 ? "All" : withPath} of them ${vb(withPath, "has", "have")} a path to Domain Admins.`,
    remediation: [
      "Move services to group Managed Service Accounts (gMSA) with automatic 120-character passwords.",
      "Otherwise set 25+ character random passwords and enforce AES-only Kerberos encryption.",
      "Remove unnecessary SPNs and privileges from service accounts.",
    ],
  },
  asrep: {
    title: "AS-REP roastable accounts (pre-authentication disabled)",
    summary: (n: number) =>
      `${plural(n, "account")} ${vb(n, "does", "do")} not require Kerberos pre-authentication, so ${vb(n, "its hash", "their hashes")} can be requested without credentials.`,
    remediation: [
      "Enable 'Do not require Kerberos preauthentication' = off for these accounts.",
      "Rotate their passwords afterwards.",
    ],
  },
  unconstrained: {
    title: "Unconstrained delegation on non-DC computers",
    summary: (n: number) =>
      `${plural(n, "computer")} ${vb(n, "caches", "cache")} the TGT of every user that authenticates to ${vb(n, "it", "them")}; compromise yields those identities (printer-bug / coercion).`,
    remediation: [
      "Switch to constrained or resource-based constrained delegation.",
      "Add privileged accounts to 'Protected Users' and mark them 'sensitive and cannot be delegated'.",
    ],
  },
  daSessions: {
    title: "Domain Admin sessions on member computers",
    summary: (computers: number) =>
      `Domain Admins are logged on to ${plural(computers, "computer")}. Anyone with local admin there can steal their credentials.`,
    remediation: [
      "Adopt a tiered admin model: Domain Admins only log on to domain controllers / PAWs.",
      "Use separate, least-privileged accounts for daily work.",
    ],
  },
  aws: {
    rootMfa: {
      title: "AWS root user without MFA",
      summary: (n: number) =>
        `The root user of ${plural(n, "AWS account")} has no multi-factor authentication. The root user can do anything in the account, including closing it, and no policy can restrict it.`,
      remediation: [
        "Enable MFA on the root user, preferably a hardware security key, and keep it in a safe place.",
        "Do not use the root user for daily work; sign in with IAM Identity Center or IAM roles instead.",
      ],
    },
    rootKeys: {
      title: "AWS root user has access keys",
      summary: (n: number) =>
        `The root user of ${plural(n, "AWS account")} has access keys. A leaked root key gives full, unrestricted control of the account without MFA.`,
      remediation: ["Delete the root user's access keys (IAM console, Security credentials of the root user).", "Use roles with short-lived credentials for automation."],
    },
    consoleNoMfa: {
      title: "IAM users sign in to the console without MFA",
      summary: (n: number) => `${plural(n, "IAM user")} ${vb(n, "has", "have")} a console password but no MFA device. A phished or reused password is enough to sign in.`,
      remediation: [
        "Require MFA for every console user, and enforce it with a policy that denies actions without aws:MultiFactorAuthPresent.",
        "Better: move people to IAM Identity Center (SSO) and remove IAM user passwords.",
      ],
    },
    oldKeys: {
      title: "Access keys older than 90 days",
      summary: (n: number) => `${plural(n, "active access key")} ${vb(n, "is", "are")} older than 90 days. Long-lived keys end up in scripts, CI logs and laptops.`,
      remediation: ["Rotate the keys, or better, replace them with roles (OIDC for CI, instance or task roles for workloads).", "Delete keys nobody uses."],
      entry: (user: string, days: number) => `${user}: key ${days} days old`,
    },
    unused: {
      title: "Unused AWS credentials",
      summary: (n: number) => `${plural(n, "password or access key")} ${vb(n, "has", "have")} not been used for 90 days or more, but still work.`,
      remediation: ["Disable or delete credentials unused for 90 days.", "Review the IAM users they belong to; remove users who left."],
      entry: (user: string, what: "password" | "key", days: number) => `${user}: ${what === "key" ? "access key" : "console password"} unused for ${days} days`,
    },
    privilegedUsers: {
      title: "IAM users with administrator access",
      summary: (n: number) =>
        `${plural(n, "IAM user")} ${vb(n, "has", "have")} administrator access, or IAM rights that lead to it. Long-lived user credentials with these rights are the most valuable keys in the account.`,
      remediation: [
        "Give administrators roles they assume (with MFA) instead of permanent rights on IAM users.",
        "Replace IAM permissions such as iam:CreatePolicyVersion or iam:Attach*Policy on * with narrow ones.",
      ],
      entry: (user: string, admin: boolean, via: string) => `${user}: ${admin ? "administrator" : "can escalate to administrator"}${via ? ` (${via})` : ""}`,
    },
    trustAnyone: {
      title: "IAM roles anyone can assume",
      summary: (n: number) => `${plural(n, "IAM role")} ${vb(n, "trusts", "trust")} every AWS principal ("*") without a condition: any AWS account in the world can assume ${vb(n, "it", "them")}.`,
      remediation: ["Name the accounts or principals that may assume the role in its trust policy.", "If it must be broad, add conditions such as aws:PrincipalOrgID."],
    },
    trustExternal: {
      title: "IAM roles trusted by other AWS accounts",
      summary: (n: number) => `${plural(n, "IAM role")} can be assumed from AWS accounts Itopsy does not see. Whoever controls those accounts acts in yours.`,
      remediation: [
        "Check that every trusted account is known (a vendor, another account of yours) and still needed.",
        "Require an sts:ExternalId for vendor roles (confused-deputy protection) and keep their permissions narrow.",
      ],
      entry: (role: string, accounts: string, admin: boolean, ext: boolean) => `${role} ← ${accounts}${admin ? ", administrator" : ""}${ext ? "" : ", no external id"}`,
    },
    openAdmin: {
      title: "Admin and database ports open to the internet",
      summary: (n: number) => `${plural(n, "EC2 instance")} with a public address ${vb(n, "has", "have")} security groups that open remote administration or database ports to 0.0.0.0/0.`,
      remediation: [
        "Remove the 0.0.0.0/0 rules; allow only known addresses, or reach the instances through Systems Manager Session Manager or a VPN.",
        "Keep databases in private subnets without public addresses.",
      ],
      entry: (instance: string, ports: string) => `${instance}: ${ports}`,
    },
    imds: {
      title: "EC2 instances allow IMDSv1",
      summary: (n: number) =>
        `${plural(n, "instance")} still ${vb(n, "accepts", "accept")} IMDSv1. A server-side request forgery bug in any application on the instance then reveals the credentials of its role.`,
      remediation: ["Require IMDSv2 (HttpTokens=required) on every instance and in launch templates.", "Set the account default with ec2:ModifyInstanceMetadataDefaults."],
    },
    publicBuckets: {
      title: "Public S3 buckets",
      summary: (n: number) => `${plural(n, "S3 bucket")} ${vb(n, "is", "are")} public through ${vb(n, "its", "their")} bucket policy or ACL.`,
      remediation: [
        "Turn on S3 Block Public Access for the account and the buckets, unless a bucket is meant to be public.",
        "Serve public content through CloudFront with origin access control instead of a public bucket.",
      ],
    },
    passwordPolicy: {
      title: "Weak or missing IAM password policy",
      summary: (n: number) => `${plural(n, "AWS account")} with console users ${vb(n, "has", "have")} no password policy, or one that allows passwords shorter than 14 characters.`,
      remediation: ["Set an account password policy: at least 14 characters, and prevent reuse.", "Prefer IAM Identity Center, where your identity provider's policy applies."],
    },
    exposedVulnerable: {
      title: "Internet-facing EC2 instance runs vulnerable software",
      summary: (n: number) =>
        `${plural(n, "instance")} with a public address and open inbound rules ${vb(n, "runs", "run")} software with critical, high or actively exploited vulnerabilities (agent SBOM linked through correlation).`,
      remediation: [
        "Patch the vulnerable packages on these instances first.",
        "Until then, narrow the security groups to the addresses that need access.",
      ],
      entry: (instance: string, ids: string) => `${instance}: ${ids}`,
    },
  },
  azure: {
    vmIdentity: {
      title: "Azure VMs whose managed identity controls resources",
      summary: (n: number) =>
        `The managed identity of ${plural(n, "virtual machine")} ${vb(n, "holds", "hold")} Owner, Contributor or User Access Administrator. Anyone who runs code on the VM gets a token for that identity from the metadata endpoint, and with it control over everything the role covers.`,
      remediation: [
        "Give managed identities only the narrow data roles their workload needs (e.g. Storage Blob Data Reader on one account), never Owner or Contributor.",
        "Patch and close internet-facing VMs first: they turn a remote code execution bug into control of the subscription.",
      ],
      entry: (vm: string, roles: string, exposed: boolean) => `${vm}: ${roles}${exposed ? ", reachable from the internet" : ""}`,
    },
    riskyPrivileged: {
      title: "Service principals and guests control Azure subscriptions",
      summary: (n: number) =>
        `${n} ${vb(n, "service principal or guest", "service principals or guests")} ${vb(n, "has", "have")} Owner, Contributor or User Access Administrator on a subscription, a management group or the tenant root. Their secrets and home tenants are outside your sign-in policies.`,
      remediation: [
        "Scope automation to the resource groups it deploys to, with the least role that works.",
        "Prefer workload identity federation or managed identities over client secrets, and review guest access with access reviews.",
      ],
    },
    syncedOwners: {
      title: "On-premises accounts own Azure subscriptions",
      summary: (n: number) =>
        `${plural(n, "account")} synced from Active Directory ${vb(n, "is", "are")} Owner or User Access Administrator at subscription scope or above. Taking over Active Directory gives the attacker the cloud as well.`,
      remediation: ["Use cloud-only administrator accounts for Azure RBAC, with phishing-resistant MFA.", "Make privileged roles eligible through Privileged Identity Management instead of permanent."],
    },
    manyOwners: {
      title: "Too many Owners on Azure subscriptions",
      summary: (n: number) => `${plural(n, "subscription")} ${vb(n, "has", "have")} more than three direct Owner assignments, Microsoft's recommended maximum.`,
      remediation: ["Remove Owners who do not need to grant access; Contributor is enough to manage resources.", "Use Privileged Identity Management for the rest."],
      entry: (sub: string, n: number) => `${sub}: ${n} owners`,
    },
    openAdmin: {
      title: "Admin and database ports of Azure VMs open to the internet",
      summary: (n: number) =>
        `${plural(n, "virtual machine")} with a public IP ${vb(n, "is", "are")} reachable from the internet on remote administration or database ports, through ${vb(n, "its", "their")} network security groups (or a Basic public IP without any).`,
      remediation: [
        "Remove the rules that allow Any or Internet; use Azure Bastion or just-in-time VM access for administration.",
        "Keep databases on private addresses, reached through private endpoints.",
      ],
      entry: (vm: string, ports: string) => `${vm}: ${ports}`,
    },
    publicBlob: {
      title: "Storage accounts allow anonymous blob access",
      summary: (n: number) => `${plural(n, "storage account")} ${vb(n, "allows", "allow")} containers to be made public: anyone with the URL can then read their blobs without signing in.`,
      remediation: ["Set allowBlobPublicAccess to false on the accounts, and enforce it with the built-in Azure Policy.", "Serve public content through Azure Front Door or a CDN instead."],
    },
    storageNetwork: {
      title: "Storage accounts reachable from any network",
      summary: (n: number) => `${plural(n, "storage account")} ${vb(n, "accepts", "accept")} connections from every network: public access is on and the firewall allows by default.`,
      remediation: ["Set the firewall's default action to Deny and allow only the networks that need access, or disable public network access and use private endpoints."],
    },
    storageTransport: {
      title: "Storage accounts accept unencrypted or old TLS connections",
      summary: (n: number) => `${plural(n, "storage account")} ${vb(n, "allows", "allow")} plain HTTP or TLS versions older than 1.2.`,
      remediation: ["Require secure transfer (HTTPS only) and set the minimum TLS version to 1.2."],
      entry: (account: string, http: boolean, tls: string) => `${account}: ${[http ? "HTTP allowed" : "", /^TLS1_[01]$/i.test(tls) ? `minimum ${tls.replace("_", ".")}` : ""].filter(Boolean).join(", ")}`,
    },
    vaultNetwork: {
      title: "Key vaults reachable from any network",
      summary: (n: number) => `${plural(n, "key vault")} ${vb(n, "accepts", "accept")} connections from every network. A stolen token is then enough to read secrets from anywhere.`,
      remediation: ["Disable public network access and use private endpoints, or set the firewall's default action to Deny."],
    },
    vaultPurge: {
      title: "Key vaults without purge protection",
      summary: (n: number) => `${plural(n, "key vault")} can be purged: someone with enough rights can delete ${vb(n, "it", "them")} and ${vb(n, "its", "their")} keys for good, before the retention period ends.`,
      remediation: ["Enable purge protection (it cannot be turned off again), at least on vaults that hold encryption keys."],
    },
    exposedVulnerable: {
      title: "Internet-facing Azure VM runs vulnerable software",
      summary: (n: number) =>
        `${plural(n, "virtual machine")} reachable from the internet ${vb(n, "runs", "run")} software with critical, high or actively exploited vulnerabilities (agent SBOM linked through correlation).`,
      remediation: ["Patch the vulnerable packages on these VMs first.", "Until then, narrow the network security group rules to the addresses that need access."],
      entry: (vm: string, ids: string) => `${vm}: ${ids}`,
    },
  },
  gcp: {
    publicIam: {
      title: "GCP resources open to everyone through IAM",
      summary: (n: number) =>
        `${n} ${vb(n, "organization, folder or project", "organizations, folders or projects")} ${vb(n, "grants", "grant")} a role to allUsers or allAuthenticatedUsers: anyone on the internet, or anyone with any Google account, holds that role on everything below.`,
      remediation: ["Remove the allUsers and allAuthenticatedUsers members from the policy.", "Enforce the iam.allowedPolicyMemberDomains organization policy (domain-restricted sharing)."],
    },
    instanceIdentity: {
      title: "GCP instances run as privileged service accounts",
      summary: (n: number) =>
        `${plural(n, "instance")} ${vb(n, "runs", "run")} as a service account with owner, editor or IAM admin rights, with the cloud-platform scope. Anyone who runs code on the instance gets its token from the metadata server.`,
      remediation: [
        "Give each workload its own service account with only the roles it needs, and remove Editor from the default compute service account.",
        "Patch and restrict internet-facing instances first.",
      ],
      entry: (instance: string, accounts: string, exposed: boolean) => `${instance}: ${accounts}${exposed ? ", reachable from the internet" : ""}`,
    },
    externalPrivileged: {
      title: "Accounts outside your organization control GCP resources",
      summary: (n: number) =>
        `${n} ${vb(n, "user or group", "users or groups")} from outside your organization's domains (such as personal Gmail accounts) ${vb(n, "holds", "hold")} owner, editor or IAM admin roles. Their sign-in and offboarding are outside your control.`,
      remediation: ["Replace them with accounts of your own Cloud Identity or Workspace domain.", "Enforce domain-restricted sharing (iam.allowedPolicyMemberDomains)."],
    },
    openAdmin: {
      title: "Admin and database ports of GCP instances open to the internet",
      summary: (n: number) =>
        `${plural(n, "instance")} with an external IP ${vb(n, "is", "are")} reachable from 0.0.0.0/0 on remote administration or database ports through VPC firewall rules (the default network's default-allow-ssh and default-allow-rdp rules do this).`,
      remediation: ["Delete or narrow the rules; use Identity-Aware Proxy TCP forwarding or OS Login with IAP for administration.", "Keep databases on internal addresses only."],
      entry: (instance: string, ports: string) => `${instance}: ${ports}`,
    },
    publicBuckets: {
      title: "Public Cloud Storage buckets",
      summary: (n: number) => `${plural(n, "bucket")} ${vb(n, "grants", "grant")} access to allUsers or allAuthenticatedUsers.`,
      remediation: ["Remove the public members, and enforce public access prevention on the buckets or the organization (storage.publicAccessPrevention)."],
    },
    privilegedKeys: {
      title: "Privileged service accounts have user-managed keys",
      summary: (n: number) =>
        `${plural(n, "service account")} with owner, editor or IAM admin rights ${vb(n, "has", "have")} downloadable keys. A leaked key file gives those rights from anywhere, without MFA, until it is deleted.`,
      remediation: ["Delete the keys; use workload identity federation, attached service accounts or impersonation instead.", "Enforce iam.disableServiceAccountKeyCreation."],
    },
    impersonation: {
      title: "Members can act as every service account of a project",
      summary: (n: number) =>
        `${plural(n, "member")} ${vb(n, "holds", "hold")} Service Account User, Token Creator or a similar role on a whole project, folder or organization, and can therefore act as any service account there, including privileged ones.`,
      remediation: ["Grant these roles on the individual service accounts that need it, not on the project."],
    },
    defaultEditor: {
      title: "Default service accounts keep the Editor role",
      summary: (n: number) => `${plural(n, "default service account")} still ${vb(n, "holds", "hold")} Editor, which Google grants automatically. Every VM or App Engine app that uses ${vb(n, "it", "them")} can change almost anything in the project.`,
      remediation: ["Remove Editor from the default compute and App Engine service accounts.", "Enforce iam.automaticIamGrantsForDefaultServiceAccounts for new projects."],
    },
    oldKeys: {
      title: "Service account keys older than 90 days",
      summary: (n: number) => `${plural(n, "user-managed key")} ${vb(n, "is", "are")} older than 90 days.`,
      remediation: ["Rotate the keys, or better, replace them with keyless authentication."],
      entry: (account: string, days: number) => `${account}: key ${days} days old`,
    },
    serialPort: {
      title: "GCP instances allow the interactive serial console",
      summary: (n: number) => `${plural(n, "instance")} ${vb(n, "has", "have")} the interactive serial console enabled, a way in that bypasses firewall rules.`,
      remediation: ["Set serial-port-enable to false, and enforce compute.disableSerialPortAccess."],
    },
    exposedVulnerable: {
      title: "Internet-facing GCP instance runs vulnerable software",
      summary: (n: number) =>
        `${plural(n, "instance")} reachable from the internet ${vb(n, "runs", "run")} software with critical, high or actively exploited vulnerabilities (agent SBOM linked through correlation).`,
      remediation: ["Patch the vulnerable packages on these instances first.", "Until then, narrow the firewall rules to the addresses that need access."],
      entry: (instance: string, ids: string) => `${instance}: ${ids}`,
    },
  },
  entra: {
    via: (group: string) => `via ${group}`,
    synced: {
      title: "On-premises accounts hold privileged Entra ID roles",
      summary: (n: number) =>
        `${plural(n, "account")} synced from Active Directory ${vb(n, "holds", "hold")} privileged Entra ID roles. Whoever takes over the on-premises account, or the directory itself, also controls the cloud tenant.`,
      remediation: [
        "Give privileged Entra ID roles to cloud-only accounts, never to synced ones.",
        "Use Privileged Identity Management (PIM) for just-in-time activation, and require phishing-resistant MFA for these roles.",
        "Treat the Entra Connect server as Tier 0.",
      ],
    },
    sp: {
      title: "Service principals hold privileged Entra ID roles",
      summary: (n: number) =>
        `${plural(n, "service principal")} ${vb(n, "holds", "hold")} privileged directory roles. Anyone with one of its secrets or certificates, or who can add one, acts with that role and no MFA.`,
      remediation: [
        "Remove the role, or replace it with the narrowest Microsoft Graph permission the application needs.",
        "Review who owns the application and the service principal, and who can add credentials to them.",
        "Prefer certificates or managed identities to client secrets, and rotate them.",
      ],
    },
    owners: {
      title: "Owners of privileged applications can act as them",
      summary: (n: number) =>
        `${plural(n, "owner")} of applications or service principals with privileged roles. An owner can add a secret and sign in as the application, so ownership is as powerful as the role.`,
      remediation: [
        "Remove owners from privileged applications; manage them through admin roles instead.",
        "Alert on new credentials added to these applications.",
      ],
      entry: (owner: string, target: string, roles: string) => `${owner} owns ${target} (${roles})`,
    },
    guests: {
      title: "Guest users hold directory roles",
      summary: (n: number) =>
        `${plural(n, "guest")} from other organizations ${vb(n, "holds", "hold")} Entra ID directory roles. Their sign-in and MFA are governed by their home tenant, not yours.`,
      remediation: [
        "Remove directory roles from guests, or replace them with member accounts you govern.",
        "If a partner needs administrative access, use GDAP or a dedicated account with your MFA policy.",
      ],
    },
    globalAdmins: {
      title: "Too many Global Administrators",
      summary: (n: number) =>
        `${plural(n, "user")} ${vb(n, "is a Global Administrator", "are Global Administrators")}. Microsoft recommends fewer than five, with two cloud-only break-glass accounts.`,
      remediation: [
        "Move day-to-day administration to narrower roles (User, Exchange, Security Administrator…).",
        "Make the remaining Global Administrators eligible through PIM instead of permanently assigned.",
      ],
    },
    disabled: {
      title: "Disabled accounts still hold privileged roles",
      summary: (n: number) =>
        `${plural(n, "disabled account")} still ${vb(n, "holds", "hold")} privileged Entra ID roles. Re-enabling one, by mistake or by an attacker with that right, restores the role at once.`,
      remediation: ["Remove role assignments when an account is disabled, as part of offboarding."],
    },
  },
  daCount: {
    title: "Too many Domain Admins",
    summary: (n: number) =>
      `${plural(n, "account")} ${vb(n, "is", "are")} (transitively) Domain Admins. Every one of them is a direct path to full compromise.`,
    remediation: [
      "Reduce Domain Admin membership to a handful of break-glass and tier-0 accounts.",
      "Delegate specific rights instead of blanket DA membership.",
    ],
  },
  privPwd: {
    title: "Privileged accounts with non-expiring passwords",
    summary: (n: number) =>
      `${plural(n, "privileged account")} never ${vb(n, "rotates its", "rotate their")} password.`,
    remediation: [
      "Remove 'Password never expires' from privileged accounts or protect them with smart card / MFA.",
      "Rotate the current passwords.",
    ],
  },
  pwdNotReqd: {
    title: "Accounts allowed to have an empty password",
    summary: (n: number) =>
      `${plural(n, "account")} ${vb(n, "has", "have")} PASSWD_NOTREQD set.`,
    remediation: [
      "Clear the PASSWD_NOTREQD flag (Set-ADUser -PasswordNotRequired $false) and set a password.",
    ],
  },
  staleAccounts: {
    title: "Enabled accounts inactive for 90+ days",
    summary: (n: number) =>
      `${plural(n, "enabled account")} ${vb(n, "has", "have")} not logged on for over 90 days.`,
    remediation: [
      "Disable stale accounts and remove them after a grace period.",
    ],
  },
  laps: {
    title: "Computers without LAPS",
    summary: (n: number) =>
      `${plural(n, "computer")} ${vb(n, "does", "do")} not use LAPS, so local administrator passwords are likely shared.`,
    remediation: [
      "Deploy Windows LAPS to rotate local administrator passwords.",
    ],
  },

  daOnVulnerable: {
    title: "Domain Admin sessions on machines with exploitable vulnerabilities",
    summary: (machines: number, kev: boolean) =>
      `Domain Admins are logged on to ${plural(machines, "machine")} that ${vb(machines, "has", "have")} ` +
      `${kev ? "vulnerabilities listed in CISA KEV (exploited in the wild)" : "high or critical vulnerabilities"}. ` +
      "Exploiting one of them gives an attacker the cached Domain Admin credentials: a direct path to the whole domain.",
    remediation: [
      "Patch these machines first: they combine an entry point with tier-0 credentials.",
      "Log the Domain Admins off and stop privileged logons to member machines (tiered administration, PAWs).",
      "Add privileged accounts to 'Protected Users' so their credentials are not cached.",
    ],
  },
  dcExposed: {
    title: "Domain controllers with exposed services or known vulnerabilities",
    summary: (n: number) =>
      `${plural(n, "domain controller")} ${vb(n, "is", "are")} reachable through risky services or ${vb(n, "carries", "carry")} high-severity vulnerabilities. A compromised domain controller is a compromised domain.`,
    vulns: (n: number) => plural(n, "high/critical vulnerability"),
    remediation: [
      "Close or firewall every service on domain controllers that is not needed for directory, DNS or Kerberos traffic.",
      "Patch domain controllers within the shortest maintenance window you have.",
      "Allow management of domain controllers only from privileged access workstations.",
    ],
  },
  delegationExposed: {
    title: "Exposed machines trusted for unconstrained delegation",
    summary: (n: number) =>
      `${plural(n, "machine")} ${vb(n, "caches", "cache")} the Kerberos tickets of everyone who authenticates to ${vb(n, "it and also exposes", "them and also expose")} risky network services. Compromising one yields every identity that logs on to it.`,
    remediation: [
      "Replace unconstrained delegation with constrained or resource-based delegation.",
      "Close the exposed services listed on the Infrastructure view.",
    ],
  },

  copyleft: {
    title: "Strong copyleft licenses in use",
    summary: (n: number) =>
      `${plural(n, "package")} ${vb(n, "carries", "carry")} (A)GPL / SSPL-style licenses that may require releasing your source when distributed or offered as a service.`,
    remediation: [
      "Review how these packages are linked and distributed with your legal team.",
      "Replace them with permissively licensed alternatives if obligations cannot be met.",
    ],
  },
  noLicense: {
    title: "Packages without license information",
    summary: (n: number, total: number, percent: number) =>
      `${n} of ${total} packages (${percent}%) have no declared or concluded license.`,
    remediation: [
      "Generate SBOMs from build artifacts with full metadata (lock files, package manifests).",
      "Curate licenses for in-house and vendored packages.",
    ],
  },

  coverage: {
    title: "Domain computers without an agent",
    summary: (n: number, total: number) =>
      `${plural(n, "enabled domain computer")} of ${total} could not be linked to a reporting agent, so their software and vulnerabilities are unknown.`,
    remediation: [
      "Deploy the agent to these computers, starting with servers and domain controllers.",
      "If an agent already runs there, check that its hostname matches the computer name in Active Directory.",
    ],
  },
  staleDevices: {
    title: "Devices that stopped reporting",
    summary: (n: number) =>
      `${plural(n, "device")} have not sent fresh data for more than 7 days; findings for them may be outdated.`,
    remediation: [
      "Check that the agent service is running and can reach the hub.",
      "Decommissioned devices can be removed from the graph.",
    ],
  },
};

export type FindingTexts = typeof findingsEn;
