// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Format names Itopsy's AWS snapshot, written by package awscollect (on an
// agent or the hub) and read here. One file describes one account.
const (
	Format  = "itopsy-aws"
	Version = 1
)

// Snapshot is everything collected from one AWS account.
type Snapshot struct {
	Format         string          `json:"format"`
	Version        int             `json:"version"`
	Collected      string          `json:"collected"` // RFC 3339
	Account        Account         `json:"account"`
	Regions        []string        `json:"regions"`
	VPCs           []VPC           `json:"vpcs"`
	Subnets        []Subnet        `json:"subnets"`
	SecurityGroups []SecurityGroup `json:"securityGroups"`
	Instances      []Instance      `json:"instances"`
	IAM            IAM             `json:"iam"`
	Buckets        []Bucket        `json:"buckets"`
	// Errors lists what could not be read (missing permissions, disabled
	// regions). The rest of the snapshot is still valid.
	Errors []string `json:"errors,omitempty"`
}

type Account struct {
	ID    string `json:"id"`
	Alias string `json:"alias,omitempty"`
	// From the credential report and GetAccountSummary; nil when unknown.
	RootMFA        *bool           `json:"rootMfa,omitempty"`
	RootAccessKeys *bool           `json:"rootAccessKeys,omitempty"`
	RootLastUsed   string          `json:"rootLastUsed,omitempty"`
	PasswordPolicy *PasswordPolicy `json:"passwordPolicy,omitempty"`
	// PasswordPolicyKnown is false when the policy could not be read; a
	// known policy that is nil means the account has none.
	PasswordPolicyKnown bool `json:"passwordPolicyKnown"`
}

type PasswordPolicy struct {
	MinLength      int  `json:"minLength"`
	RequireSymbols bool `json:"requireSymbols"`
	RequireNumbers bool `json:"requireNumbers"`
	RequireUpper   bool `json:"requireUpper"`
	RequireLower   bool `json:"requireLower"`
	MaxAgeDays     int  `json:"maxAgeDays,omitempty"`
	ReusePrevent   int  `json:"reusePrevention,omitempty"`
}

type VPC struct {
	ID        string `json:"id"`
	Region    string `json:"region"`
	CIDR      string `json:"cidr,omitempty"`
	IsDefault bool   `json:"isDefault,omitempty"`
	Name      string `json:"name,omitempty"`
}

type Subnet struct {
	ID       string `json:"id"`
	VPCID    string `json:"vpcId"`
	Region   string `json:"region"`
	CIDR     string `json:"cidr,omitempty"`
	AZ       string `json:"az,omitempty"`
	PublicIP bool   `json:"mapPublicIp,omitempty"`
	Name     string `json:"name,omitempty"`
}

type SecurityGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	VPCID       string `json:"vpcId,omitempty"`
	Region      string `json:"region"`
	Description string `json:"description,omitempty"`
	Ingress     []Rule `json:"ingress,omitempty"`
}

// Rule is one inbound permission. Protocol "-1" is all traffic; ports are
// -1 or absent for all ports.
type Rule struct {
	Protocol  string   `json:"protocol"`
	FromPort  int      `json:"fromPort"`
	ToPort    int      `json:"toPort"`
	CIDRs     []string `json:"cidrs,omitempty"`
	IPv6CIDRs []string `json:"ipv6Cidrs,omitempty"`
	Groups    []string `json:"groups,omitempty"`
}

type Instance struct {
	ID              string   `json:"id"`
	Region          string   `json:"region"`
	Name            string   `json:"name,omitempty"`
	State           string   `json:"state"`
	Type            string   `json:"type,omitempty"`
	Image           string   `json:"image,omitempty"`
	Platform        string   `json:"platform,omitempty"`
	PrivateIPs      []string `json:"privateIps,omitempty"`
	PublicIP        string   `json:"publicIp,omitempty"`
	PrivateDNS      string   `json:"privateDns,omitempty"`
	PublicDNS       string   `json:"publicDns,omitempty"`
	SubnetID        string   `json:"subnetId,omitempty"`
	VPCID           string   `json:"vpcId,omitempty"`
	SecurityGroups  []string `json:"securityGroups,omitempty"`
	InstanceProfile string   `json:"instanceProfileArn,omitempty"`
	// IMDSTokens is "required" (IMDSv2 only) or "optional" (IMDSv1 allowed).
	IMDSTokens string `json:"imdsTokens,omitempty"`
	Launched   string `json:"launched,omitempty"`
}

type IAM struct {
	Users    []User   `json:"users"`
	Groups   []Group  `json:"groups"`
	Roles    []Role   `json:"roles"`
	Policies []Policy `json:"policies"`
	// CredentialReport is false when the report could not be read: then
	// password, MFA and access-key facts of users are unknown.
	CredentialReport bool `json:"credentialReport"`
}

// InlinePolicy is a policy embedded in a user, group or role.
type InlinePolicy struct {
	Name     string `json:"name"`
	Document string `json:"document"` // JSON
}

type User struct {
	ARN              string         `json:"arn"`
	Name             string         `json:"name"`
	ID               string         `json:"id,omitempty"`
	Created          string         `json:"created,omitempty"`
	Groups           []string       `json:"groups,omitempty"`
	AttachedPolicies []string       `json:"attachedPolicies,omitempty"` // ARNs
	InlinePolicies   []InlinePolicy `json:"inlinePolicies,omitempty"`
	// From the credential report.
	Password         bool        `json:"password,omitempty"`
	PasswordLastUsed string      `json:"passwordLastUsed,omitempty"`
	MFA              bool        `json:"mfa,omitempty"`
	AccessKeys       []AccessKey `json:"accessKeys,omitempty"`
}

type AccessKey struct {
	Active   bool   `json:"active"`
	Rotated  string `json:"rotated,omitempty"`  // created or last rotated
	LastUsed string `json:"lastUsed,omitempty"` // empty when never used
}

type Group struct {
	ARN              string         `json:"arn"`
	Name             string         `json:"name"`
	AttachedPolicies []string       `json:"attachedPolicies,omitempty"`
	InlinePolicies   []InlinePolicy `json:"inlinePolicies,omitempty"`
}

type Role struct {
	ARN              string         `json:"arn"`
	Name             string         `json:"name"`
	Path             string         `json:"path,omitempty"`
	TrustPolicy      string         `json:"trustPolicy,omitempty"` // JSON
	AttachedPolicies []string       `json:"attachedPolicies,omitempty"`
	InlinePolicies   []InlinePolicy `json:"inlinePolicies,omitempty"`
	InstanceProfiles []string       `json:"instanceProfiles,omitempty"` // ARNs
	LastUsed         string         `json:"lastUsed,omitempty"`
}

// Policy is a managed policy in use (attached to something), with its
// default version's document.
type Policy struct {
	ARN         string `json:"arn"`
	Name        string `json:"name"`
	AWSManaged  bool   `json:"awsManaged,omitempty"`
	Document    string `json:"document,omitempty"` // JSON
	Attachments int    `json:"attachments,omitempty"`
}

type Bucket struct {
	Name    string `json:"name"`
	Region  string `json:"region,omitempty"`
	Created string `json:"created,omitempty"`
	// BlockPublic is true when all four Block Public Access settings are on
	// at the bucket; nil when unknown.
	BlockPublic *bool `json:"blockPublic,omitempty"`
	// PolicyPublic and ACLPublic: S3's own evaluation of the bucket policy,
	// and an ACL grant to AllUsers or AuthenticatedUsers.
	PolicyPublic *bool `json:"policyPublic,omitempty"`
	ACLPublic    *bool `json:"aclPublic,omitempty"`
}

// Parse reads and checks a snapshot.
func Parse(r io.Reader) (*Snapshot, error) {
	var s Snapshot
	dec := json.NewDecoder(io.LimitReader(r, 1<<30))
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("aws snapshot: %w", err)
	}
	if s.Format != Format {
		return nil, fmt.Errorf("aws snapshot: format is %q, want %q (written by the Itopsy collector)", s.Format, Format)
	}
	if s.Version < 1 || s.Version > Version {
		return nil, fmt.Errorf("aws snapshot: unsupported version %d", s.Version)
	}
	if !accountRe.MatchString(s.Account.ID) {
		return nil, errors.New("aws snapshot: account.id must be a 12-digit account id")
	}
	return &s, nil
}
