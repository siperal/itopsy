// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package awscollect reads an AWS account through the AWS APIs, read-only,
// into an Itopsy AWS snapshot (package internal/aws). It runs on an agent
// (collect: aws) or in the hub (the "aws" connector).
//
// Calls used: sts:GetCallerIdentity; iam:GetAccountAuthorizationDetails,
// GenerateCredentialReport, GetCredentialReport, GetAccountSummary,
// GetAccountPasswordPolicy, ListAccountAliases; ec2:DescribeRegions,
// DescribeVpcs, DescribeSubnets, DescribeSecurityGroups, DescribeInstances;
// s3:ListAllMyBuckets, GetBucketPublicAccessBlock, GetBucketPolicyStatus,
// GetBucketAcl. AWS's managed SecurityAudit policy covers all of them.
package awscollect

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	snap "siperal.com/itopsy/collector/internal/aws"
)

// The API calls the collector makes, so tests can use fakes.
type (
	STS interface {
		GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
	}
	IAM interface {
		iam.GetAccountAuthorizationDetailsAPIClient
		GenerateCredentialReport(context.Context, *iam.GenerateCredentialReportInput, ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error)
		GetCredentialReport(context.Context, *iam.GetCredentialReportInput, ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error)
		GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error)
		GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error)
		ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error)
	}
	EC2 interface {
		DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
		ec2.DescribeVpcsAPIClient
		ec2.DescribeSubnetsAPIClient
		ec2.DescribeSecurityGroupsAPIClient
		ec2.DescribeInstancesAPIClient
	}
	S3 interface {
		s3.ListBucketsAPIClient
		GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
		GetBucketPolicyStatus(context.Context, *s3.GetBucketPolicyStatusInput, ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error)
		GetBucketAcl(context.Context, *s3.GetBucketAclInput, ...func(*s3.Options)) (*s3.GetBucketAclOutput, error)
	}
)

// Clients are the API clients of one account. EC2 and S3 are per region.
type Clients struct {
	STS STS
	IAM IAM
	EC2 func(region string) EC2
	S3  func(region string) S3
	// HomeRegion answers the global calls (DescribeRegions, ListBuckets).
	HomeRegion string
}

// Limits keep a run bounded in very large accounts.
const (
	maxBuckets = 2000
	parallel   = 4
	reportWait = 90 * time.Second
)

// reportDelay is the wait between credential-report polls (shorter in tests).
var reportDelay = 2 * time.Second

// Collect reads the account. Missing permissions and failing regions are
// recorded in Snapshot.Errors; only an unknown account is fatal.
func Collect(ctx context.Context, c Clients, regions []string) (*snap.Snapshot, error) {
	id, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("aws: who am I (sts:GetCallerIdentity): %w", err)
	}
	s := &snap.Snapshot{
		Format: snap.Format, Version: snap.Version,
		Collected: time.Now().UTC().Format(time.RFC3339),
		Account:   snap.Account{ID: aws.ToString(id.Account)},
	}
	var mu sync.Mutex
	fail := func(what string, err error) {
		mu.Lock()
		defer mu.Unlock()
		s.Errors = append(s.Errors, fmt.Sprintf("%s: %s", what, short(err)))
	}

	collectAccount(ctx, c.IAM, s, fail)
	collectIAM(ctx, c.IAM, s, fail)

	if len(regions) == 0 {
		out, err := c.EC2(c.HomeRegion).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
		if err != nil {
			fail("ec2:DescribeRegions", err)
			regions = []string{c.HomeRegion}
		} else {
			for _, r := range out.Regions {
				regions = append(regions, aws.ToString(r.RegionName))
			}
		}
	}
	sort.Strings(regions)
	s.Regions = regions

	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for _, region := range regions {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r := collectRegion(ctx, c.EC2(region), region, fail)
			mu.Lock()
			s.VPCs = append(s.VPCs, r.VPCs...)
			s.Subnets = append(s.Subnets, r.Subnets...)
			s.SecurityGroups = append(s.SecurityGroups, r.SecurityGroups...)
			s.Instances = append(s.Instances, r.Instances...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	collectBuckets(ctx, c, s, fail)

	sort.Slice(s.VPCs, func(i, j int) bool { return s.VPCs[i].ID < s.VPCs[j].ID })
	sort.Slice(s.Subnets, func(i, j int) bool { return s.Subnets[i].ID < s.Subnets[j].ID })
	sort.Slice(s.SecurityGroups, func(i, j int) bool { return s.SecurityGroups[i].ID < s.SecurityGroups[j].ID })
	sort.Slice(s.Instances, func(i, j int) bool { return s.Instances[i].ID < s.Instances[j].ID })
	sort.Slice(s.Buckets, func(i, j int) bool { return s.Buckets[i].Name < s.Buckets[j].Name })
	sort.Strings(s.Errors)
	slog.Info("aws account collected", "account", s.Account.ID, "regions", len(regions), "instances", len(s.Instances),
		"users", len(s.IAM.Users), "roles", len(s.IAM.Roles), "buckets", len(s.Buckets), "errors", len(s.Errors))
	return s, nil
}

// short is an API error without the request id noise.
func short(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode() + ": " + ae.ErrorMessage()
	}
	return err.Error()
}

func errCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func ts(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// ---------------------------------------------------------------------------
// Account and IAM

func collectAccount(ctx context.Context, c IAM, s *snap.Snapshot, fail func(string, error)) {
	if out, err := c.ListAccountAliases(ctx, &iam.ListAccountAliasesInput{}); err != nil {
		fail("iam:ListAccountAliases", err)
	} else if len(out.AccountAliases) > 0 {
		s.Account.Alias = out.AccountAliases[0]
	}
	if out, err := c.GetAccountSummary(ctx, &iam.GetAccountSummaryInput{}); err != nil {
		fail("iam:GetAccountSummary", err)
	} else {
		if v, ok := out.SummaryMap["AccountMFAEnabled"]; ok {
			s.Account.RootMFA = aws.Bool(v > 0)
		}
		if v, ok := out.SummaryMap["AccountAccessKeysPresent"]; ok {
			s.Account.RootAccessKeys = aws.Bool(v > 0)
		}
	}
	out, err := c.GetAccountPasswordPolicy(ctx, &iam.GetAccountPasswordPolicyInput{})
	switch {
	case errCode(err) == "NoSuchEntity":
		s.Account.PasswordPolicyKnown = true
	case err != nil:
		fail("iam:GetAccountPasswordPolicy", err)
	case out.PasswordPolicy != nil:
		p := out.PasswordPolicy
		s.Account.PasswordPolicyKnown = true
		s.Account.PasswordPolicy = &snap.PasswordPolicy{
			MinLength: int(aws.ToInt32(p.MinimumPasswordLength)), RequireSymbols: p.RequireSymbols,
			RequireNumbers: p.RequireNumbers, RequireUpper: p.RequireUppercaseCharacters,
			RequireLower: p.RequireLowercaseCharacters, MaxAgeDays: int(aws.ToInt32(p.MaxPasswordAge)),
			ReusePrevent: int(aws.ToInt32(p.PasswordReusePrevention)),
		}
	}
}

// policyDoc decodes a policy document as IAM returns it (URL-encoded JSON).
func policyDoc(s *string) string {
	raw := aws.ToString(s)
	if d, err := url.QueryUnescape(raw); err == nil {
		return d
	}
	return raw
}

func attached(list []iamtypes.AttachedPolicy) []string {
	var out []string
	for _, p := range list {
		out = append(out, aws.ToString(p.PolicyArn))
	}
	return out
}

func inline(list []iamtypes.PolicyDetail) []snap.InlinePolicy {
	var out []snap.InlinePolicy
	for _, p := range list {
		out = append(out, snap.InlinePolicy{Name: aws.ToString(p.PolicyName), Document: policyDoc(p.PolicyDocument)})
	}
	return out
}

func collectIAM(ctx context.Context, c IAM, s *snap.Snapshot, fail func(string, error)) {
	p := iam.NewGetAccountAuthorizationDetailsPaginator(c, &iam.GetAccountAuthorizationDetailsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			fail("iam:GetAccountAuthorizationDetails", err)
			break
		}
		for _, u := range page.UserDetailList {
			s.IAM.Users = append(s.IAM.Users, snap.User{
				ARN: aws.ToString(u.Arn), Name: aws.ToString(u.UserName), ID: aws.ToString(u.UserId),
				Created: ts(u.CreateDate), Groups: u.GroupList,
				AttachedPolicies: attached(u.AttachedManagedPolicies), InlinePolicies: inline(u.UserPolicyList),
			})
		}
		for _, g := range page.GroupDetailList {
			s.IAM.Groups = append(s.IAM.Groups, snap.Group{
				ARN: aws.ToString(g.Arn), Name: aws.ToString(g.GroupName),
				AttachedPolicies: attached(g.AttachedManagedPolicies), InlinePolicies: inline(g.GroupPolicyList),
			})
		}
		for _, r := range page.RoleDetailList {
			role := snap.Role{
				ARN: aws.ToString(r.Arn), Name: aws.ToString(r.RoleName), Path: aws.ToString(r.Path),
				TrustPolicy:      policyDoc(r.AssumeRolePolicyDocument),
				AttachedPolicies: attached(r.AttachedManagedPolicies), InlinePolicies: inline(r.RolePolicyList),
			}
			for _, ip := range r.InstanceProfileList {
				role.InstanceProfiles = append(role.InstanceProfiles, aws.ToString(ip.Arn))
			}
			if r.RoleLastUsed != nil {
				role.LastUsed = ts(r.RoleLastUsed.LastUsedDate)
			}
			s.IAM.Roles = append(s.IAM.Roles, role)
		}
		for _, pol := range page.Policies {
			// Only policies in use: the account lists every AWS managed policy.
			if aws.ToInt32(pol.AttachmentCount) == 0 {
				continue
			}
			out := snap.Policy{
				ARN: aws.ToString(pol.Arn), Name: aws.ToString(pol.PolicyName),
				AWSManaged:  strings.HasPrefix(aws.ToString(pol.Arn), "arn:aws:iam::aws:"),
				Attachments: int(aws.ToInt32(pol.AttachmentCount)),
			}
			for _, v := range pol.PolicyVersionList {
				if v.IsDefaultVersion {
					out.Document = policyDoc(v.Document)
				}
			}
			s.IAM.Policies = append(s.IAM.Policies, out)
		}
	}
	report, err := credentialReport(ctx, c)
	if err != nil {
		fail("iam:GetCredentialReport", err)
		return
	}
	applyReport(s, report)
}

func credentialReport(ctx context.Context, c IAM) ([]byte, error) {
	deadline := time.Now().Add(reportWait)
	for {
		if _, err := c.GenerateCredentialReport(ctx, &iam.GenerateCredentialReportInput{}); err != nil {
			return nil, err
		}
		out, err := c.GetCredentialReport(ctx, &iam.GetCredentialReportInput{})
		if err == nil {
			return out.Content, nil
		}
		code := errCode(err)
		if (code != "ReportInProgress" && code != "ReportNotPresent" && code != "ReportExpired") || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(reportDelay):
		}
	}
}

// reportTime is a credential-report date, or "" for N/A, no_information…
func reportTime(v string) string {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// applyReport adds password, MFA and access-key facts from the CSV report.
func applyReport(s *snap.Snapshot, content []byte) {
	r := csv.NewReader(bytes.NewReader(content))
	header, err := r.Read()
	if err != nil {
		return
	}
	col := map[string]int{}
	for i, h := range header {
		col[h] = i
	}
	byName := map[string]*snap.User{}
	for i := range s.IAM.Users {
		byName[s.IAM.Users[i].Name] = &s.IAM.Users[i]
	}
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return
		}
		get := func(k string) string {
			if i, ok := col[k]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		keys := func() []snap.AccessKey {
			var out []snap.AccessKey
			for _, n := range []string{"1", "2"} {
				if get("access_key_"+n+"_last_rotated") == "N/A" && get("access_key_"+n+"_active") != "true" {
					continue
				}
				out = append(out, snap.AccessKey{
					Active:   get("access_key_"+n+"_active") == "true",
					Rotated:  reportTime(get("access_key_" + n + "_last_rotated")),
					LastUsed: reportTime(get("access_key_" + n + "_last_used_date")),
				})
			}
			return out
		}
		if get("user") == "<root_account>" {
			s.Account.RootMFA = aws.Bool(get("mfa_active") == "true")
			s.Account.RootLastUsed = reportTime(get("password_last_used"))
			active := slices.ContainsFunc(keys(), func(k snap.AccessKey) bool { return k.Active })
			s.Account.RootAccessKeys = aws.Bool(active)
			continue
		}
		u := byName[get("user")]
		if u == nil {
			continue
		}
		u.Password = get("password_enabled") == "true"
		u.PasswordLastUsed = reportTime(get("password_last_used"))
		u.MFA = get("mfa_active") == "true"
		u.AccessKeys = keys()
	}
	s.IAM.CredentialReport = true
}

// ---------------------------------------------------------------------------
// EC2, per region

func tagName(tags []ec2types.Tag) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == "Name" {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

func collectRegion(ctx context.Context, c EC2, region string, fail func(string, error)) snap.Snapshot {
	var out snap.Snapshot
	where := func(call string) string { return "ec2:" + call + " " + region }

	vp := ec2.NewDescribeVpcsPaginator(c, &ec2.DescribeVpcsInput{})
	for vp.HasMorePages() {
		page, err := vp.NextPage(ctx)
		if err != nil {
			fail(where("DescribeVpcs"), err)
			// A region that refuses one call (disabled, or denied by an SCP)
			// refuses the others too.
			return out
		}
		for _, v := range page.Vpcs {
			out.VPCs = append(out.VPCs, snap.VPC{ID: aws.ToString(v.VpcId), Region: region, CIDR: aws.ToString(v.CidrBlock),
				IsDefault: aws.ToBool(v.IsDefault), Name: tagName(v.Tags)})
		}
	}
	sp := ec2.NewDescribeSubnetsPaginator(c, &ec2.DescribeSubnetsInput{})
	for sp.HasMorePages() {
		page, err := sp.NextPage(ctx)
		if err != nil {
			fail(where("DescribeSubnets"), err)
			break
		}
		for _, sn := range page.Subnets {
			out.Subnets = append(out.Subnets, snap.Subnet{ID: aws.ToString(sn.SubnetId), VPCID: aws.ToString(sn.VpcId), Region: region,
				CIDR: aws.ToString(sn.CidrBlock), AZ: aws.ToString(sn.AvailabilityZone), PublicIP: aws.ToBool(sn.MapPublicIpOnLaunch),
				Name: tagName(sn.Tags)})
		}
	}
	gp := ec2.NewDescribeSecurityGroupsPaginator(c, &ec2.DescribeSecurityGroupsInput{})
	for gp.HasMorePages() {
		page, err := gp.NextPage(ctx)
		if err != nil {
			fail(where("DescribeSecurityGroups"), err)
			break
		}
		for _, g := range page.SecurityGroups {
			sg := snap.SecurityGroup{ID: aws.ToString(g.GroupId), Name: aws.ToString(g.GroupName), VPCID: aws.ToString(g.VpcId),
				Region: region, Description: aws.ToString(g.Description)}
			for _, p := range g.IpPermissions {
				rule := snap.Rule{Protocol: aws.ToString(p.IpProtocol), FromPort: -1, ToPort: -1}
				if p.FromPort != nil {
					rule.FromPort = int(*p.FromPort)
				}
				if p.ToPort != nil {
					rule.ToPort = int(*p.ToPort)
				}
				for _, r := range p.IpRanges {
					rule.CIDRs = append(rule.CIDRs, aws.ToString(r.CidrIp))
				}
				for _, r := range p.Ipv6Ranges {
					rule.IPv6CIDRs = append(rule.IPv6CIDRs, aws.ToString(r.CidrIpv6))
				}
				for _, r := range p.UserIdGroupPairs {
					rule.Groups = append(rule.Groups, aws.ToString(r.GroupId))
				}
				sg.Ingress = append(sg.Ingress, rule)
			}
			out.SecurityGroups = append(out.SecurityGroups, sg)
		}
	}
	ip := ec2.NewDescribeInstancesPaginator(c, &ec2.DescribeInstancesInput{})
	for ip.HasMorePages() {
		page, err := ip.NextPage(ctx)
		if err != nil {
			fail(where("DescribeInstances"), err)
			break
		}
		for _, res := range page.Reservations {
			for _, i := range res.Instances {
				out.Instances = append(out.Instances, instance(i, region))
			}
		}
	}
	return out
}

func instance(i ec2types.Instance, region string) snap.Instance {
	in := snap.Instance{
		ID: aws.ToString(i.InstanceId), Region: region, Name: tagName(i.Tags),
		Type: string(i.InstanceType), Image: aws.ToString(i.ImageId), Platform: aws.ToString(i.PlatformDetails),
		PublicIP: aws.ToString(i.PublicIpAddress), PrivateDNS: aws.ToString(i.PrivateDnsName),
		PublicDNS: aws.ToString(i.PublicDnsName), SubnetID: aws.ToString(i.SubnetId), VPCID: aws.ToString(i.VpcId),
		Launched: ts(i.LaunchTime),
	}
	if i.State != nil {
		in.State = string(i.State.Name)
	}
	seen := map[string]bool{}
	addIP := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			in.PrivateIPs = append(in.PrivateIPs, a)
		}
	}
	addIP(aws.ToString(i.PrivateIpAddress))
	for _, n := range i.NetworkInterfaces {
		for _, a := range n.PrivateIpAddresses {
			addIP(aws.ToString(a.PrivateIpAddress))
		}
	}
	for _, g := range i.SecurityGroups {
		in.SecurityGroups = append(in.SecurityGroups, aws.ToString(g.GroupId))
	}
	if i.IamInstanceProfile != nil {
		in.InstanceProfile = aws.ToString(i.IamInstanceProfile.Arn)
	}
	if i.MetadataOptions != nil {
		in.IMDSTokens = string(i.MetadataOptions.HttpTokens)
	}
	return in
}

// ---------------------------------------------------------------------------
// S3

func collectBuckets(ctx context.Context, c Clients, s *snap.Snapshot, fail func(string, error)) {
	home := c.S3(c.HomeRegion)
	p := s3.NewListBucketsPaginator(home, &s3.ListBucketsInput{})
	for p.HasMorePages() && len(s.Buckets) < maxBuckets {
		page, err := p.NextPage(ctx)
		if err != nil {
			fail("s3:ListBuckets", err)
			return
		}
		for _, b := range page.Buckets {
			s.Buckets = append(s.Buckets, snap.Bucket{Name: aws.ToString(b.Name), Region: aws.ToString(b.BucketRegion), Created: ts(b.CreationDate)})
		}
	}
	if len(s.Buckets) >= maxBuckets {
		s.Buckets = s.Buckets[:maxBuckets]
		fail("s3", fmt.Errorf("more than %d buckets; the rest were not read", maxBuckets))
	}
	clients := map[string]S3{}
	for i := range s.Buckets {
		b := &s.Buckets[i]
		region := b.Region
		if region == "" {
			region = c.HomeRegion
		}
		cl, ok := clients[region]
		if !ok {
			cl = c.S3(region)
			clients[region] = cl
		}
		name := aws.String(b.Name)
		pab, err := cl.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: name})
		switch {
		case errCode(err) == "NoSuchPublicAccessBlockConfiguration":
			b.BlockPublic = aws.Bool(false)
		case err != nil:
			fail("s3:GetBucketPublicAccessBlock "+b.Name, err)
		case pab.PublicAccessBlockConfiguration != nil:
			cfg := pab.PublicAccessBlockConfiguration
			b.BlockPublic = aws.Bool(aws.ToBool(cfg.BlockPublicAcls) && aws.ToBool(cfg.IgnorePublicAcls) &&
				aws.ToBool(cfg.BlockPublicPolicy) && aws.ToBool(cfg.RestrictPublicBuckets))
		}
		ps, err := cl.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: name})
		switch {
		case errCode(err) == "NoSuchBucketPolicy":
			b.PolicyPublic = aws.Bool(false)
		case err != nil:
			fail("s3:GetBucketPolicyStatus "+b.Name, err)
		case ps.PolicyStatus != nil:
			b.PolicyPublic = aws.Bool(aws.ToBool(ps.PolicyStatus.IsPublic))
		}
		acl, err := cl.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: name})
		if err != nil {
			fail("s3:GetBucketAcl "+b.Name, err)
			continue
		}
		public := false
		for _, g := range acl.Grants {
			if g.Grantee != nil {
				uri := aws.ToString(g.Grantee.URI)
				if strings.HasSuffix(uri, "/global/AllUsers") || strings.HasSuffix(uri, "/global/AuthenticatedUsers") {
					public = true
				}
			}
		}
		b.ACLPublic = aws.Bool(public)
	}
}
