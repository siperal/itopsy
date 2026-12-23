// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package awscollect

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

type fakeSTS struct{}

func (fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String("123456789012")}, nil
}

type fakeIAM struct{ reportCalls int }

func (f *fakeIAM) GetAccountAuthorizationDetails(_ context.Context, in *iam.GetAccountAuthorizationDetailsInput, _ ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	enc := url.QueryEscape
	if in.Marker == nil { // page 1
		return &iam.GetAccountAuthorizationDetailsOutput{
			IsTruncated: true, Marker: aws.String("p2"),
			UserDetailList: []iamtypes.UserDetail{{
				Arn: aws.String("arn:aws:iam::123456789012:user/alice"), UserName: aws.String("alice"),
				GroupList: []string{"admins"},
			}},
			GroupDetailList: []iamtypes.GroupDetail{{
				Arn: aws.String("arn:aws:iam::123456789012:group/admins"), GroupName: aws.String("admins"),
				AttachedManagedPolicies: []iamtypes.AttachedPolicy{{PolicyArn: aws.String("arn:aws:iam::aws:policy/AdministratorAccess")}},
			}},
		}, nil
	}
	return &iam.GetAccountAuthorizationDetailsOutput{
		RoleDetailList: []iamtypes.RoleDetail{{
			Arn: aws.String("arn:aws:iam::123456789012:role/web"), RoleName: aws.String("web"),
			AssumeRolePolicyDocument: aws.String(enc(`{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)),
			InstanceProfileList:      []iamtypes.InstanceProfile{{Arn: aws.String("arn:aws:iam::123456789012:instance-profile/web")}},
			RolePolicyList:           []iamtypes.PolicyDetail{{PolicyName: aws.String("s3"), PolicyDocument: aws.String(enc(`{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`))}},
		}},
		Policies: []iamtypes.ManagedPolicyDetail{
			{Arn: aws.String("arn:aws:iam::aws:policy/AdministratorAccess"), PolicyName: aws.String("AdministratorAccess"), AttachmentCount: aws.Int32(1),
				PolicyVersionList: []iamtypes.PolicyVersion{{IsDefaultVersion: true, Document: aws.String(enc(`{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`))}}},
			{Arn: aws.String("arn:aws:iam::aws:policy/Unused"), PolicyName: aws.String("Unused"), AttachmentCount: aws.Int32(0)},
		},
	}, nil
}

func (f *fakeIAM) GenerateCredentialReport(context.Context, *iam.GenerateCredentialReportInput, ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error) {
	return &iam.GenerateCredentialReportOutput{}, nil
}

func (f *fakeIAM) GetCredentialReport(context.Context, *iam.GetCredentialReportInput, ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error) {
	f.reportCalls++
	if f.reportCalls == 1 {
		return nil, &smithy.GenericAPIError{Code: "ReportInProgress"}
	}
	csv := "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n" +
		"<root_account>,arn:aws:iam::123456789012:root,2020-01-01T00:00:00+00:00,not_supported,2026-11-01T10:00:00+00:00,not_supported,not_supported,false,true,2021-01-01T00:00:00+00:00,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n" +
		"alice,arn:aws:iam::123456789012:user/alice,2021-01-01T00:00:00+00:00,true,no_information,2021-01-01T00:00:00+00:00,N/A,false,true,2022-03-04T05:06:07+00:00,2026-12-01T00:00:00+00:00,eu-west-1,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
	return &iam.GetCredentialReportOutput{Content: []byte(csv)}, nil
}

func (f *fakeIAM) GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error) {
	return &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1}}, nil
}

func (f *fakeIAM) GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error) {
	return nil, &smithy.GenericAPIError{Code: "NoSuchEntity", Message: "no policy"}
}

func (f *fakeIAM) ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error) {
	return &iam.ListAccountAliasesOutput{AccountAliases: []string{"prod"}}, nil
}

type fakeEC2 struct{ region string }

func (f fakeEC2) denied() error {
	if f.region == "ap-east-1" {
		return &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "region disabled"}
	}
	return nil
}

func (f fakeEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{{RegionName: aws.String("eu-west-1")}, {RegionName: aws.String("ap-east-1")}}}, nil
}

func (f fakeEC2) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	if err := f.denied(); err != nil {
		return nil, err
	}
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-1"), CidrBlock: aws.String("10.0.0.0/16")}}}, nil
}

func (f fakeEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{SubnetId: aws.String("subnet-1"), VpcId: aws.String("vpc-1"), MapPublicIpOnLaunch: aws.Bool(true)}}}, nil
}

func (f fakeEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{{
		GroupId: aws.String("sg-1"), GroupName: aws.String("web"), VpcId: aws.String("vpc-1"),
		IpPermissions: []ec2types.IpPermission{{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(22), ToPort: aws.Int32(22),
			IpRanges: []ec2types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}},
	}}}, nil
}

func (f fakeEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	launched := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{{
		InstanceId: aws.String("i-1"), State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
		PrivateIpAddress: aws.String("10.0.1.5"), PublicIpAddress: aws.String("203.0.113.10"),
		NetworkInterfaces: []ec2types.InstanceNetworkInterface{{PrivateIpAddresses: []ec2types.InstancePrivateIpAddress{
			{PrivateIpAddress: aws.String("10.0.1.5")}, {PrivateIpAddress: aws.String("10.0.1.6")}}}},
		SecurityGroups:     []ec2types.GroupIdentifier{{GroupId: aws.String("sg-1")}},
		IamInstanceProfile: &ec2types.IamInstanceProfile{Arn: aws.String("arn:aws:iam::123456789012:instance-profile/web")},
		MetadataOptions:    &ec2types.InstanceMetadataOptionsResponse{HttpTokens: ec2types.HttpTokensStateOptional},
		Tags:               []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("web01")}},
		LaunchTime:         &launched,
	}}}}}, nil
}

type fakeS3 struct{}

func (fakeS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{Buckets: []s3types.Bucket{
		{Name: aws.String("public-site"), BucketRegion: aws.String("eu-west-1")},
		{Name: aws.String("private-logs"), BucketRegion: aws.String("eu-west-1")},
	}}, nil
}

func (fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	if *in.Bucket == "public-site" {
		return nil, &smithy.GenericAPIError{Code: "NoSuchPublicAccessBlockConfiguration"}
	}
	t := aws.Bool(true)
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
		BlockPublicAcls: t, IgnorePublicAcls: t, BlockPublicPolicy: t, RestrictPublicBuckets: t}}, nil
}

func (fakeS3) GetBucketPolicyStatus(_ context.Context, in *s3.GetBucketPolicyStatusInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error) {
	if *in.Bucket == "public-site" {
		return &s3.GetBucketPolicyStatusOutput{PolicyStatus: &s3types.PolicyStatus{IsPublic: aws.Bool(true)}}, nil
	}
	return nil, &smithy.GenericAPIError{Code: "NoSuchBucketPolicy"}
}

func (fakeS3) GetBucketAcl(context.Context, *s3.GetBucketAclInput, ...func(*s3.Options)) (*s3.GetBucketAclOutput, error) {
	return &s3.GetBucketAclOutput{}, nil
}

func TestCollect(t *testing.T) {
	reportDelay = time.Millisecond
	c := Clients{STS: fakeSTS{}, IAM: &fakeIAM{}, HomeRegion: "us-east-1",
		EC2: func(r string) EC2 { return fakeEC2{r} }, S3: func(string) S3 { return fakeS3{} }}
	s, err := Collect(context.Background(), c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.Account.ID != "123456789012" || s.Account.Alias != "prod" || *s.Account.RootMFA || !*s.Account.RootAccessKeys ||
		!s.Account.PasswordPolicyKnown || s.Account.PasswordPolicy != nil || s.Account.RootLastUsed != "2026-11-01T10:00:00Z" {
		t.Errorf("account = %+v", s.Account)
	}
	if strings.Join(s.Regions, ",") != "ap-east-1,eu-west-1" || len(s.Errors) != 1 || !strings.Contains(s.Errors[0], "ap-east-1") {
		t.Errorf("regions %v errors %v", s.Regions, s.Errors)
	}
	if len(s.Instances) != 1 || strings.Join(s.Instances[0].PrivateIPs, ",") != "10.0.1.5,10.0.1.6" || s.Instances[0].IMDSTokens != "optional" ||
		s.Instances[0].Name != "web01" || s.Instances[0].Region != "eu-west-1" || s.Instances[0].State != "running" {
		t.Errorf("instances = %+v", s.Instances)
	}
	if len(s.SecurityGroups) != 1 || s.SecurityGroups[0].Ingress[0].CIDRs[0] != "0.0.0.0/0" || s.SecurityGroups[0].Ingress[0].FromPort != 22 {
		t.Errorf("security groups = %+v", s.SecurityGroups)
	}
	u := s.IAM.Users[0]
	if !s.IAM.CredentialReport || !u.Password || u.MFA || u.PasswordLastUsed != "" || len(u.AccessKeys) != 1 ||
		u.AccessKeys[0].Rotated != "2022-03-04T05:06:07Z" || !u.AccessKeys[0].Active {
		t.Errorf("user = %+v", u)
	}
	if len(s.IAM.Policies) != 1 || !strings.Contains(s.IAM.Policies[0].Document, `"Action":"*"`) {
		t.Errorf("policies = %+v", s.IAM.Policies)
	}
	if r := s.IAM.Roles[0]; !strings.Contains(r.TrustPolicy, "ec2.amazonaws.com") || len(r.InstanceProfiles) != 1 || r.InlinePolicies[0].Document == "" {
		t.Errorf("role = %+v", r)
	}
	if b := s.Buckets[0]; b.Name != "private-logs" || !*b.BlockPublic || *b.PolicyPublic {
		t.Errorf("private bucket = %+v", b)
	}
	if b := s.Buckets[1]; b.Name != "public-site" || *b.BlockPublic || !*b.PolicyPublic || *b.ACLPublic {
		t.Errorf("public bucket = %+v", b)
	}
}

// One real round trip through the SDK: static credentials, endpoint override.
func TestNewClientsStaticCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(r.Header.Get("Authorization"), "Credential=AKIDEXAMPLE/") || strings.Contains(string(body)+r.Header.Get("Authorization"), "topsecret") {
			http.Error(w, "bad auth", http.StatusForbidden)
			return
		}
		if strings.Contains(r.Header.Get("Content-Type"), "json") {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = io.WriteString(w, `{"Account":"123456789012","Arn":"arn:aws:iam::123456789012:user/x","UserId":"AID"}`)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/x</Arn><UserId>AID</UserId><Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></GetCallerIdentityResponse>`)
	}))
	defer srv.Close()
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
	c, err := NewClients(context.Background(), Options{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "topsecret", Endpoint: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.STS.GetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil || aws.ToString(out.Account) != "123456789012" {
		t.Fatalf("%v %v", out, err)
	}
	if _, err := NewClients(context.Background(), Options{AccessKeyID: "AKID"}); err == nil {
		t.Error("key id without secret accepted")
	}
	if _, err := ParseRegions("eu-west-1, bogus"); err == nil {
		t.Error("bad region accepted")
	}
}
