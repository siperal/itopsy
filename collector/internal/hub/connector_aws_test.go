// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	awsgraph "siperal.com/itopsy/collector/internal/aws"
	"siperal.com/itopsy/collector/pkg/awscollect"
)

// Minimal fakes: an account with nothing in it.
type emptySTS struct{}

func (emptySTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String("123456789012")}, nil
}

type emptyIAM struct{}

func (emptyIAM) GetAccountAuthorizationDetails(context.Context, *iam.GetAccountAuthorizationDetailsInput, ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	return &iam.GetAccountAuthorizationDetailsOutput{}, nil
}
func (emptyIAM) GenerateCredentialReport(context.Context, *iam.GenerateCredentialReportInput, ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error) {
	return &iam.GenerateCredentialReportOutput{}, nil
}
func (emptyIAM) GetCredentialReport(context.Context, *iam.GetCredentialReportInput, ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error) {
	return &iam.GetCredentialReportOutput{Content: []byte("user,arn\n")}, nil
}
func (emptyIAM) GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error) {
	return &iam.GetAccountSummaryOutput{}, nil
}
func (emptyIAM) GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error) {
	return &iam.GetAccountPasswordPolicyOutput{}, nil
}
func (emptyIAM) ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error) {
	return &iam.ListAccountAliasesOutput{}, nil
}

type emptyEC2 struct{}

func (emptyEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{}, nil
}
func (emptyEC2) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{}, nil
}
func (emptyEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{}, nil
}
func (emptyEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{}, nil
}
func (emptyEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{}, nil
}

type emptyS3 struct{}

func (emptyS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{}, nil
}
func (emptyS3) GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	return &s3.GetPublicAccessBlockOutput{}, nil
}
func (emptyS3) GetBucketPolicyStatus(context.Context, *s3.GetBucketPolicyStatusInput, ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error) {
	return &s3.GetBucketPolicyStatusOutput{}, nil
}
func (emptyS3) GetBucketAcl(context.Context, *s3.GetBucketAclInput, ...func(*s3.Options)) (*s3.GetBucketAclOutput, error) {
	return &s3.GetBucketAclOutput{}, nil
}

func TestAWSConnector(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin", SecretsKey: "k"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.ticketWG.Wait)
	h := srv.Handler()
	do := func(method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for _, bad := range []string{`{"regions": "mars-1"}`, `{"roleArn": "arn:aws:s3:::x"}`, `{"accessKeyId": "nope"}`} {
		if code, _ := do("PUT", "/api/v1/integrations/aws", bad); code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d", bad, code)
		}
	}
	if code, out := do("PUT", "/api/v1/integrations/aws", `{"enabled": true, "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "regions": "eu-west-1", "roleArn": "arn:aws:iam::123456789012:role/itopsy-audit", "externalId": "ext"}`); code != http.StatusOK {
		t.Fatalf("put: %d %v", code, out)
	}
	if _, out := do("POST", "/api/v1/integrations/aws/test", ""); out["ok"] != false {
		t.Errorf("test without the secret = %v", out)
	}
	if code, _ := do("PUT", "/api/v1/integrations/aws", `{"enabled": true, "accessKeyId": "AKIAIOSFODNN7EXAMPLE", "regions": "eu-west-1", "roleArn": "arn:aws:iam::123456789012:role/itopsy-audit", "externalId": "ext", "secrets": {"secretAccessKey": "wJalrXUtnFEMI"}}`); code != http.StatusOK {
		t.Fatal(code)
	}
	var got awscollect.Options
	srv.awsClients = func(_ context.Context, o awscollect.Options) (awscollect.Clients, error) {
		got = o
		return awscollect.Clients{STS: emptySTS{}, IAM: emptyIAM{}, HomeRegion: "us-east-1",
			EC2: func(string) awscollect.EC2 { return emptyEC2{} }, S3: func(string) awscollect.S3 { return emptyS3{} }}, nil
	}
	if _, out := do("POST", "/api/v1/integrations/aws/test", ""); out["ok"] != true {
		t.Errorf("test = %v", out)
	}
	if code, out := do("POST", "/api/v1/connectors/aws/run", ""); code != http.StatusAccepted {
		t.Fatalf("run: %d %v", code, out)
	}
	srv.ticketWG.Wait()
	if got.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" || got.SecretAccessKey != "wJalrXUtnFEMI" || got.RoleARN == "" || got.ExternalID != "ext" {
		t.Errorf("options = %+v", got)
	}
	st := srv.connectors.get("aws")
	if st.LastError != "" || st.LastJob == "" {
		t.Fatalf("state = %+v", st)
	}
	j := <-srv.queue
	f, err := os.Open(filepath.Join(j.dir, "aws", "123456789012.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if s, err := awsgraph.Parse(f); err != nil || strings.Join(s.Regions, ",") != "eu-west-1" {
		t.Errorf("snapshot: %v %+v", err, s)
	}

	// The hub's own credentials, and a failure.
	do("PUT", "/api/v1/integrations/aws", `{"enabled": true, "useDefaultCredentials": true}`)
	srv.awsClients = func(context.Context, awscollect.Options) (awscollect.Clients, error) {
		return awscollect.Clients{}, errors.New("no credentials in the chain")
	}
	do("POST", "/api/v1/connectors/aws/run", "")
	srv.ticketWG.Wait()
	if st := srv.connectors.get("aws"); !strings.Contains(st.LastError, "no credentials") {
		t.Errorf("state after failure = %+v", st)
	}
}

func TestAWSImport(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) int {
		r := httptest.NewRequest("POST", "/api/v1/import?type=aws", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	raw, err := os.ReadFile("../aws/testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	if code := post(string(raw)); code != http.StatusAccepted {
		t.Errorf("snapshot refused: %d", code)
	}
	if code := post(`{"format": "other"}`); code != http.StatusBadRequest {
		t.Errorf("foreign file accepted: %d", code)
	}
	if _, ok := allowedName("aws/123456789012.json"); !ok {
		t.Error("aws/*.json not allowed in bundles")
	}
}
