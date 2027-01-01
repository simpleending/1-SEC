package filecheck

import (
	"fmt"
	"strings"
	"testing"
)

func TestPublicPolicyConditions(t *testing.T) {
	for condition, want := range map[string]string{
		`{ArnLike: {aws:PrincipalArn: 'arn:aws:iam::*:role/*'}}`:                                         Fail,
		`{ArnLike: {aws:SourceArn: 'arn:aws:sns:*:*:*'}}`:                                                Fail,
		`{StringLike: {aws:PrincipalOrgID: 'o-*'}}`:                                                      Fail,
		`{StringLike: {aws:userid: '*:*'}}`:                                                              Fail,
		`{'ForAllValues:StringEquals': {aws:PrincipalOrgID: o-abcdefghij}}`:                              Fail,
		`{StringNotEquals: {aws:SourceAccount: '123456789012'}}`:                                         Fail,
		`{StringEqualsIfExists: {aws:SourceAccount: '123456789012'}}`:                                    Fail,
		`{IpAddress: {aws:SourceIp: [0.0.0.0/1, 128.0.0.0/1]}}`:                                          Fail,
		`{Null: {aws:PrincipalOrgID: false}}`:                                                            Fail,
		`{StringLike: {aws:Referer: 'https://example.com/*'}}`:                                           Fail,
		`{ArnLike: {aws:SourceArn: !Sub 'arn:aws:sns:${AWS::Region}:*:*'}}`:                              Fail,
		`{StringNotEquals: {aws:SourceAccount: !Ref AWS::AccountId}}`:                                    Fail,
		`{StringEquals: {aws:SourceAccount: !Ref AWS::AccountId}}`:                                       Pass,
		`{ArnLike: {aws:SourceArn: !Sub 'arn:${AWS::Partition}:sns:*:${AWS::AccountId}:*'}}`:             Pass,
		`{ArnEquals: {aws:SourceArn: !GetAtt Topic.Arn}}`:                                                Unknown, // no such resource here
		`{StringEquals: {aws:PrincipalOrgID: !Ref Given}}`:                                               Unknown,
		`{StringEquals: {aws:PrincipalOrgID: o-abcdefghij}}`:                                             Pass,
		`{StringEquals: {aws:SourceVpce: vpce-1234}}`:                                                    Pass,
		`{StringLike: {aws:userid: 'AROAEXAMPLEEXAMPLE12:*'}}`:                                           Pass,
		`{StringEquals: {aws:PrincipalTag/team: a}}`:                                                     Unknown,
		`{StringEquals: {s3:DataAccessPointAccount: '123456789012'}, Bool: {aws:SecureTransport: true}}`: Pass,
	} {
		text := bucketPolicy("[{Effect: Allow, Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: " + condition + "}]")
		if got := status(t, "stack.template", text, "aws-policy-public"); got != want {
			t.Errorf("policy with %s: %s, want %s", condition, got, want)
		}
		if strings.Contains(condition, "s3:") || want == Unknown {
			continue
		}
		text = trust("[{Effect: Allow, Principal: {AWS: '*'}, Action: 'sts:AssumeRole', Condition: " + condition + "}]")
		if got := status(t, "stack.template", text, "aws-role-trust"); got != want {
			t.Errorf("role with %s: %s, want %s", condition, got, want)
		}
	}
	for source, want := range map[string]string{"'*'": Fail, "'arn:aws:s3:::*'": Fail, "'arn:aws:execute-api:*:*:*'": Fail, "'arn:aws:s3:::mine'": Pass, "!Sub 'arn:aws:sns:us-east-1:${AWS::AccountId}:x'": Pass, "!Ref Given": Unknown} {
		text := stack("Type: AWS::Lambda::Permission\nProperties: {Principal: '*', Action: 'lambda:InvokeFunction', SourceArn: " + source + "}")
		if got := status(t, "stack.template", text, "aws-policy-public"); got != want {
			t.Errorf("function with %s: %s, want %s", source, got, want)
		}
	}
	// The name of a resource in the same file.
	text := bucketPolicy("[{Effect: Allow, Principal: '*', Action: 's3:GetObject', Resource: '*', Condition: {ArnEquals: {aws:SourceArn: !GetAtt Trail.Arn}}}]") + "  Trail: {Type: AWS::CloudTrail::Trail}\n"
	if got := status(t, "stack.template", text, "aws-policy-public"); got != Pass {
		t.Errorf("own trail: %s", got)
	}
}

func TestSignInConditions(t *testing.T) {
	for condition, want := range map[string]string{
		`StringLike: {HOST:sub: 'repo:*:ref:refs/heads/main'}`:                              Fail,
		`StringLike: {HOST:sub: 'repo:my*'}`:                                                Fail,
		`StringLike: {HOST:sub: 'repo:*/app:*'}`:                                            Fail,
		`StringNotEquals: {HOST:sub: 'repo:evil/x:ref:refs/heads/main'}`:                    Fail,
		`'ForAllValues:StringLike': {HOST:sub: 'repo:org/app:*'}`:                           Fail,
		`StringLike: {HOST:sub: ['repo:org/app:*', '*']}`:                                   Fail,
		`StringEquals: {HOST:environment: production}`:                                      Fail,
		`StringLike: {HOST:sub: !Sub 'repo:*/${Given}:*'}`:                                  Fail,
		`StringLike: {HOST:sub: !Sub 'repo:${Given}:*'}`:                                    Unknown,
		`StringLike: {HOST:sub: !Sub 'repo:org/${Given}:*'}`:                                Pass,
		`StringEquals: {HOST:repository_owner: org}`:                                        Pass,
		`StringLike: {HOST:sub: 'repo:org/*'}, StringEquals: {HOST:aud: sts.amazonaws.com}`: Pass,
	} {
		text := trust("[{" + github + ", Condition: {" + strings.ReplaceAll(condition, "HOST", "token.actions.githubusercontent.com") + "}}]")
		if got := status(t, "stack.template", text, "aws-role-oidc"); got != want {
			t.Errorf("%s: %s, want %s", condition, got, want)
		}
	}
}

func TestStrongRights(t *testing.T) {
	for statement, want := range map[string][2]string{ // all rights, rights that lead there
		"Action: 'iam:*Policy', Resource: '*'":                                                                       {Pass, Fail},
		"Action: 'iam:P*', Resource: '*'":                                                                            {Pass, Fail},
		"Action: 'IAM:passrole', Resource: '*'":                                                                      {Pass, Fail},
		"Action: 'iam:*', Resource: 'arn:aws:iam::*:*'":                                                              {Pass, Fail},
		"Action: 'iam:PassRole', Resource: 'arn:aws:iam::*:role/*'":                                                  {Pass, Fail},
		"Action: 'iam:PassRole', Resource: !Sub 'arn:${AWS::Partition}:iam::${AWS::AccountId}:role/*'":               {Pass, Fail},
		"Action: 'iam:*', Resource: '*', Condition: {Bool: {aws:SecureTransport: 'true'}}":                           {Pass, Fail},
		"Action: '*:*', Resource: '*'":                                                                               {Fail, Pass},
		"Action: '**', Resource: ['arn:aws:s3:::a', '**']":                                                           {Fail, Pass},
		"Action: '*', Resource: 'arn:aws:*:*:*:*'":                                                                   {Fail, Pass},
		"NotAction: 's3:*', Resource: '*'":                                                                           {Pass, Fail},
		"NotAction: 'iam:*', Resource: '*'":                                                                          {Unknown, Pass},
		"Action: 'iam:PassRole', Resource: '*', Condition: {StringEquals: {iam:PassedToService: ec2.amazonaws.com}}": {Pass, Unknown},
		"Action: 'iam:PassRole', Resource: 'arn:aws:iam::123456789012:role/app-*'":                                   {Pass, Pass},
		"Action: 'iam:PassRole', Resource: !Sub 'arn:aws:iam::${AWS::AccountId}:role/${AWS::StackName}-*'":           {Pass, Pass},
		"Action: ['iam:Get*', 'iam:List*'], Resource: '*'":                                                           {Pass, Pass},
		"Action: '*', Resource: 'arn:aws:s3:::mine/*'":                                                               {Pass, Pass},
		"Action: 'iam:*', Resource: !Ref Given":                                                                      {Pass, Unknown},
	} {
		text := iamPolicy("{Effect: Allow, " + statement + "}")
		for i, check := range []string{"aws-iam-admin", "aws-iam-escalation"} {
			if got := status(t, "stack.template", text, check); got != want[i] {
				t.Errorf("%s: %s is %s, want %s", statement, check, got, want[i])
			}
		}
	}
	text := stack("Type: AWS::IAM::User\nProperties: {ManagedPolicyArns: ['arn:aws:iam::aws:policy/IAMFullAccess']}")
	if got := status(t, "stack.template", text, "aws-iam-admin"); got != Fail {
		t.Errorf("IAMFullAccess: %s", got)
	}
}

func TestOpenBucketsInPlans(t *testing.T) {
	everyone := `{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}`
	uri := "http://acs.amazonaws.com/groups/"
	for _, s := range []sample{
		{"aws-policy-public", Fail, plan("aws_s3_bucket", `{"bucket":"b","policy":"`+everyone+`"}`, "")},
		{"aws-policy-public", Fail, plan("aws_efs_file_system_policy", `{"policy":"`+everyone+`"}`, "")},
		{"aws-policy-public", Unknown, plan("aws_s3_bucket", `{"bucket":"b"}`, `{"policy":true}`)},
		{"aws-s3-public-acl", Fail, plan("aws_s3_bucket", `{"bucket":"b","grant":[{"type":"Group","permissions":["READ"],"uri":"`+uri+`global/AllUsers"}]}`, "")},
		{"aws-s3-public-acl", Unknown, plan("aws_s3_bucket", `{"bucket":"b","grant":[{"type":"Group","permissions":["READ"]}]}`, `{"grant":[{"uri":true}]}`)},
		{"aws-s3-public-acl", Pass, plan("aws_s3_bucket", `{"bucket":"b","acl":"private","grant":[{"type":"Group","permissions":["WRITE"],"uri":"`+uri+`s3/LogDelivery"}]}`, "")},
		{"cloud-network-open-admin", Fail, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 5439, ToPort: 5439, CidrIp: 0.0.0.0/0}]")},
		{"cloud-network-open-admin", Fail, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/1}]")},
		{"cloud-network-open-admin", Unknown, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [{IpProtocol: tcp, FromPort: 22, ToPort: 22, SourcePrefixListId: pl-1}]")},
	} {
		if got := status(t, "stack.template", s.text, s.check); got != s.want {
			t.Errorf("%s is %s, want %s\n%s", s.check, got, s.want, s.text)
		}
	}
}

func TestRepeatedResources(t *testing.T) {
	text := "AWSTemplateFormatVersion: '2010-09-09'\nTransform: AWS::LanguageExtensions\nResources:\n  'Fn::ForEach::Buckets':\n  - Name\n  - [a, b]\n  - 'Bucket${Name}': {Type: AWS::S3::Bucket, Properties: {AccessControl: PublicRead}}\n"
	if got := status(t, "stack.template", text, "aws-s3-public-acl"); got != Fail {
		t.Errorf("bucket in a loop: %s", got)
	}
	report, _ := Stream(strings.NewReader(strings.ReplaceAll(text, "ForEach", "Other")), "x.template")
	if !report.Incomplete() {
		t.Error(fmt.Sprint("resources that are made later were not reported: ", report.Notes))
	}
}
