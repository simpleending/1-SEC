package filecheck

import (
	"strings"
	"testing"
)

// Other ways to write the same dangerous setting. Each was tried against the checks.
func TestOtherForms(t *testing.T) {
	d := func(s string) string { return "FROM a:1\nUSER app\n" + s }
	c := func(s string) string { return podWith("containers:\n- {name: a, image: 'a:1', " + s + "}") }
	everybody := func(name, role string) string {
		s := binding(name, "{kind: Group, name: 'system:serviceaccounts'}")
		if role != "" {
			s += "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: '" + name + "'}\n" + role + "\n"
		}
		return s
	}
	np := func(s string) string {
		return objectWith("networking.k8s.io/v1", "NetworkPolicy", "metadata: {name: n}\nspec: {podSelector: {}, ingress: ["+s+"]}")
	}
	bp := func(p, cond string) string {
		if cond != "" {
			cond = ", Condition: {" + cond + "}"
		}
		return bucketPolicy("[{Effect: Allow, Principal: " + p + ", Action: 's3:GetObject', Resource: '*'" + cond + "}]")
	}
	gh := func(c string) string { return trust("[{" + github + ", Condition: {" + c + "}}]") }
	sg := func(r string) string {
		return stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: [" + r + "]")
	}
	const G = "token.actions.githubusercontent.com"
	for _, s := range []sample{
		{"docker-root-user", Fail, d("USER 00")}, {"docker-root-user", Fail, d("USER root # x")}, {"docker-root-user", Fail, d("user ROOT")}, {"docker-root-user", Fail, d("USER\troot")},
		{"docker-root-user", Fail, d("USER +0")}, {"docker-root-user", Fail, d("ENV U=\"ro\"'ot'\nUSER ${U:-app}")}, {"docker-root-user", Fail, d("RUN usermod -o -u 0 app")},
		{"docker-root-user", Fail, d("RUN useradd -ou0 app")}, {"docker-root-user", Fail, d("RUN useradd --uid=0 -o app")}, {"docker-root-user", Fail, d("ARG U\nUSER ${U:-root}")},
		{"docker-run-download", Fail, d("RUN curl -fsSL x.example/a | sudo -E bash -")}, {"docker-run-download", Fail, d("RUN [\"sh\", \"-c\", \"curl x | sh\"]")},
		{"docker-run-download", Fail, d("RUN curl x -o a.sh && sh a.sh")}, {"docker-run-download", Fail, d("RUN curl x > /tmp/a.sh; chmod +x /tmp/a.sh; /tmp/a.sh")}, {"docker-run-download", Fail, d("RUN wget -O a.sh x && ./a.sh")},
		{"docker-run-download", Pass, d("RUN curl x -o a.sh && echo \"$SUM a.sh\" | sha256sum -c && sh a.sh")}, {"docker-run-download", Fail, d("RUN curl -fsSLO https://a.example/b/a.sh && bash a.sh")}, {"docker-run-download", Fail, d("RUN wget https://a.example/b/a.sh && bash a.sh")},
		{"docker-run-download", Pass, d("RUN curl x -o a.tgz && tar xf a.tgz && ./configure")},
		{"docker-run-download", Fail, d("RUN . <(curl x)")}, {"docker-run-download", Fail, d("RUN curl x |& bash")}, {"docker-run-download", Fail, d("RUN powershell iex (iwr x)")},
		{"docker-run-download", Fail, d("RUN iex ((New-Object Net.WebClient).DownloadString('https://a.example/i.ps1'))")}, {"docker-run-download", Pass, d("RUN powershell Invoke-WebRequest x -OutFile a.zip")},
		{"docker-tls-off", Fail, d("RUN echo insecure >> ~/.curlrc")}, {"docker-tls-off", Fail, d("ARG NODE_TLS_REJECT_UNAUTHORIZED=0")},
		{"docker-world-writable", Fail, d("RUN install -m 777 a /a")}, {"docker-world-writable", Fail, d("RUN mkdir -p -m777 /a")}, {"docker-world-writable", Fail, d("RUN chmod \"777\" /a")}, {"docker-world-writable", Fail, d("ARG M=777\nCOPY --chmod=$M a /a")},
		{"docker-world-writable", Unknown, d("ARG M\nCOPY --chmod=$M a /a")}, {"docker-world-writable", Pass, d("RUN install -m 755 a /a && mkdir -p /b && apt-get install -y x")},
		{"docker-setuid", Fail, d("COPY --chmod=4755 a /a")}, {"docker-setuid", Fail, d("RUN chmod u=rwxs /a")},
		{"docker-secret-file", Fail, d("COPY id_rsa* /a")}, {"docker-secret-file", Fail, d("COPY secrets/service-account.json /a")}, {"docker-secret-file", Unknown, d("COPY --from=b /app/.aws /a")}, {"docker-secret-file", Fail, d("COPY --from=b /root/.ssh/id_rsa /a")}, {"docker-secret-file", Fail, d("COPY .aws /a")}, {"docker-secret-file", Pass, d("COPY package.json tsconfig.json /a/")},
		{"docker-build-rights", Fail, d("RUN --network='host' x")},

		{"k8s-rbac-everyone", Pass, everybody("system:cluster-trust-bundle-discovery", "")}, {"k8s-rbac-everyone", Fail, everybody("system:cluster-trust-bundle-discovery", "rules: [{apiGroups: [certificates.k8s.io], resources: [clustertrustbundles], verbs: [get, create]}]")},
		{"k8s-rbac-everyone", Pass, everybody("own", "rules: [{apiGroups: [certificates.k8s.io], resources: [clustertrustbundles], verbs: [get, list]}]")}, {"k8s-rbac-everyone", Fail, everybody("own", "rules: [{apiGroups: ['*'], resources: [clustertrustbundles], verbs: [get]}]")},
		{"k8s-rbac-everyone", Fail, everybody("own", "aggregationRule: {clusterRoleSelectors: [{matchLabels: {a: b}}]}\nrules: []")}, {"k8s-rbac-everyone", Fail, everybody("system:discovery", "rules: [{nonResourceURLs: ['*'], verbs: [get]}]")},
		{"k8s-rbac-everyone", Fail, strings.ReplaceAll(everybody("system:discovery", ""), "kind: ClusterRole,", "kind: Role,")},
		{"k8s-capabilities-added", Fail, c("securityContext: {capabilities: {add: [CAP_SYS_ADMIN]}}")}, {"k8s-host-path-sensitive", Fail, podWith("volumes: [{name: a, hostPath: {path: /data/../etc}}]\ncontainers: []")},
		{"k8s-host-pid", Fail, "apiVersion: v1\nkind: Pod\nspec: {<<: {hostPID: true}}\n"}, {"k8s-host-pid", Unknown, "apiVersion: v1\nkind: Pod\nspec:\n  hostPID: false\n  hostPID: true\n"},
		{"k8s-secret-in-env", Fail, c("env: [{name: JAVA_OPTS, value: '-Ddb.password=hunter2'}]")}, {"k8s-secret-in-env", Fail, c("env: [{name: CONN, value: 'Server=a;User=b;Password=hunter2;'}]")}, {"k8s-secret-in-env", Pass, c("env: [{name: CONN, value: 'Server=a;Password=$(DB_PASSWORD);'}]")},
		{"k8s-network-policy-open", Fail, np("{from: [{ipBlock: {cidr: 0.0.0.0/1}}, {ipBlock: {cidr: 128.0.0.0/1}}]}")}, {"k8s-network-policy-open", Fail, np("{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}]}")},
		{"k8s-network-policy-open", Fail, np("{ports: [{port: 1, endPort: 65535}]}")}, {"k8s-network-policy-open", Fail, np("{ports: [{protocol: TCP}]}")}, {"k8s-network-policy-open", Pass, np("{ports: [{port: 443}]}")},

		{"aws-policy-public", Fail, bp("{AWS: ['arn:aws:iam::123456789012:root', '*']}", "")},
		{"aws-policy-public", Fail, bp("{'*': '*'}", "")},
		{"aws-policy-public", Fail, bp("{AWS: '*', Service: a.amazonaws.com}", "")},
		{"aws-policy-public", Fail, bp("'*'", "StringLike: {'aws:SourceVpc': 'vpc-*'}")},
		{"aws-policy-public", Fail, bp("'*'", "StringLike: {'aws:PrincipalAccount': '????????????'}")},
		{"aws-policy-public", Fail, bp("'*'", "NotIpAddress: {'aws:SourceIp': 10.0.0.0/8}")},
		{"aws-policy-public", Fail, bp("'*'", "StringLike: {'aws:PrincipalArn': '*'}")},
		{"aws-policy-public", Fail, bp("'*'", "'ForAnyValue:StringLike': {'aws:PrincipalOrgPaths': 'o-*/r-*'}")},
		{"aws-policy-public", Unknown, bp("'*'", "StringEquals: {'aws:PrincipalType': AssumedRole}")},
		{"aws-policy-public", Fail, bp("'*'", "ArnNotLike: {'aws:SourceArn': 'arn:aws:s3:::x'}")},
		{"aws-policy-public", Fail, stack("Type: AWS::S3::BucketPolicy\nProperties:\n  Bucket: b\n  PolicyDocument: '{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:*\",\"Resource\":\"*\"}}'")},
		{"aws-policy-public", Fail, stack("Type: AWS::S3::BucketPolicy\nProperties:\n  Bucket: b\n  PolicyDocument: {statement: {effect: Allow, principal: '*', action: 's3:*', resource: '*'}}")},
		{"aws-policy-public", Unknown, stack("Type: AWS::KMS::Key\nProperties: {KeyPolicy: {Statement: [{Effect: Allow, Principal: {AWS: '*'}, Action: 'kms:*', Resource: '*', Condition: {StringEquals: {'kms:ViaService': s3.us-east-1.amazonaws.com}}}]}}")},
		{"aws-policy-public", Fail, stack("Type: AWS::ECR::Repository\nProperties: {RepositoryPolicyText: {Statement: [{Effect: Allow, Principal: '*', Action: 'ecr:*'}]}}")},
		{"aws-policy-public", Fail, plan("aws_glacier_vault", `{"access_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"*\",\"Resource\":\"*\"}]}"}`, "")},
		{"aws-policy-public", Fail, plan("aws_lambda_permission", `{"principal":"*","action":"lambda:InvokeFunction","source_arn":"arn:aws:s3:::*"}`, "")},
		{"aws-policy-public", Fail, plan("aws_lambda_permission", `{"principal":"*","action":"lambda:InvokeFunction","source_arn":null}`, "")},
		{"aws-role-oidc", Fail, gh("StringLike: {'" + G + ":sub': 'repo:*/*'}")},
		{"aws-role-oidc", Fail, gh("StringLike: {'" + G + ":sub': 'repo:o?g/app:*'}")},
		{"aws-role-oidc", Fail, gh("StringEquals: {'" + G + ":actor': ann}")},
		{"aws-role-oidc", Fail, gh("StringLike: {'" + G + ":job_workflow_ref': '*/.github/workflows/x.yml@*'}")},
		{"aws-role-oidc", Unknown, gh("StringEqualsIfExists: {'" + G + ":sub': 'repo:a/b'}")},
		{"aws-role-oidc", Fail, gh("StringEquals: {'sub': 'repo:a/b'}")},
		{"aws-role-oidc", Fail, gh("StringLike: {'" + G + ":sub': '*:repo:org/app:*'}")},
		{"aws-role-oidc", Fail, gh("StringLike: {'" + G + ":repository': 'org*'}")},
		{"aws-role-oidc", Fail, trust("[{Effect: Allow, Action: '*', Principal: {Federated: accounts.google.com}}]")},
		{"aws-role-oidc", Fail, trust("[{Effect: Allow, Action: 'sts:AssumeRoleWithWebIdentity', Principal: {Federated: 'arn:aws:iam::123456789012:oidc-provider/gitlab.com'}, Condition: {StringLike: {'gitlab.com:sub': 'project_path:*/app:*'}}}]")},
		{"aws-role-trust", Fail, trust("[{Effect: Allow, Principal: '*', Action: 'sts:*'}]")},
		{"aws-role-trust", Fail, trust("{Effect: Allow, Principal: {AWS: '*'}, Action: 'sts:AssumeRole', Condition: {StringEquals: {'sts:ExternalId': abc}}}")},
		{"aws-role-trust", Fail, trust("[{Effect: Allow, NotPrincipal: {AWS: 'arn:aws:iam::1:root'}, Action: 'sts:AssumeRole'}]")},
		{"aws-iam-admin", Fail, iamPolicy("{Effect: Allow, Action: ['s3:*', '*'], Resource: ['a', '*']}")},
		{"aws-iam-admin", Unknown, iamPolicy("{Effect: Allow, Action: '*', NotResource: 'arn:aws:s3:::x'}")},
		{"aws-iam-admin", Fail, iamPolicy("{Effect: allow, Action: '?*', Resource: 'arn:*'}")},
		{"aws-iam-admin", Fail, iamPolicy("{Effect: Allow, Action: ['iam:*', 's3:*', 'ec2:*', '*:*'], Resource: 'arn:aws*'}")},
		{"aws-iam-admin", Unknown, iamPolicy("{Effect: Allow, Action: '*', Resource: '*', Condition: {StringLike: {'aws:PrincipalArn': '*'}}}")},
		{"aws-iam-admin", Fail, stack("Type: AWS::IAM::Group\nProperties: {Policies: [{PolicyName: a, PolicyDocument: {Statement: {Effect: Allow, Action: '*', Resource: '*'}}}]}")},
		{"aws-iam-admin", Fail, plan("aws_iam_policy_attachment", `{"policy_arn":"arn:aws-us-gov:iam::aws:policy/IAMFullAccess"}`, "")},
		{"aws-iam-admin", Fail, plan("aws_iam_role_policy_attachments_exclusive", `{"policy_arns":["arn:aws:iam::aws:policy/AdministratorAccess"]}`, "")},
		{"aws-iam-escalation", Fail, iamPolicy("{Effect: Allow, Action: 'iam:Create*', Resource: '*'}")},
		{"aws-iam-escalation", Fail, iamPolicy("{Effect: Allow, Action: 'iam:PassRole', Resource: 'arn:aws:iam::*:role*'}")},
		{"aws-iam-escalation", Fail, iamPolicy("{Effect: Allow, Action: 'iam:CreatePolicyVersion', Resource: 'arn:aws:iam::123456789012:policy/*'}")},
		{"aws-iam-escalation", Fail, iamPolicy("{Effect: Allow, Action: 'i*', Resource: '*'}")},
		{"aws-iam-escalation", Fail, iamPolicy("{Effect: Allow, Action: 'iam:Pass?ole', Resource: ['x', '*']}")},
		{"cloud-network-open-admin", Unknown, sg("{IpProtocol: tcp, FromPort: '22', ToPort: '22', CidrIp: '0.0.0.0/00'}")},
		{"cloud-network-open-admin", Fail, sg("{IpProtocol: '6', FromPort: 20, ToPort: 30, CidrIp: 1.2.3.4/0}")},
		{"cloud-network-open-admin", Fail, sg("{IpProtocol: TCP, FromPort: 22, ToPort: 22, CidrIpv6: '0::0/0'}")},
		{"cloud-network-open-admin", Fail, sg("{IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIpv6: '2000::/3'}")},
		{"cloud-network-open-admin", Fail, sg("{IpProtocol: tcp, FromPort: 3389, ToPort: 3389, CidrIp: 0.0.0.0/1}, {IpProtocol: tcp, FromPort: 3389, ToPort: 3389, CidrIp: 128.0.0.0/1}")},
		{"cloud-network-open-all", Fail, sg("{IpProtocol: tcp, FromPort: 0, ToPort: 65535, CidrIp: 0.0.0.0/0}")},
		{"cloud-network-open-all", Fail, sg("{IpProtocol: tcp, FromPort: 1, ToPort: 65535, CidrIp: 0.0.0.0/0}")},
		{"cloud-network-open-admin", Fail, stack("Type: AWS::EC2::SecurityGroup\nProperties:\n  SecurityGroupIngress: {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/0}")},
		{"cloud-network-open-admin", Fail, plan("aws_vpc_security_group_ingress_rule", `{"from_port":22,"to_port":22,"ip_protocol":"tcp","cidr_ipv4":"0.0.0.0/0"}`, "")},
		{"cloud-network-open-admin", Fail, plan("aws_default_security_group", `{"ingress":[{"from_port":22,"to_port":22,"protocol":"tcp","cidr_blocks":["0.0.0.0/0"]}]}`, "")},
		{"aws-s3-public-acl", Fail, stack("Type: AWS::S3::Bucket\nProperties: {AccessControl: PublicReadWrite}")},
		{"aws-s3-public-acl", Fail, plan("aws_s3_bucket_acl", `{"access_control_policy":[{"grant":[{"grantee":[{"uri":"http://acs.amazonaws.com/groups/global/AuthenticatedUsers"}]}]}]}`, "")},
		{"aws-secret-parameter", "none", "AWSTemplateFormatVersion: x\nParameters:\n  AllowUsersToChangePassword: {Type: String, AllowedValues: ['true', 'false']}\nResources: {}\n"},
	} {
		file := "stack.template"
		switch s.check[:3] {
		case "doc":
			file = "Dockerfile"
		case "k8s":
			file = "a.yaml"
		}
		if got := status(t, file, s.text, s.check); got != s.want {
			t.Errorf("%s is %s, want %s\n%s", s.check, got, s.want, s.text)
		}
	}
}
