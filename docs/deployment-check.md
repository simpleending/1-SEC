# Deployment check

Finds dangerous settings in deployment files before you use them, and in a [running Kubernetes cluster](#check-a-running-cluster). It only reads: it starts no other program and changes nothing. For files it uses no network.

```bash
1sec check --files deploy/                       # a folder
1sec check --files Dockerfile                    # one file
helm template my-chart | 1sec check --files -    # the output of another program
```

## What is read

| File | How it is found |
|---|---|
| Kubernetes YAML or JSON | `apiVersion` and `kind` in a `.yaml`, `.yml` or `.json` file. Several documents in one file, lists, and every kind that starts pods, also from add-ons that use the usual `spec.template`, and Argo Workflows |
| Dockerfile | `Dockerfile`, `Containerfile`, and names such as `Dockerfile.prod` or `web.Dockerfile` |
| Docker Compose file | A file with `compose` in its name that has `services`, and any other YAML file where a service has an `image` or a `build` |
| CloudFormation template, YAML or JSON | `AWSTemplateFormatVersion`, or resources with AWS types. The short tags such as `!Ref` are understood |
| Terraform source files | `.tf` and `.tf.json`, and `.tofu` and `.tofu.json` of OpenTofu. The files of one folder are read together. See [Terraform files](#terraform-files) |
| Terraform plan or state as JSON | The output of `terraform show -json` |

These are not read, and the result says so:

- Terraform modules that come from elsewhere, such as a registry or another repository.
- Helm charts that are not filled in. Use `helm template`, as above.
- The changes of a Kustomization. Use `kubectl kustomize FOLDER | 1sec check --files -`.
- Pods of an add-on that writes them in a form of its own, such as a Tekton Task. The result names the object.
- What AWS adds to a template with a `Transform`, such as AWS::Serverless resources.

The folders `.git`, `node_modules` and `.terraform` are passed over. Links that leave the folder are not followed.

## Results

- **fail**: the setting is in the file and is dangerous, or it is missing and the default is dangerous.
- **unknown**: the value is filled in later. Examples are `{{ .Values.x }}`, `${NAME}`, a CloudFormation parameter (also one with a default), and a value that Terraform knows only after it ran. Unknown is never a pass.
- **skipped**: you accepted it with a comment.

Each result has the file, the line, why it matters and what to change. Values of passwords and keys are never shown. The line of a Terraform plan is the line in the JSON file, so use the address of the resource there.

For a name such as `DB_PASS`, the value decides. A password counts as written in the file. A word that could also be the name of a stored secret, such as `prod-db-credentials`, is unknown. Put the value into a secret store and refer to it.

### Dockerfiles

A Dockerfile is read by the rules of BuildKit, the builder of Docker:

- An `ARG` with a default counts with that default, as in a plain `docker build`.
- The `escape` line, here-documents and lines that go on are understood. A here-document without an end, and an instruction that is not known here, are reported and give exit code 2, because the lines after them cannot be judged.
- `ONBUILD` lines count for the image that is built from this one, and not for this image.

### Terraform files

The program reads the source files itself. It starts no Terraform, loads no provider and needs no account. Only what the files of one folder decide is worked out:

- Fixed values, texts with `${ }`, here-documents, lists, maps, `jsonencode`, `data "aws_iam_policy_document"`, and references to `local`, to `var` and to a setting that another resource in the folder writes.
- A variable counts with its default, and with the value in `terraform.tfvars` or `*.auto.tfvars`, because Terraform reads these files by itself. Other files with values, `-var` and `TF_VAR_...` are not seen. When another folder of this check calls the folder as a module, the variables it fills in are unknown.
- Everything else is **unknown**: other functions, `for`, `dynamic` blocks, modules from elsewhere, other `data` sources, values that the provider fills in, and settings that an override file changes. A resource with a `count` or `for_each` that is not fixed can be unknown, but not a fail. With `count = 0` it is left out.

A plan knows more than the source files: functions, modules and the defaults of the provider. For the full picture check the plan too:

```bash
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
1sec check --files plan.json
```

A plan can hold passwords in readable form. Keep `plan.json` out of your repository and delete it after the check.

A source file can have 4 MiB. A file that is broken or too large is reported, and gives exit code 2.

### Docker Compose files

- A variable with a default, such as `${TAG:-latest}`, counts with the default, because Compose uses it where nothing else is set. A variable without one is filled in later, so the result is unknown. The `.env` file is not read.
- YAML anchors and `<<` are followed. For `extends` and `include` only what is written in the file is checked, and the result says so.
- Files of a person, such as `/home/anna/photos`, are fine as a volume. The whole home folder and the folders with keys in it, such as `~/.ssh`, are not.
- A service without `user` is not reported, because the image decides. Check the Dockerfile for that.

## In a build

| Exit code | Meaning |
|---|---|
| 0 | No check failed. There can be unknown results |
| 1 | At least one check failed |
| 2 | The result does not cover everything: a file was broken or too large, nothing was found that these checks know, or an option is wrong |

```bash
1sec check --files . --fail-on medium            # low results are shown, but give no exit code 1
1sec check --files . --strict                    # also 2 when something is unknown or was not read
1sec check --files . --format sarif --output result.sarif
1sec check --files . --format html --output result.html   # a page to read or print; csv for a spreadsheet
```

`--format` is `table`, `json`, `csv`, `html` or `sarif`. SARIF is the format that code scanning pages such as the one of GitHub read. Run the command at the top of the repository, so that the paths match.

To start with an old project, save the present state and report only what is new:

```bash
1sec check --files . --json --output known.json
1sec check --files . --new-only known.json
```

A finding counts as known when the check, file, resource and detail are the same. The line may move.

## Accept one finding

Write a comment with the name of the check and a reason:

```yaml
containers:
  # 1sec:skip k8s-privileged the storage driver mounts disks
  - name: driver
```

- It works for one check only. There is no way to skip all checks.
- Without a reason it has no effect, and the result says so.
- On a line, or before it, the comment covers the container, resource or Dockerfile step that it stands in. Before the first line of a document it covers the whole document.
- Accepted findings stay in the result with their reason.
- JSON has no comments. Use `--new-only` there.

## Check a running cluster

```bash
1sec check --cluster                                  # the current context of your kubeconfig
1sec check --cluster --kubeconfig read.conf --context prod
```

This does the Kubernetes checks below on what runs now, whoever put it there. One more check is only for a cluster: a namespace with pods and without a network policy. The options for a build, `--new-only` and the output formats work as for files.

The key comes from `--kubeconfig`, else from `KUBECONFIG`, else from `~/.kube/config`, else from the service account of the pod that 1sec runs in. A token, a token file and a client certificate work.

What it does on the network:

- It only sends GET requests, to a fixed list of addresses. It lists namespaces, service accounts, services, ingresses, network policies, roles and bindings, everything that starts pods, pods, and the names of the API groups.
- It never asks for Secrets or ConfigMaps.
- It always checks the certificate of the server. A kubeconfig with `insecure-skip-tls-verify` is refused, and so is a server without TLS.
- It starts no other program. Many kubeconfigs of AWS, Google and Azure start one to sign in (`exec`). Those are refused. Use the account below.

How to read the result:

- **What the account may not read is unknown**, with the reason, and the exit code is 2 when no check failed.
- **Parts of the cluster itself** are shown apart and do not change the exit code. These are the namespaces `kube-system`, `kube-public` and `kube-node-lease`, and the roles that each cluster comes with. A role that only has the name or the label of such a role, and a default role that somebody gave to another account, still count as yours. They often need strong rights. An attacker with administrator rights can put a pod there too, so look for names that you do not know.
- A pod is named only when it differs from the Deployment or other object that started it, for example when somebody changed it or when a mesh adds a container.
- Pods that have ended are not checked. Comments do not exist in a cluster, so use `--new-only` for what you accept.

### An account that can only read this

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: onesec-check, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: onesec-check}
rules:
  - apiGroups: [""]
    resources: [namespaces, serviceaccounts, services, replicationcontrollers, pods]
    verbs: [list]
  - apiGroups: [apps]
    resources: [deployments, daemonsets, statefulsets, replicasets]
    verbs: [list]
  - apiGroups: [batch]
    resources: [jobs, cronjobs]
    verbs: [list]
  - apiGroups: [networking.k8s.io]
    resources: [ingresses, networkpolicies]
    verbs: [list]
  - apiGroups: [rbac.authorization.k8s.io]
    resources: [clusterroles, clusterrolebindings, roles, rolebindings]
    verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: onesec-check}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: onesec-check}
subjects:
  - {kind: ServiceAccount, name: onesec-check, namespace: kube-system}
```

Apply it, then make a kubeconfig with a key for one hour:

```bash
cp ~/.kube/config read.conf && chmod 600 read.conf
kubectl --kubeconfig read.conf config set-credentials onesec-check --token="$(kubectl -n kube-system create token onesec-check --duration 1h)"
kubectl --kubeconfig read.conf config set-context --current --user onesec-check
1sec check --cluster --kubeconfig read.conf
```

The copy still has your other keys, so delete it afterwards.

### Let the engine repeat it

The running engine can do this check every 6 hours and at each start. It is off until you add the source:

```yaml
collectors:
  enabled: true
  state_dir: "/var/lib/1sec/collectors"    # keeps the known findings over a restart
  sources:
    - {type: cluster_posture, log_path: /etc/1sec/read.conf}
```

`log_path` is a kubeconfig with the account above, or `pod` when the engine runs in the cluster. For a long time use a token file that Kubernetes renews, or a client certificate: a token from `create token` ends. In a pod, give its service account the role above and mount its key (`automountServiceAccountToken: true`, in the Helm chart `serviceAccount.automountToken`).

- **The first look** gives one alert with the sum and the worst findings.
- **After that** each object with a new finding of high or medium severity gives one alert, with the reason and the fix. All findings of one object share it. Low ones are only in the status.
- **No alert** comes when a finding goes away, and none when the same one is back within 7 days. Pods and jobs whose names only differ in the made-up part at the end count as one. With more than 20 objects in one look, the last alert covers the rest.
- **What is unknown stays open.** When the cluster does not answer, or the account may not read something, no finding counts as gone, and the state of the source is not `current`.
- **The parts of the cluster itself** raise no alert, also not when they change. The status only counts them. To see them, run `1sec check --cluster`.

Accept a finding for one object until a day. Write the names as `1sec check --cluster` shows them, without the container:

```yaml
collectors:
  accepted_findings:
    - {finding: k8s-privileged, resource: DaemonSet net/agent, reason: "the network plug-in needs it", until: 2027-06-30}
```

`GET /api/v1/status` shows the result under `cluster_posture`. Without `state_dir` a restart begins with the first look again. The state file holds names of objects, and no keys.

## Check a GitHub repository

```sh
GITHUB_TOKEN=... 1sec check --github octocat/hello-world
```

This reads the settings of one repository and changes nothing. `--json`, `--format sarif`, `csv` and `html`, `--new-only`, `--fail-on`, `--strict` and `--output` work as above. Set the token with the tools of your shell or password manager so that it does not stay in the history. 1-SEC does not show or store it.

These are all requests. Each is a GET to `https://api.github.com`:

| Request | Right of a fine-grained token | For |
|---|---|---|
| `/repos/OWNER/NAME` | Metadata: read. Secret scanning also needs Administration: read | Default branch, secret scanning |
| `/repos/OWNER/NAME/branches/BRANCH` | Contents: read | Whether the default branch is protected |
| `/repos/OWNER/NAME/branches/BRANCH/protection` | Administration: read | Classic branch protection, only for a protected branch |
| `/repos/OWNER/NAME/rules/branches/BRANCH` | Metadata: read | Rulesets of the repository and the organization |
| `/repos/OWNER/NAME/actions/permissions/workflow` | Administration: read | Default rights of workflows |
| `/repos/OWNER/NAME/keys` | Administration: read | Deploy keys |
| `/repos/OWNER/NAME/hooks` | Webhooks: read | Webhooks |
| `/repos/OWNER/NAME/collaborators` | Metadata: read, by somebody with write rights | One-person projects, administrators from outside the organization |
| `/orgs/OWNER` | A token of an owner of the organization | Required second factor |

So create a fine-grained token for the one repository with read rights for Administration, Contents, Metadata and Webhooks. A token with fewer rights also works: what it may not see is `unknown`, and with `--strict` the exit code is then 2. Without a token GitHub shows only the public part.

A GitHub Enterprise server needs its API address: `--github-api https://github.example.com/api/v3`. It is an option and not a line in the configuration, because the configuration can come from the current folder, and the token would go to the address in it. Redirects are not followed, so use the present name of a renamed repository.

| Check | Severity | What it finds |
|---|---|---|
| `github-branch-unprotected` | medium | The default branch has no branch protection and no ruleset that protects it |
| `github-no-review` | medium | No approval is needed |
| `github-force-push` | medium | Force pushes are allowed |
| `github-workflow-write` | medium | Workflows get write rights by default |
| `github-workflow-approve` | medium | Workflows may approve pull requests |
| `github-deploy-key-write` | medium | A deploy key has write rights |
| `github-deploy-key-old` | low | A deploy key is older than a year |
| `github-webhook-tls` | medium | A webhook uses http, or the certificate is not checked |
| `github-webhook-secret` | low | A webhook has no secret |
| `github-secret-scanning` | medium | Secret scanning is off |
| `github-push-protection` | medium | Push protection is off |
| `github-org-second-factor` | medium | The organization does not require a second factor |
| `github-outside-admin` | medium | Somebody outside the organization is an administrator |

Everything is low for an archived repository and for a private one with a single collaborator. Secret scanning is low for every private repository, because it can need a paid plan.

Not checked: who may go around a rule, other branches, rights in the workflow files (see [`1sec scan project`](project-scan.md)), apps, and the webhooks and default rights of the organization itself.

## Limits

- The checks are our own selection from public guidance: the Kubernetes Pod Security Standards, the Kubernetes hardening guide of NSA and CISA, and the documentation of Docker, AWS, Microsoft and Google. It is not a benchmark, and passing it does not mean a deployment is secure.
- Azure and Google resources have few checks.
- A JSON file is read up to 16 MiB, other files up to 4 MiB. One run reads up to 256 MiB and 200,000 files and folders, 40 levels deep, with up to 20,000 documents in one YAML file. A run takes up to 2 minutes. What is beyond a limit is reported and gives exit code 2.
- In a cluster, one list answer may have 32 MiB and one run 512 MiB and 10 minutes. What is beyond a limit is unknown.
- In a cluster, it is not checked whether the network plugin enforces network policies. When the cluster has policies of Cilium, Calico or another own kind, a namespace without a usual NetworkPolicy is unknown.
- In a cluster, other objects are not read: custom resources, admission rules, the settings of the nodes and of the API server, and the programs inside images.
- Modules, nested stacks and files at other places are not loaded.
- A condition in an AWS policy limits access only when it names whom it lets in. `arn:aws:iam::*:role/*`, an organisation `o-*` and a condition with `ForAllValues` let everybody in, so they count as no limit. Conditions that are not common are unknown.
- A role for GitHub Actions must name the owner and the repository. `repo:*`, `repo:my*` and `repo:*/app:*` also fit repositories of other people.
- Dangerous steps are known in their usual forms. A build script that is copied into the image, and a download that runs in a later step, are not followed.
- A whole folder that is copied, such as `COPY . .`, can hold files with keys. Only names in the Dockerfile are checked, so list such files in `.dockerignore`.
- In a CloudFormation template `!If` is unknown, unless both ways are the same.

## The checks

"baseline" and "restricted" are the levels of the Pod Security Standards that ask for a setting.

### Kubernetes

| Check | Severity | What it finds |
|---|---|---|
| `k8s-privileged` | high | Container runs privileged (baseline) |
| `k8s-host-pid` | high | Pod sees the processes of the node (baseline) |
| `k8s-host-ipc` | high | Pod shares memory channels with the node (baseline) |
| `k8s-host-network` | high | Pod uses the network of the node (baseline) |
| `k8s-host-cgroup` | high | Container uses the cgroup view of the node (baseline) |
| `k8s-host-process` | high | Windows container runs on the node itself (baseline) |
| `k8s-capabilities-added` | high | Container gets strong extra rights (baseline) |
| `k8s-host-path-sensitive` | high | Pod mounts a sensitive folder of the node (baseline) |
| `k8s-host-path` | medium | Pod mounts a folder of the node (baseline) |
| `k8s-host-port` | medium | Container opens a port on the node (baseline) |
| `k8s-probe-host` | low | Health check goes to another host (baseline) |
| `k8s-apparmor-off` | medium | AppArmor is turned off (baseline) |
| `k8s-selinux` | medium | Own SELinux user, role or type (baseline) |
| `k8s-proc-mount` | high | Protected parts of /proc are open (baseline) |
| `k8s-seccomp-off` | medium | The system call filter is turned off (baseline) |
| `k8s-sysctls` | medium | Pod changes kernel settings that are not safe (baseline) |
| `k8s-seccomp-default` | low | No system call filter is asked for (restricted) |
| `k8s-privilege-escalation` | medium | Programs can gain more rights than they started with (restricted) |
| `k8s-run-as-non-root` | medium | Container may run as root (restricted) |
| `k8s-run-as-root` | medium | Container is told to run as root (restricted) |
| `k8s-capabilities-kept` | low | Container keeps rights it probably does not need (restricted) |
| `k8s-proc-mount-own-users` | low | Protected parts of /proc are open, in a pod with its own users (restricted) |
| `k8s-volume-types` | low | Volume type goes around the storage rules of the cluster (restricted) |
| `k8s-read-only-root` | low | Container can change its own program files |
| `k8s-memory-limit` | low | No memory limit |
| `k8s-image-latest` | low | Image without a fixed version |
| `k8s-default-account-token` | low | Pod gets a key to the cluster API that it did not ask for |
| `k8s-secret-in-env` | high | Password or key written in the file |
| `k8s-rbac-everything` | high | Role allows everything |
| `k8s-rbac-escalate` | high | Role can give itself more rights |
| `k8s-rbac-secrets` | medium | Role reads secrets of all namespaces |
| `k8s-rbac-exec` | medium | Role can run commands in running pods |
| `k8s-rbac-cluster-admin` | high | All rights are given with cluster-admin |
| `k8s-rbac-anonymous` | high | Rights for callers that did not sign in |
| `k8s-rbac-everyone` | medium | Rights for every account of the cluster |
| `k8s-service-external-ips` | medium | Service claims outside addresses |
| `k8s-service-open` | low | Service is open outside the cluster |
| `k8s-ingress-no-tls` | medium | Ingress without TLS |
| `k8s-ingress-snippet` | medium | Ingress adds its own server configuration |
| `k8s-network-policy-open` | medium | Network policy lets everything in |
| `k8s-network-policy-missing` | low | Namespace without a network policy |
| `k8s-namespace-standard` | low | Namespace accepts dangerous pods |
| `k8s-secret-in-file` | high | Values of a Secret are written in the file |

### Dockerfile

| Check | Severity | What it finds |
|---|---|---|
| `docker-root-user` | medium | Image runs as root |
| `docker-image-latest` | low | Base image without a fixed version |
| `docker-secret-value` | high | Password or key written in the Dockerfile |
| `docker-secret-argument` | medium | Secret is passed as a build argument |
| `docker-secret-file` | high | File with keys is copied into the image |
| `docker-add-url` | medium | ADD loads a file without checking it |
| `docker-run-download` | medium | Downloaded script is run at once |
| `docker-tls-off` | high | Certificate check is turned off |
| `docker-unsigned-packages` | high | Packages are installed without a signature check |
| `docker-world-writable` | medium | Files that every user can change |
| `docker-setuid` | medium | Program that runs with the rights of its owner |
| `docker-sudo` | low | Image has sudo |
| `docker-set-password` | high | Password of an account is set in the build |
| `docker-ssh-server` | low | Image has an SSH server |
| `docker-build-rights` | medium | Build step gets the rights or the network of the build computer |

### Docker Compose

| Check | Severity | What it finds |
|---|---|---|
| `compose-privileged` | high | Service runs privileged |
| `compose-docker-socket` | high | Service can control Docker |
| `compose-host-path` | high | Service can use folders of the host system |
| `compose-capabilities-added` | high | Service gets strong extra rights |
| `compose-host-namespace` | medium | Service shares the network or the processes of the host |
| `compose-protection-off` | medium | Protection of the container is turned off |
| `compose-secret-value` | high | Password or key written in the Compose file |
| `compose-open-database` | medium | Database or control port is open to the network |
| `compose-no-password` | medium | Service works without a password |
| `compose-root-user` | medium | Service is set to run as root |
| `compose-image-latest` | low | Image without a fixed version |

### Cloud resources

| Check | Severity | What it finds |
|---|---|---|
| `cloud-network-open-all` | high | Every port is open to the internet |
| `cloud-network-open-admin` | high | Remote access or a database is open to the internet |
| `cloud-database-public` | high | Database has a public address |
| `aws-s3-public-block` | medium | Protection against public buckets is turned off |
| `aws-s3-public-acl` | high | Bucket is public through its access list |
| `aws-policy-public` | high | Policy lets everybody in |
| `aws-database-encryption` | medium | Database is stored without encryption |
| `aws-volume-encryption` | medium | Disk is stored without encryption |
| `aws-efs-encryption` | medium | Shared file system is stored without encryption |
| `aws-instance-metadata` | medium | Old way to read the keys of a machine is open |
| `aws-iam-admin` | high | All rights in the account |
| `aws-iam-escalation` | high | Rights that lead to all rights |
| `aws-role-trust` | high | Role can be used by everybody |
| `aws-role-oidc` | high | Role accepts every user of an outside sign-in service |
| `aws-trail-off` | high | Audit log of the account is stopped |
| `aws-trail-regions` | medium | Audit log covers one region only |
| `aws-trail-validation` | low | Changes to the audit log cannot be noticed |
| `aws-balancer-no-tls` | medium | Load balancer takes unencrypted connections |
| `aws-balancer-old-tls` | medium | Load balancer accepts old versions of TLS |
| `aws-cdn-no-tls` | medium | CloudFront serves pages without TLS |
| `aws-eks-public` | medium | Kubernetes API is open to the internet |
| `aws-function-url-public` | medium | Function can be called by everybody |
| `aws-search-no-tls` | medium | Search cluster takes unencrypted connections |
| `aws-cache-encryption` | medium | Cache works without encryption |
| `aws-key-rotation` | low | Encryption key is never changed |
| `aws-ecs-privileged` | high | Container runs privileged |
| `aws-secret-in-template` | high | Password or key written in the template |
| `aws-secret-parameter` | medium | Secret parameter is shown in readable form |
| `azure-storage-public` | high | Storage account allows public files |
| `azure-storage-no-tls` | medium | Storage account takes unencrypted connections |
| `azure-storage-old-tls` | medium | Storage account accepts old versions of TLS |
| `azure-database-firewall` | high | Database firewall is open |
| `gcp-public-member` | high | Rights for everybody on the internet |
| `gcp-public-service` | medium | Service can be called by everybody |
| `gcp-basic-role` | medium | Owner or editor rights on a whole project |
| `gcp-database-open` | high | Database accepts every address |
