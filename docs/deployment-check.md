# Deployment check

Finds dangerous settings in deployment files before you use them. It only reads: it starts no program, uses no network and changes nothing.

```bash
1sec check --files deploy/                       # a folder
1sec check --files Dockerfile                    # one file
helm template my-chart | 1sec check --files -    # the output of another program
```

## What is read

| File | How it is found |
|---|---|
| Kubernetes YAML or JSON | `apiVersion` and `kind` in a `.yaml`, `.yml` or `.json` file. Several documents in one file, lists, and every kind that starts pods, also from add-ons that use the usual `spec.template` |
| Dockerfile | `Dockerfile`, `Containerfile`, and names such as `Dockerfile.prod` or `web.Dockerfile` |
| CloudFormation template, YAML or JSON | `AWSTemplateFormatVersion`, or resources with AWS types. The short tags such as `!Ref` are understood |
| Terraform plan or state as JSON | The output of `terraform show -json` |

These are not read, and the result says so:

- **Terraform source files (`.tf`)**. Make a plan first:

  ```bash
  terraform plan -out=plan.bin
  terraform show -json plan.bin > plan.json
  1sec check --files plan.json
  ```

  A plan can hold passwords in readable form. Keep `plan.json` out of your repository and delete it after the check.
- Helm charts that are not filled in. Use `helm template`, as above.
- The changes of a Kustomization. Use `kubectl kustomize FOLDER | 1sec check --files -`.
- Docker Compose files, and what AWS adds to a template with a `Transform`, such as AWS::Serverless resources.

The folders `.git`, `node_modules` and `.terraform` are passed over. Links that leave the folder are not followed.

## Results

- **fail**: the setting is in the file and is dangerous, or it is missing and the default is dangerous.
- **unknown**: the value is filled in later. Examples are `{{ .Values.x }}`, `${NAME}`, a CloudFormation parameter (also one with a default), and a value that Terraform knows only after it ran. Unknown is never a pass.
- **skipped**: you accepted it with a comment.

Each result has the file, the line, why it matters and what to change. Values of passwords and keys are never shown. The line of a Terraform plan is the line in the JSON file, so use the address of the resource there.

In a Dockerfile, an `ARG` with a default counts with that default, as in a plain `docker build`.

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
```

`--format` is `table`, `json` or `sarif`. SARIF is the format that code scanning pages such as the one of GitHub read. Run the command at the top of the repository, so that the paths match.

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

## Limits

- The checks are our own selection from public guidance: the Kubernetes Pod Security Standards, the Kubernetes hardening guide of NSA and CISA, and the documentation of Docker, AWS, Microsoft and Google. It is not a benchmark, and passing it does not mean a deployment is secure.
- Azure and Google resources have few checks.
- A JSON file is read up to 16 MiB, other files up to 4 MiB. One run reads up to 256 MiB and 200,000 files and folders, 40 levels deep. What is beyond a limit is reported and gives exit code 2.
- Modules, nested stacks and files at other places are not loaded.
- A condition in an AWS policy is judged only when it is a common one. The others are unknown.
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
