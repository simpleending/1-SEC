# Admit an offline Python wheelhouse before a build

`1sec scan wheelhouse` is an opt-in local **staging** command for a build owner. It copies only independently approved wheel bytes into a fresh directory, or exits nonzero without returning a directory. It does not install Python packages or intercept pip, and does not contact a registry, a running 1-SEC instance, or an AI provider.

Protect the CLI, the build definition, the approved lock, and the staging parent independently of candidate packages and untrusted changes. A lock supplied alongside an untrusted download is not an approval. Review artifact provenance and content before admitting a hash. A valid signature or matching hash is not proof the package is benign. Build without production credentials.

1. Supply one platform-specific lock covering the **entire** resolved wheel set, including transitive dependencies. Each non-comment line is a separately approved SHA-256 followed by the exact wheel basename, like the corresponding line of a SHA-256 checksum manifest. A project may occur only once. The input directory should contain exactly those wheel files, no source distributions, editable packages, links, metadata sidecars or other files.
2. Run the command from an already trusted, network-isolated build job. Keep the input separate from the empty or private staging parent; other processes must not write the lock, staging parent, or admitted output. On Windows, use a staging parent whose inherited access control lists (ACLs) limit write access to the build identity and trusted administrators. The staging command does not set a separate Windows ACL.

   ```sh
   set -eu
   pip_config_off="$("$BUILD_PYTHON" -I -S -c 'import os; print(os.devnull)')"
   wheelhouse="$(1sec scan wheelhouse --lock /policy/approved-wheels.sha256 \
     --input /inbox/wheels --staging-parent /build/private)"
   PIP_CONFIG_FILE="$pip_config_off" "$BUILD_PYTHON" -I -m pip \
     --isolated --disable-pip-version-check --no-input install \
     --no-index --no-deps --no-cache-dir --only-binary=:all: --require-hashes \
     --find-links "$wheelhouse" -r "$wheelhouse/requirements.txt"
   PIP_CONFIG_FILE="$pip_config_off" "$BUILD_PYTHON" -I -m pip \
     --isolated --disable-pip-version-check check
   ```

   Use a **fresh** build environment and an independently trusted interpreter/pip (`BUILD_PYTHON` above stands for that interpreter). Both pip commands set `PIP_CONFIG_FILE` to Python's platform-specific `os.devnull` to skip every pip configuration file. `--isolated` alone can still read global and virtual-environment configuration. Do not accept installer arguments, flags, indexes, additional package sources, or a fallback install from the candidate. `--no-deps` deliberately avoids resolving new dependencies; the caller must supply the complete locked set. Keep production secrets out of this job. Discard its scratch directories afterwards.

The command checks the exact bytes it stages, then verifies the archive's distribution name and version against its approved filename. It also refuses a wheel whose public base version is in the built-in PyPI release advisory list, even if the supplied hash matches. This includes the [March LiteLLM incident](https://docs.litellm.ai/blog/security-update-march-2026/): **1.82.7 and 1.82.8**, not every LiteLLM version, image or deployment. The local profile accepts normalized version spellings; unsupported spellings fail closed. It does not implement general dependency solving, arbitrary archive certification, malware scanning, provenance-signature verification, credential revocation, or network containment.

The running Supply Chain Sentinel still **observes** matching package inventory events. An advisory observation does not block an install. The offline gate only prevents a refused artifact from entering the build when that build can consume **only** the newly admitted wheelhouse. No existing hosted workflow is changed automatically.
