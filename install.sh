#!/bin/sh
# 1-SEC Installer
# Usage:
#   curl -fsSL https://1-sec.dev/get | sh
#   curl -fsSL https://1-sec.dev/get | sh -s -- --version v1.2.3
#
# Detects OS/arch, downloads a signed GitHub release artifact, verifies the
# checksum bundle with Sigstore/cosign, and installs the 1sec binary to
# /usr/local/bin (or ~/.local/bin if no root access).

set -e

REPO="simpleending/1-sec"
BINARY="1sec"
INSTALL_DIR="/usr/local/bin"
VERSION="${ONESEC_VERSION:-}"
VERIFY="1"
UPGRADE="0"

# Colors (if terminal supports it)
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { printf "${CYAN}[1sec]${NC} %s\n" "$1"; }
ok()    { printf "${GREEN}[1sec]${NC} %s\n" "$1"; }
warn()  { printf "${YELLOW}[1sec]${NC} %s\n" "$1"; }
fail()  { printf "${RED}[1sec]${NC} %s\n" "$1" >&2; exit 1; }

usage() {
    cat <<EOF
1SEC installer

Options:
  --version <tag>   Install an explicit release tag, e.g. v1.2.3.
  --upgrade         Replace a copy that this installer put on Linux. Stop 1-SEC
                    first. Settings and alerts stay.
  --no-verify       Skip cosign/checksum verification (not recommended).
  --help            Show this help.

Environment:
  ONESEC_VERSION    Install an explicit release tag.

Existing executables:
  Linux upgrades require getfattr or Python 3 to inspect file metadata.
  The shell installer leaves custom ACLs, labels and unverifiable existing
  files untouched. Upgrade those with the tool that manages their policy.
EOF
}

# Detect OS
detect_os() {
    case "$(uname -s)" in
        Linux*)   echo "linux" ;;
        Darwin*)  echo "darwin" ;;
        MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
        *)        fail "Unsupported OS: $(uname -s)" ;;
    esac
}

# Detect architecture
detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)   echo "amd64" ;;
        aarch64|arm64)  echo "arm64" ;;
        *)              fail "Unsupported architecture: $(uname -m)" ;;
    esac
}

# Get latest release tag from GitHub API
get_latest_version() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/'
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/'
    else
        fail "Neither curl nor wget found. Please install one and try again."
    fi
}

# Download a URL to a file
download() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        fail "Neither curl nor wget found. Please install one and try again."
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                [ "$#" -ge 2 ] || fail "--version requires a value"
                VERSION="$2"
                shift 2
                ;;
            --upgrade)
                UPGRADE="1"
                shift
                ;;
            --no-verify)
                VERIFY="0"
                shift
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                fail "Unknown option: $1"
                ;;
        esac
    done
}

normalize_version() {
    v="$1"
    case "$v" in
        v*) echo "$v" ;;
        *)  echo "v$v" ;;
    esac
}

# Current keyless verification also accepts legacy published bundles. Enforce
# the upstream fixes for that format (GHSA-fx35-mq7g-6g98).
cosign_version_supported() {
    LC_ALL=C awk '
        /^[[:blank:]]*GitVersion:[[:blank:]]*/ {
            rows++
            tag = $0
            sub(/^[[:blank:]]*GitVersion:[[:blank:]]*/, "", tag)
            sub(/[[:space:]]+$/, "", tag)
        }
        END {
            if (rows != 1 || tag !~ /^v?[23]\.(0|[1-9][0-9]?[0-9]?)\.(0|[1-9][0-9]?[0-9]?)$/)
                exit 1
            sub(/^v/, "", tag)
            split(tag, v, /[.]/)
            major = v[1] + 0
            minor = v[2] + 0
            patch = v[3] + 0
            if (major == 2) {
                if (minor < 6 || (minor == 6 && patch < 5)) exit 1
            } else {
                if (minor < 1 || (minor == 1 && patch < 3)) exit 1
            }
        }
    '
}

# Asked before the download, so that nobody waits for a file that can't be checked.
require_cosign() {
    [ "$VERIFY" = "0" ] && return
    command -v cosign >/dev/null 2>&1 ||
        fail "This installer checks the signature of the download with Cosign, a free program that is missing here. Install Cosign first: https://docs.sigstore.dev/cosign/system_config/installation/ and then run this again."
    cosign_info=$(LC_ALL=C cosign version 2>/dev/null) || fail "Could not determine the installed Cosign version."
    printf '%s\n' "$cosign_info" | cosign_version_supported ||
        fail "Your Cosign is too old or not a stable release. Use 2.6.5 or later in v2, or 3.1.3 or later in v3."
}

verify_release_artifact() {
    archive="$1"
    tmp_dir="$2"
    checksums="${tmp_dir}/checksums.txt"
    bundle="${tmp_dir}/checksums.txt.sigstore.json"

    if [ "$VERIFY" = "0" ]; then
        warn "Skipping release verification because --no-verify was provided."
        return
    fi

    require_cosign

    info "Downloading signed checksums..."
    download "https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt" "$checksums"
    download "https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt.sigstore.json" "$bundle"

    # Certificate identities preserve repository case even when download URLs redirect.
    case "$VERSION" in
        v0.[0-5].*) signer_repo="simpleending/1-sec" ;;
        *)          signer_repo="simpleending/1-SEC" ;;
    esac
    info "Verifying checksum signature..."
    cosign verify-blob \
        --bundle "$bundle" \
        --certificate-identity "https://github.com/${signer_repo}/.github/workflows/release.yml@refs/tags/${VERSION}" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "$checksums" >/dev/null

    info "Verifying archive checksum..."
    expected=$(
        ONESEC_CHECKSUM_NAME="$archive" LC_ALL=C awk '
            $2 == ENVIRON["ONESEC_CHECKSUM_NAME"] {
                matches++
                if (NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/)
                    hash = tolower($1)
            }
            END {
                if (matches != 1 || length(hash) != 64) exit 1
                print hash
            }
        ' "$checksums"
    ) || fail "Expected one valid SHA-256 entry for $archive"
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$tmp_dir/$archive") || fail "Could not hash $archive"
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$tmp_dir/$archive") || fail "Could not hash $archive"
    else
        fail "Neither sha256sum nor shasum found. Cannot verify $archive."
    fi
    [ "$expected" = "${actual%%[[:space:]]*}" ] || fail "Checksum verification failed for $archive"
}

# Atomic replacement changes the inode, so matching chmod bits alone does not
# preserve an administrator's named ACL, file labels or ownership. Inspect
# the existing and staged files; never copy an unfamiliar policy.
plain_install_identity() (
    file=$1
    case "$(uname -s)" in
        Linux)
            if command -v getfattr >/dev/null 2>&1; then
                attrs=$(getfattr --absolute-names -m - -- "$file") || return 1
                [ -z "$attrs" ] || return 1
            elif command -v python3 >/dev/null 2>&1; then
                python3 -I -S -c 'import os, sys; sys.exit(bool(os.listxattr(sys.argv[1], follow_symlinks=False)))' "$file" ||
                    return 1
            else
                return 1
            fi
            stat -c '%u:%g:%h' -- "$file" || return 1
            ;;
        Darwin)
            # macOS ACLs are not POSIX ACL xattrs. BSD ls -e reports the
            # extended ACL; xattr separately reports attached file metadata.
            listing=$(LC_ALL=C /bin/ls -lde "$file") || return 1
            case ${listing%%[[:space:]]*} in -?????????) ;; *) return 1 ;; esac
            attrs=$(/usr/bin/xattr "$file") || return 1
            [ -z "$attrs" ] || return 1
            /usr/bin/stat -f '%u:%g:%l:%f' "$file" || return 1
            ;;
        *) return 1 ;; # POSIX mode bits cannot establish the native ACL.
    esac
)

# Install an already verified and extracted executable. The active pathname
# changes only after the whole replacement is ready on the same filesystem.
# Existing service processes keep their original executable until an operator
# restarts them; the installer does not start or stop any service.
install_verified_binary() (
    src=$1
    dir=$2
    name=$3
    dest=$dir/$name
    [ -f "$src" ] && [ ! -L "$src" ] ||
        fail "Release executable is missing or not a regular file."
    [ ! -L "$dest" ] && { [ ! -e "$dest" ] || [ -f "$dest" ]; } ||
        fail "Install destination is not a regular file. Review the managed path before upgrading."

    # System installs serve a separate service account. Never publish a new
    # inode with permissions inherited from the administrator's umask; also
    # leave nonstandard system modes to the administrator who chose them.
    [ ! -u "$src" ] && [ ! -g "$src" ] && [ ! -u "$dest" ] && [ ! -g "$dest" ] ||
        fail "Refusing a set-ID executable at the source or destination."
    mode=0700
    if [ "$dir" = "$INSTALL_DIR" ]; then
        if [ -f "$dest" ] && [ -z "$(find "$dest" -prune -perm 0755 -print)" ]; then
            fail "System executable has a custom mode; manage its upgrade explicitly."
        fi
        mode=0755
    fi

    stage=$(mktemp -d "$dir/.1sec-install.XXXXXXXX") ||
        fail "Could not stage the executable in the install directory."
    trap 'rm -f "$stage/$name"; rmdir "$stage"' 0
    trap 'exit 1' HUP INT TERM
    cp "$src" "$stage/$name" || fail "Could not copy the replacement executable."
    chmod "$mode" "$stage/$name" || fail "Could not set the replacement executable mode."
    if [ -f "$dest" ]; then
        existing=$(plain_install_identity "$dest") &&
            staged=$(plain_install_identity "$stage/$name") &&
            [ -n "$existing" ] && [ "$existing" = "$staged" ] ||
            fail "Cannot preserve or verify existing executable permissions, ownership or file metadata. Nothing was replaced; use an administrator-managed upgrade."
    fi
    # Use directory form: the staged basename is exactly the destination
    # basename. Never follow a directory-valued last component as a new target.
    mv -f "$stage/$name" "$dir/" || fail "Could not publish the replacement executable."
)


install_linux_legacy() (
    src=$1
    dir=$2
    name=$3
    # Exclude both Linux publishers before either can commit the destination.
    [ ! -L "$dir" ] || fail "Install directory must not be a symlink."
    guard="$dir/.1sec-install-operation-v1"
    mkdir -m 700 "$guard" || fail "An installation operation is already running or was interrupted."
    trap 'rmdir "$guard"' 0
    trap 'exit 1' HUP INT TERM
    registry="$dir/.1sec-managed-install-v1"
    [ ! -e "$registry" ] && [ ! -L "$registry" ] ||
        fail "Managed installation or receipt already present. Review 1sec uninstall before reinstalling."
    install_verified_binary "$src" "$dir" "$name"
)


main() {
    parse_args "$@"

    info "Detecting system..."
    OS=$(detect_os)
    ARCH=$(detect_arch)
    info "OS: ${OS}, Arch: ${ARCH}"

    if [ -z "$VERSION" ]; then
        info "Fetching latest release..."
        VERSION=$(get_latest_version)
    else
        VERSION=$(normalize_version "$VERSION")
        info "Requested version: ${VERSION}"
    fi
    if [ -z "$VERSION" ]; then
        fail "Could not determine latest version. Check https://github.com/${REPO}/releases"
    fi
    # Strip leading 'v' for the archive name
    VERSION_NUM=$(echo "$VERSION" | sed 's/^v//')
    info "Latest version: ${VERSION}"

    # Build download URL (matches GoReleaser naming)
    if [ "$OS" = "windows" ]; then
        BINARY="1sec.exe"
        ARCHIVE="1sec_${VERSION_NUM}_${OS}_${ARCH}.zip"
    else
        ARCHIVE="1sec_${VERSION_NUM}_${OS}_${ARCH}.tar.gz"
    fi
    URL="https://github.com/${REPO}/releases/download/${VERSION}/${ARCHIVE}"

    # Create temp directory
    TMP_DIR=$(mktemp -d)
    trap 'rm -rf "$TMP_DIR"' EXIT

    require_cosign
    info "Downloading ${ARCHIVE}..."
    download "$URL" "${TMP_DIR}/${ARCHIVE}"

    verify_release_artifact "$ARCHIVE" "$TMP_DIR"

    info "Extracting..."
    if [ "$OS" = "windows" ]; then
        unzip -q "${TMP_DIR}/${ARCHIVE}" -d "$TMP_DIR"
    else
        tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
    fi

    # Determine install location
    if [ -w "$INSTALL_DIR" ]; then
        TARGET="$INSTALL_DIR"
    elif [ "$(id -u)" = "0" ]; then
        TARGET="$INSTALL_DIR"
    else
        TARGET="${HOME}/.local/bin"
        warn "No root access. Installing to ${TARGET}"
        warn "Make sure ${TARGET} is in your PATH."
    fi

    # A second copy in the home folder would leave the old one in use.
    if [ "$TARGET" != "$INSTALL_DIR" ] && [ -e "$INSTALL_DIR/$BINARY" ]; then
        [ "$UPGRADE" = "0" ] || [ -e "$TARGET/$BINARY" ] ||
            fail "1-SEC is installed in ${INSTALL_DIR}, which needs administrator rights. Nothing was changed. Run: curl -fsSL https://1-sec.dev/get | sudo sh -s -- --upgrade"
        warn "Another copy is in ${INSTALL_DIR}. To replace that one, run this installer with sudo sh."
    fi

    # A managed upgrade uses the verified replacement's transaction.
    # Keep the installed program and receipt until the new version starts.
    executable="$TMP_DIR/$BINARY"
    managed=no
    if [ "$OS" = "linux" ]; then
        registry="$TARGET/.1sec-managed-install-v1"
        scope=user
        if [ "$TARGET" = "$INSTALL_DIR" ]; then scope=system; fi
        if [ "$UPGRADE" = "1" ] && [ -e "$registry" ] && [ -f "$TARGET/$BINARY" ]; then
            [ "$VERIFY" = "1" ] || fail "--upgrade needs the signature check. Leave out --no-verify. Nothing was changed."
            [ -f "$executable" ] && [ ! -L "$executable" ] && [ -x "$executable" ] &&
                [ ! -u "$executable" ] && [ ! -g "$executable" ] ||
                fail "Cannot use this replacement program. Nothing was changed."
            capability=$("$executable" __managed-install-capability 2>/dev/null) &&
                [ "$capability" = "1sec-managed-install-v1" ] ||
                fail "This version cannot replace the installed copy. Nothing was changed."
            info "Replacing the installed copy..."
            "$executable" __managed-install-v1 "$scope" --upgrade "$VERSION" ||
                fail "Managed upgrade failed. Check the error above and the installed version before retrying."
            managed=yes
        elif [ "$VERIFY" = "1" ] && [ ! -e "$TARGET/$BINARY" ] && [ ! -L "$TARGET/$BINARY" ] &&
           [ -f "$executable" ] && [ ! -L "$executable" ] &&
           [ -x "$executable" ] && [ ! -u "$executable" ] && [ ! -g "$executable" ]; then
            rc=0
            capability=$("$executable" __managed-install-capability 2>/dev/null) || rc=$?
            if [ "$rc:$capability" = "0:1sec-managed-install-v1" ]; then
                "$executable" __managed-install-v1 "$scope" ||
                    fail "1-SEC is not installed. Fix what the message above says, then run this installer again."
                managed=yes
            elif [ "$rc" -ne 1 ]; then
                fail "The verified executable could not establish managed install support. Check the temporary directory's execution policy."
            fi
        fi
        if [ "$managed" = "no" ]; then
            if [ -e "$registry" ] || [ -L "$registry" ]; then
                fail "1-SEC is already installed in ${TARGET}. To replace it, stop it with '1sec stop' and run: curl -fsSL https://1-sec.dev/get | sh -s -- --upgrade. Your settings and alerts stay."
            fi
            warn "This is an untracked Linux installation; 1sec uninstall cannot remove it."
        fi
    fi
    if [ "$managed" = "no" ]; then
        if [ "$TARGET" != "$INSTALL_DIR" ]; then mkdir -p "$TARGET"; fi
        if [ "$OS" = "linux" ]; then
            install_linux_legacy "$executable" "$TARGET" "$BINARY"
        else
            install_verified_binary "$executable" "$TARGET" "$BINARY"
        fi
    fi

    ok "Installed 1sec ${VERSION} to ${TARGET}/${BINARY}"
    echo ""
    info "Get started:"
    echo "  ${BINARY} up        # Protect this computer now"
    echo "  ${BINARY} alerts    # See all warnings"
    echo "  ${BINARY} status    # Check that it is running"
    echo "  ${BINARY} help      # Everything else"
    echo ""
    ok "Done. Stay secure."
}

main "$@"
