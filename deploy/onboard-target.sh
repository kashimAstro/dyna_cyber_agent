#!/bin/sh
# onboard-target.sh - prepare one machine to be monitored by dyna_cyber_agent over SSH (hardened "gate" mode).
#
# Run it ON THE MONITORING MACHINE (the hub), as the user that runs the agent (or with sudo, see --key-dir).
# It needs an administrator account on the target that can ssh in and use sudo; that account is used only for
# the installation, the agent itself never uses it.
#
# What it does, in order (each step is idempotent, nothing is changed on the hub except the key and known_hosts):
#   1. creates the agent's dedicated ed25519 key for this target            (hub:    <key-dir>/<name>)
#   2. fetches the target's host key and asks you to CONFIRM its fingerprint (hub:    <known-hosts>)
#   3. copies the read-only gate, a sudoers rule and an authorized_keys line to the target, then, with ONE sudo:
#        - creates the audit user (default audit-ro) if missing, with no password
#        - installs the gate as root:root 0755 in /usr/local/bin            (target: dyna_cyber_agent-gate)
#        - installs /etc/sudoers.d/dyna_cyber_agent after `visudo -cf`       (target: audit user may run ONLY the gate)
#        - installs ~audit/.ssh/authorized_keys with command=...,restrict   (target: the key can ONLY start the gate)
#   4. prints the YAML block for agent.yaml and, with --config, runs --ssh-test.
#
# Nothing compiled is installed on the target. See USAGE.md section 6 for the details of the model.
set -eu

SELF=$(basename "$0")
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
SSH_KEYGEN=${SSH_KEYGEN:-ssh-keygen}
SSH_KEYSCAN=${SSH_KEYSCAN:-ssh-keyscan}
AGENT=${AGENT:-dyna_cyber_agent}

NAME=; HOST=; PORT=22; ADMIN=; AUDIT_USER=audit-ro
KEY_DIR=/etc/dyna_cyber_agent/keys; KNOWN_HOSTS=/etc/dyna_cyber_agent/known_hosts
GATE_PATH=/usr/local/bin/dyna_cyber_agent-gate
FINGERPRINT=; CONFIG=; GROUP=; PROXY_JUMP=; MODE=install; DRY=0; ASSUME_YES=0
ACCESS=sudo      # how the AGENT reaches the gate on the target: sudo (audit user + sudoers) | root (key of root tied to the gate)
ESCALATE=sudo    # how THIS script becomes root on the target: sudo | su | none (the --admin account is already root)

usage() {
  cat <<EOF
Usage: $SELF --name NAME --host HOST --admin USER [options]

Required
  --name NAME          target name used in agent.yaml and for the key file (letters, digits, . _ -)
  --host HOST          address or DNS name of the target
  --admin USER         account on the target that can ssh in and become root (used only now; see --escalate)

Options
  --port N             ssh port of the target (default 22)
  --audit-user U       read-only account created on the target (default audit-ro; unused with --access root)
  --escalate M         how the installation becomes root on the target: sudo (default), su (asks the root password),
                       none (--admin is root itself)
  --access M           how the agent will reach the gate: sudo (default: audit user + sudoers rule) or root
                       (NO sudo needed on the target: the key of root is tied to the gate with command=...,restrict;
                       sshd must allow it: PermitRootLogin prohibit-password or, better, forced-commands-only)
  --key-dir DIR        where the agent's private keys live (default $KEY_DIR)
  --known-hosts FILE   known_hosts file of the agent (default $KNOWN_HOSTS)
  --gate-path PATH     where the gate goes on the target (default $GATE_PATH)
  --fingerprint FP     expected host key fingerprint (SHA256:...): confirms without asking. Get it from the
                       target console with: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
  --proxy-jump H       bastion for the installation and for the agent (user@host:port)
                       (the host key is still read directly from this machine: if the target is reachable only
                        through the bastion, add its key to known_hosts by hand and use --fingerprint)
  --group G            put "group: G" in the YAML block (machines with the same group are compared)
  --config FILE        agent.yaml: after the installation run "--ssh-test NAME" against it (paste the YAML first)
  --uninstall          remove what this script installed from the target (rule, key line, gate; asks about the user)
  --dry-run            print what would be done, change nothing
  --yes                do not ask for confirmation (except the host key, which needs --fingerprint)
  -h, --help           this text

Environment: SSH, SCP, SSH_KEYGEN, SSH_KEYSCAN, AGENT replace the programs used (for tests).
EOF
}

die() { echo "$SELF: $*" >&2; exit 1; }
say() { echo "==> $*"; }
run() { if [ "$DRY" = 1 ]; then echo "[dry-run] $*"; else "$@"; fi; }
ask() { # ask "question" -> 0 for yes
  [ "$ASSUME_YES" = 1 ] && return 0
  printf '%s [y/N] ' "$1"; read -r a || return 1
  case "$a" in y|Y|yes|YES|s|S|si|SI) return 0 ;; *) return 1 ;; esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --name) NAME=${2:?}; shift 2 ;;
    --host) HOST=${2:?}; shift 2 ;;
    --admin) ADMIN=${2:?}; shift 2 ;;
    --port) PORT=${2:?}; shift 2 ;;
    --audit-user) AUDIT_USER=${2:?}; shift 2 ;;
    --escalate) ESCALATE=${2:?}; shift 2 ;;
    --access) ACCESS=${2:?}; shift 2 ;;
    --key-dir) KEY_DIR=${2:?}; shift 2 ;;
    --known-hosts) KNOWN_HOSTS=${2:?}; shift 2 ;;
    --gate-path) GATE_PATH=${2:?}; shift 2 ;;
    --fingerprint) FINGERPRINT=${2:?}; shift 2 ;;
    --proxy-jump) PROXY_JUMP=${2:?}; shift 2 ;;
    --group) GROUP=${2:?}; shift 2 ;;
    --config) CONFIG=${2:?}; shift 2 ;;
    --uninstall) MODE=uninstall; shift ;;
    --dry-run) DRY=1; shift ;;
    --yes) ASSUME_YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done

[ -n "$NAME" ] && [ -n "$HOST" ] && [ -n "$ADMIN" ] || { usage >&2; die "--name, --host and --admin are required"; }

# Values end up in shell commands, in sudoers and in authorized_keys: accept only boring characters.
valid() { printf '%s' "$2" | grep -Eq "$3" || die "invalid $1: '$2'"; }
valid name "$NAME" '^[A-Za-z0-9][A-Za-z0-9._-]*$'
valid host "$HOST" '^[A-Za-z0-9][A-Za-z0-9.:_-]*$'
valid admin "$ADMIN" '^[a-z_][a-z0-9_.-]*$'
valid audit-user "$AUDIT_USER" '^[a-z_][a-z0-9_-]*$'
case "$ESCALATE" in sudo|su|none) ;; *) die "--escalate must be sudo, su or none" ;; esac
case "$ACCESS" in sudo|root) ;; *) die "--access must be sudo or root" ;; esac
valid port "$PORT" '^[0-9]{1,5}$'
valid gate-path "$GATE_PATH" '^/[A-Za-z0-9._/-]+$'
[ -z "$PROXY_JUMP" ] || valid proxy-jump "$PROXY_JUMP" '^[A-Za-z0-9._@:,-]+$'
[ -z "$GROUP" ] || valid group "$GROUP" '^[A-Za-z0-9._-]+$'
[ -z "$FINGERPRINT" ] || valid fingerprint "$FINGERPRINT" '^SHA256:[A-Za-z0-9+/=]+$'
[ "$AUDIT_USER" != root ] || die "the audit user must not be root (use --access root for the key of root tied to the gate)"

KEY="$KEY_DIR/$NAME"
JUMP=; [ -z "$PROXY_JUMP" ] || JUMP="-J $PROXY_JUMP"
# The installation connection trusts ONLY the host key confirmed below, never anything automatically.
TMP_KH=$(mktemp)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK" "$TMP_KH" "$TMP_KH.scan"' EXIT INT TERM

SSH_BASE="-p $PORT -o BatchMode=no -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$TMP_KH -o IdentitiesOnly=no $JUMP"
SCP_BASE="-P $PORT -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$TMP_KH $JUMP"

# ---- step 2 (first, because the installation connection needs it): the host key -----------------------------------
confirm_host_key() {
  [ "$DRY" = 1 ] && { echo "[dry-run] read and confirm the host key of $HOST:$PORT"; return 0; }
  say "reading the host key of $HOST:$PORT"
  # shellcheck disable=SC2086
  "$SSH_KEYSCAN" -p "$PORT" -t ed25519 "$HOST" > "$TMP_KH.scan" 2>/dev/null || true
  [ -s "$TMP_KH.scan" ] || die "no ed25519 host key from $HOST:$PORT (unreachable, or the server has no ed25519 key)"
  fp=$("$SSH_KEYGEN" -lf "$TMP_KH.scan" | awk '{print $2}')
  echo "    host key fingerprint: $fp"
  if [ -n "$FINGERPRINT" ]; then
    [ "$fp" = "$FINGERPRINT" ] || die "fingerprint mismatch: expected $FINGERPRINT, the server presents $fp. Do NOT continue: someone may be in the middle."
    echo "    matches --fingerprint"
  else
    echo "    Compare it with the target's console: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    [ "$DRY" = 1 ] || ask "Is this the fingerprint of $NAME?" || die "not confirmed, nothing changed"
  fi
  cp "$TMP_KH.scan" "$TMP_KH"
  # through a bastion its own host key must also be trusted: use the keys the administrator already knows
  [ -z "$PROXY_JUMP" ] || [ ! -f "$HOME/.ssh/known_hosts" ] || cat "$HOME/.ssh/known_hosts" >> "$TMP_KH"
}

add_known_host() {
  [ -s "$TMP_KH.scan" ] || return 0
  if [ -f "$KNOWN_HOSTS" ] && "$SSH_KEYGEN" -F "$HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
    echo "    $KNOWN_HOSTS already has an entry for $HOST (left untouched)"
    return 0
  fi
  say "adding the host key to $KNOWN_HOSTS"
  [ "$DRY" = 1 ] && { echo "[dry-run] append host key to $KNOWN_HOSTS"; return 0; }
  mkdir -p "$(dirname "$KNOWN_HOSTS")"
  # the agent connects to "[host]:port" when the port is not 22
  if [ "$PORT" = 22 ]; then cat "$TMP_KH.scan" >> "$KNOWN_HOSTS"
  else sed "s/^[^ ]*/[$HOST]:$PORT/" "$TMP_KH.scan" >> "$KNOWN_HOSTS"; fi
}

remote_dir=
copy_and_run() { # $1 = local dir with files, $2 = remote script name
  say "connecting to $ADMIN@$HOST (you will be asked for the account's password, and for the root password or sudo password when escalating)"
  [ "$DRY" = 1 ] && { echo "[dry-run] scp -r $1 -> $ADMIN@$HOST ; ssh -t ($ESCALATE) sh $2"; return 0; }
  # Passwords are typed on the terminal. "su -c" starts the command in a NEW SESSION without a terminal, and then ssh
  # cannot ask for anything (it falls back to ssh-askpass and fails): say it before the user types a wrong thing.
  if ! ( : </dev/tty ) 2>/dev/null; then
    echo "WARNING: this shell has no terminal, so ssh cannot ask for passwords. If you started this script with 'su -c',"
    echo "         use:  su -s /bin/sh $(id -un) --pty -c '...'   (or --session-command instead of -c)"
  fi
  # one connection for the three steps: the password is asked ONCE
  CM="-o ControlMaster=auto -o ControlPath=$WORK/cm -o ControlPersist=120"
  # shellcheck disable=SC2086
  remote_dir=$($SSH $CM $SSH_BASE "$ADMIN@$HOST" 'mktemp -d /tmp/dyna_onboard.XXXXXX') || {
    echo "ERROR: cannot log in to $ADMIN@$HOST. Possible causes:" >&2
    echo "  - the password is wrong, or there is no terminal to type it (use: su --pty -s /bin/sh ... -c '...')" >&2
    if [ "$ADMIN" = root ]; then
      echo "  - most likely sshd on the target does not accept the PASSWORD of root (PermitRootLogin prohibit-password is the Debian" >&2
      echo "    default, and the failed attempt looks exactly like a wrong password). On the target: sshd -T | grep -i permitrootlogin" >&2
      echo "    Either use a normal account (--admin USER --escalate su) or set PermitRootLogin yes only for the installation." >&2
    else
      echo "  - sshd on the target refuses this account (AllowUsers, PasswordAuthentication no): see /var/log/auth.log there" >&2
    fi
    exit 1
  }
  case "$remote_dir" in /tmp/dyna_onboard.*) ;; *) die "unexpected remote directory '$remote_dir'" ;; esac
  # shellcheck disable=SC2086
  $SCP $CM $SCP_BASE -q "$1"/* "$ADMIN@$HOST:$remote_dir/"
  # shellcheck disable=SC2086
  case "$ESCALATE" in
    sudo) run_as_root="sudo sh $remote_dir/$2" ;;
    su)   run_as_root="su -c 'sh $remote_dir/$2'" ;;     # asks the root password on the terminal
    none) run_as_root="sh $remote_dir/$2" ;;
  esac
  # shellcheck disable=SC2086
  rc=0
  $SSH -t $CM $SSH_BASE "$ADMIN@$HOST" "$run_as_root; rc=\$?; rm -rf $remote_dir; exit \$rc" || rc=$?
  $SSH -O exit -o ControlPath="$WORK/cm" $SSH_BASE "$ADMIN@$HOST" >/dev/null 2>&1 || true
  return $rc
}

# ---- uninstall ------------------------------------------------------------------------------------------------------
if [ "$MODE" = uninstall ]; then
  confirm_host_key
  cat > "$WORK/remove.sh" <<EOF
#!/bin/sh
set -u
echo "removing the sudoers rule, the key and the gate from \$(hostname)"
rm -f /etc/sudoers.d/dyna_cyber_agent
rm -f '$GATE_PATH'
if [ '$ACCESS' = root ]; then
  # only OUR line goes; the other keys of root stay
  f=/root/.ssh/authorized_keys
  if [ -f "\$f" ]; then grep -v 'dyna_cyber_agent@' "\$f" > "\$f.new" || true; cat "\$f.new" > "\$f"; rm -f "\$f.new"; fi
elif id '$AUDIT_USER' >/dev/null 2>&1; then
  home=\$(getent passwd '$AUDIT_USER' | cut -d: -f6)
  rm -f "\$home/.ssh/authorized_keys"
  echo "the account '$AUDIT_USER' still exists (home \$home). Remove it with: userdel -r $AUDIT_USER"
fi
echo done
EOF
  ask "Remove the agent's access from $NAME ($HOST)?" || die "not confirmed, nothing changed"
  copy_and_run "$WORK" remove.sh
  say "now delete the target from agent.yaml, then: rm $KEY $KEY.pub, and the line of $HOST in $KNOWN_HOSTS, then restart the agent."
  exit 0
fi

# ---- step 1: key -----------------------------------------------------------------------------------------------------
say "key for $NAME: $KEY"
if [ -f "$KEY" ]; then
  echo "    already exists, reused"
elif [ "$DRY" = 1 ]; then
  echo "[dry-run] ssh-keygen -t ed25519 -N '' -C dyna_cyber_agent@$(hostname) -f $KEY"
else
  mkdir -p "$KEY_DIR" && chmod 700 "$KEY_DIR"
  "$SSH_KEYGEN" -q -t ed25519 -N '' -C "dyna_cyber_agent@$(hostname)" -f "$KEY"
  chmod 600 "$KEY"
fi
PUB=
if [ -f "$KEY.pub" ]; then PUB=$(cat "$KEY.pub")
elif [ "$DRY" = 1 ]; then PUB="ssh-ed25519 AAAA...dry-run... dyna_cyber_agent@hub"
else die "missing $KEY.pub"; fi
case "$PUB" in "ssh-ed25519 "*) ;; *) die "$KEY.pub is not an ed25519 public key" ;; esac
PUB_LINE=$(printf '%s' "$PUB" | awk '{print $1" "$2}')

confirm_host_key

# ---- step 3: the files and the remote script ------------------------------------------------------------------------
if [ "$DRY" = 1 ]; then echo "[dry-run] $AGENT --print-gate > gate"; else "$AGENT" --print-gate > "$WORK/gate"; fi
[ "$DRY" = 1 ] || [ -s "$WORK/gate" ] || die "'$AGENT --print-gate' produced nothing"
[ "$DRY" = 1 ] || head -n1 "$WORK/gate" | grep -q '^#!' || die "the gate does not start with a shebang: wrong '$AGENT'?"

if [ "$ACCESS" = sudo ]; then
  printf '%s ALL=(root) NOPASSWD: %s\n' "$AUDIT_USER" "$GATE_PATH" > "$WORK/sudoers"
  printf 'command="sudo -n %s",restrict %s dyna_cyber_agent@%s\n' "$GATE_PATH" "$PUB_LINE" "$(hostname)" > "$WORK/authorized_keys"
else
  # no sudo on the target: the key of root can start the gate and nothing else
  printf 'command="%s",restrict %s dyna_cyber_agent@%s\n' "$GATE_PATH" "$PUB_LINE" "$(hostname)" > "$WORK/authorized_keys"
fi

# ---- the script that runs as root on the target (assembled from parts) ----
cat > "$WORK/install.sh" <<EOF
#!/bin/sh
# Generated by $SELF. Runs as root on the target. Idempotent.
set -eu
D=\$(dirname "\$0")
AUDIT='$AUDIT_USER'
GATE='$GATE_PATH'
[ "\$(id -u)" = 0 ] || { echo "ERROR: this part must run as root (escalation: $ESCALATE)"; exit 1; }
echo "== \$(hostname): \$(. /etc/os-release 2>/dev/null; echo "\${PRETTY_NAME:-unknown}")"

# 1. tools the gate uses (GNU userland; BusyBox/Alpine is not supported)
missing=
for t in base64 find stat sha256sum head grep sh; do command -v \$t >/dev/null 2>&1 || missing="\$missing \$t"; done
[ -z "\$missing" ] || { echo "ERROR: missing on the target:\$missing"; exit 1; }
find --version 2>/dev/null | head -n1 | grep -qi 'GNU findutils' || echo "WARNING: find is not GNU findutils; some scans will fail"

# 2. the gate: root-owned and not writable by anybody else (it runs as root)
GATE_DIR=\$(dirname "\$GATE")
[ -d "\$GATE_DIR" ] || install -d -o root -g root -m 755 "\$GATE_DIR"
install -o root -g root -m 755 "\$D/gate" "\$GATE.new" && mv -f "\$GATE.new" "\$GATE"
echo "gate installed: \$(ls -l "\$GATE" | awk '{print \$1, \$3, \$4}') \$GATE"
EOF

if [ "$ACCESS" = sudo ]; then
cat >> "$WORK/install.sh" <<EOF

# 3. the audit account: no usable password, a POSIX shell
command -v sudo >/dev/null 2>&1 && command -v visudo >/dev/null 2>&1 || { echo "ERROR: --access sudo needs sudo and visudo on the target (no sudo there? use --access root)"; exit 1; }
if ! id "\$AUDIT" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then useradd -m -s /bin/sh "\$AUDIT"
  else adduser -D -s /bin/sh "\$AUDIT"; fi
  echo "created the account \$AUDIT"
fi
# a locked "!" password makes some sshd setups refuse even key logins; "*" keeps the password unusable but the key valid
if command -v usermod >/dev/null 2>&1 && getent shadow "\$AUDIT" | cut -d: -f2 | grep -q '^!'; then usermod -p '*' "\$AUDIT"; fi
HOME_DIR=\$(getent passwd "\$AUDIT" | cut -d: -f6)
[ -d "\$HOME_DIR" ] || { echo "ERROR: home of \$AUDIT not found"; exit 1; }
chmod go-w "\$HOME_DIR"

# 4. sudoers: validated before it goes live
install -o root -g root -m 440 "\$D/sudoers" /etc/sudoers.d/.dyna_cyber_agent.new
if visudo -cf /etc/sudoers.d/.dyna_cyber_agent.new >/dev/null; then
  mv -f /etc/sudoers.d/.dyna_cyber_agent.new /etc/sudoers.d/dyna_cyber_agent
  echo "sudoers rule installed: \$(cat /etc/sudoers.d/dyna_cyber_agent)"
else
  rm -f /etc/sudoers.d/.dyna_cyber_agent.new; echo "ERROR: the sudoers rule did not validate, nothing installed"; exit 1
fi
grep -Eq '^[[:space:]]*(#includedir|@includedir)[[:space:]]+/etc/sudoers.d' /etc/sudoers || echo "WARNING: /etc/sudoers does not include /etc/sudoers.d: the rule has no effect"

# 5. the key, tied to the gate
install -d -o "\$AUDIT" -g "\$(id -gn "\$AUDIT")" -m 700 "\$HOME_DIR/.ssh"
install -o "\$AUDIT" -g "\$(id -gn "\$AUDIT")" -m 600 "\$D/authorized_keys" "\$HOME_DIR/.ssh/authorized_keys"
echo "authorized_keys installed for \$AUDIT"
LOGIN_USER="\$AUDIT"
EOF
else
cat >> "$WORK/install.sh" <<EOF

# 3. the key of root, tied to the gate. Only OUR line is replaced: the other keys of root stay as they are.
install -d -o root -g root -m 700 /root/.ssh
F=/root/.ssh/authorized_keys
touch "\$F" && chmod 600 "\$F"
grep -v 'dyna_cyber_agent@' "\$F" > "\$F.new" || true
cat "\$D/authorized_keys" >> "\$F.new"
cat "\$F.new" > "\$F" && rm -f "\$F.new"
echo "authorized_keys of root: the gate key is installed (\$(grep -c . "\$F") key line(s) in the file)"
LOGIN_USER=root
EOF
fi

cat >> "$WORK/install.sh" <<EOF

# 6. things that would stop the agent from logging in (information only)
SSHD=\$(command -v sshd || true); [ -n "\$SSHD" ] || { [ -x /usr/sbin/sshd ] && SSHD=/usr/sbin/sshd; } || true
if [ -n "\$SSHD" ]; then
  conf=\$("\$SSHD" -T 2>/dev/null | grep -Ei '^(allowusers|allowgroups|denyusers|denygroups|pubkeyauthentication|permitrootlogin) ' || true)
  if [ -n "\$conf" ]; then echo "sshd settings that matter:"; echo "\$conf" | sed 's/^/    /'; fi
  echo "\$conf" | grep -qi '^pubkeyauthentication no' && echo "WARNING: PubkeyAuthentication is off on this server"
  echo "\$conf" | grep -Eqi '^(allowusers|allowgroups) ' && echo "WARNING: add \$LOGIN_USER to AllowUsers/AllowGroups, or the agent will be refused"
  if [ "\$LOGIN_USER" = root ]; then
    echo "\$conf" | grep -qi '^permitrootlogin no' && echo "WARNING: PermitRootLogin is no: the agent cannot log in. Set 'PermitRootLogin forced-commands-only' in sshd_config and reload sshd."
    echo "\$conf" | grep -qi '^permitrootlogin yes' && echo "NOTE: PermitRootLogin is yes (root can log in with a password too). 'forced-commands-only' is safer: keys only, and only with a forced command like this one."
  fi
fi
echo "OK"
EOF

echo
if [ "$ACCESS" = sudo ]; then
  say "plan for $NAME ($HOST:$PORT) - audit user '$AUDIT_USER' + sudo rule, gate $GATE_PATH, root obtained with: $ESCALATE"
  echo "    sudoers rule : $(cat "$WORK/sudoers" 2>/dev/null || echo "$AUDIT_USER ALL=(root) NOPASSWD: $GATE_PATH")"
  echo "    authorized   : command=\"sudo -n $GATE_PATH\",restrict <key $NAME>"
else
  say "plan for $NAME ($HOST:$PORT) - NO sudo: the key of root tied to the gate $GATE_PATH, root obtained with: $ESCALATE"
  echo "    authorized   : /root/.ssh/authorized_keys gets command=\"$GATE_PATH\",restrict <key $NAME> (the other keys stay)"
fi
if [ "$DRY" != 1 ]; then ask "Install on $NAME now?" || die "not confirmed, nothing changed"; fi
copy_and_run "$WORK" install.sh
add_known_host

# ---- step 4: the YAML block ------------------------------------------------------------------------------------------
cat <<EOF

==> paste this in the "targets:" list of agent.yaml (then RESTART the agent: targets are read only at start):

  - name: $NAME
    transport: ssh
    host: $HOST
    port: $PORT
    user: $([ "$ACCESS" = root ] && echo root || echo "$AUDIT_USER")
    key: $KEY
    known_hosts: $KNOWN_HOSTS
    gate: installed
    gate_path: $GATE_PATH
    sudo: $([ "$ACCESS" = root ] && echo false || echo true)
    collectors: all
EOF
[ -z "$GROUP" ] || echo "    group: $GROUP"
[ -z "$PROXY_JUMP" ] || echo "    proxy_jump: $PROXY_JUMP"

if [ -n "$CONFIG" ] && [ "$DRY" != 1 ]; then
  echo
  say "ssh test (needs the block above already in $CONFIG)"
  "$AGENT" --config "$CONFIG" --ssh-test "$NAME" || echo "(the test failed: paste the block, check the key file is readable by the agent's user: chown it, then run again)"
else
  echo
  echo "==> then check:  $AGENT --config <agent.yaml> --ssh-test $NAME"
fi
echo "==> the key must be readable by the user that runs the agent (e.g. chown dyna_cyber_agent: $KEY $KEY.pub)."
