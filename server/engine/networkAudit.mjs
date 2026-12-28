import { isPrivateIp } from './util.mjs';

const SENSITIVE_PORTS = {
  21: { name: 'FTP', severity: 'medium', note: 'Cleartext file transfer protocol' },
  22: { name: 'SSH', severity: 'high', note: 'Remote administration' },
  23: { name: 'Telnet', severity: 'high', note: 'Cleartext remote administration' },
  25: { name: 'SMTP', severity: 'low', note: 'Mail transfer' },
  161: { name: 'SNMP', severity: 'medium', note: 'SNMP v1/v2c is often weakly authenticated' },
  445: { name: 'SMB', severity: 'high', note: 'File sharing / lateral movement target' },
  1433: { name: 'MSSQL', severity: 'high', note: 'Database' },
  2375: { name: 'Docker daemon (unencrypted)', severity: 'high', note: 'Unauthenticated container control' },
  3306: { name: 'MySQL', severity: 'high', note: 'Database' },
  3389: { name: 'RDP', severity: 'high', note: 'Remote desktop administration' },
  5432: { name: 'PostgreSQL', severity: 'high', note: 'Database' },
  6379: { name: 'Redis', severity: 'high', note: 'In-memory data store' },
  9200: { name: 'Elasticsearch', severity: 'high', note: 'Search / data API' },
  11211: { name: 'Memcached', severity: 'high', note: 'In-memory cache' },
  27017: { name: 'MongoDB', severity: 'high', note: 'Database' },
};

const REFS = {
  fw: ['https://www.cisecurity.org/benchmark/distribution_independent_linux', 'https://csrc.nist.gov/pubs/sp/800/41/r2/final'],
  ssh: ['https://www.cisecurity.org/benchmark/distribution_independent_linux', 'https://www.ssh.com/academy/ssh/sshd_config'],
  docker: ['https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html', 'https://cis-benchmarks.cisecurity.org/'],
  network: ['https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final', 'https://www.cisa.gov/zero-trust-maturity-model'],
  proto: ['https://www.cisa.gov/secure-our-world/use-strong-passwords', 'https://csrc.nist.gov/pubs/sp/800/52/r2/final'],
};

export const NETWORK_ENGINE_INFO = {
  name: 'NEXA network configuration analyser',
  kind: 'Deterministic configuration review',
  description:
    'Reviews supplied firewall, SSH, container-compose and network-topology configuration files. No packets are sent, no hosts are probed and no live infrastructure is touched.',
  limitations: [
    'Static review only — it cannot confirm the running device configuration matches these files.',
    'Semantic intent (for example rule ordering, NAT or vendor-specific syntax) is only partially modelled.',
    'Topology findings depend on the completeness and accuracy of the supplied JSON model.',
  ],
};

function finding({ ruleId, title, category, severity, confidence, cwe, file, line = 1, snippet = '', message, remediation, references }) {
  return {
    id: `${ruleId}@${file}:${line}`,
    ruleId,
    title,
    category,
    severity,
    confidence,
    cwe,
    file,
    line,
    column: 1,
    snippet: String(snippet).trim().slice(0, 240),
    message,
    remediation,
    references: references || REFS.network,
    evidenceType: 'config-review',
    type: 'network',
  };
}

function fileKind(name) {
  const lower = name.toLowerCase();
  const base = lower.split('/').pop();
  if (/docker-compose|compose\.ya?ml/.test(base)) return 'compose';
  if (/sshd?_config/.test(base)) return 'sshd';
  if (/topology|network-model|network\.json/.test(base)) return 'topology';
  if (/iptables|ufw|nftables|firewall|\.rules$/.test(base)) return 'firewall';
  return 'unknown';
}

function checksFor() {
  return { fw: [], ssh: [], compose: [], topology: [] };
}

// ---------------------------------------------------------------------------
// Firewall review (iptables-save / iptables commands / simple ufw)
// ---------------------------------------------------------------------------
function analyzeFirewall(file, content, findings, checks) {
  const lines = content.split(/\r?\n/);
  const isUfw = /ufw/i.test(file) || /\bufw\s+/i.test(content);
  const inputPolicyLines = [];
  const acceptRules = [];

  if (isUfw) {
    const defaultAllowIncoming = lines.some((l) => /ufw\s+default\s+allow\s+(?:incoming|in)/i.test(l));
    const defaultDenyIncoming = lines.some((l) => /ufw\s+default\s+(?:deny|reject)\s+(?:incoming|in)/i.test(l));
    checks.fw.push({
      id: 'FW-DEFAULT-DENY',
      label: 'Default inbound policy is deny / reject',
      status: defaultDenyIncoming && !defaultAllowIncoming ? 'pass' : 'fail',
      detail: defaultAllowIncoming ? 'ufw default allow incoming' : defaultDenyIncoming ? 'ufw default deny incoming' : 'No ufw default policy found',
    });
    if (!defaultDenyIncoming || defaultAllowIncoming) {
      const idx = lines.findIndex((l) => /ufw\s+default\s+allow/i.test(l));
      findings.push(
        finding({
          ruleId: 'FW-DEFAULT-ALLOW',
          title: 'Firewall default inbound policy allows traffic',
          category: 'Firewall configuration',
          severity: 'high',
          confidence: 0.9,
          cwe: 'CWE-284',
          file,
          line: idx >= 0 ? idx + 1 : 1,
          snippet: idx >= 0 ? lines[idx] : 'No "default deny incoming" directive found',
          message: 'Without a default-deny inbound policy, any service that starts listening is reachable unless an explicit deny rule exists.',
          remediation: 'Set "ufw default deny incoming" (and "ufw default allow outgoing"), then add explicit allow rules limited by source and port.',
          references: REFS.fw,
        }),
      );
    }
    lines.forEach((l, i) => {
      const m = l.match(/ufw\s+allow\s+(?:from\s+(\S+)\s+)?(?:to\s+any\s+)?(?:port\s+)?(\d+)(?:\/(tcp|udp))?/i);
      if (!m || /^\s*#/.test(l)) return;
      const source = m[1] || 'any';
      const port = Number(m[2]);
      const meta = SENSITIVE_PORTS[port];
      const unrestricted = source === 'any' || source === '0.0.0.0/0';
      if (meta && unrestricted) {
        findings.push(
          finding({
            ruleId: `FW-EXPOSED-${port}`,
            title: `${meta.name} port ${port} allowed from any source`,
            category: 'Firewall configuration',
            severity: meta.severity,
            confidence: 0.86,
            cwe: 'CWE-284',
            file,
            line: i + 1,
            snippet: l,
            message: `ufw permits ${meta.name} (${port}) from any source. ${meta.note} services should be reachable only from management or application zones.`,
            remediation: `Restrict the rule to a trusted source network (ufw allow from <trusted-cidr> to any port ${port} proto tcp) and place administration services behind a VPN or bastion.`,
            references: port === 23 || port === 21 ? REFS.proto : REFS.fw,
          }),
        );
      }
    });
    return;
  }

  // iptables-save style policies
  lines.forEach((l, i) => {
    const m = l.match(/^:\s*(INPUT|FORWARD|OUTPUT)\s+(ACCEPT|DROP|REJECT)\b/);
    if (m) inputPolicyLines.push({ chain: m[1], policy: m[2], line: i + 1, text: l });
    const m2 = l.match(/^\s*iptables\s+-P\s+(INPUT|FORWARD|OUTPUT)\s+(ACCEPT|DROP|REJECT)/i);
    if (m2) inputPolicyLines.push({ chain: m2[1].toUpperCase(), policy: m2[2].toUpperCase(), line: i + 1, text: l });
    if (/^\s*-A\s+INPUT\b/.test(l)) acceptRules.push({ line: i + 1, text: l });
    if (/^\s*iptables\s+-A\s+INPUT\b/i.test(l)) acceptRules.push({ line: i + 1, text: l });
  });

  const inputPolicy = inputPolicyLines.find((p) => p.chain === 'INPUT');
  const defaultDeny = inputPolicy && (inputPolicy.policy === 'DROP' || inputPolicy.policy === 'REJECT');
  checks.fw.push({
    id: 'FW-DEFAULT-DENY',
    label: 'Default INPUT policy is DROP / REJECT',
    status: defaultDeny ? 'pass' : 'fail',
    detail: inputPolicy ? `INPUT policy ${inputPolicy.policy}` : 'No INPUT policy declaration found',
  });
  if (!defaultDeny) {
    findings.push(
      finding({
        ruleId: 'FW-DEFAULT-ALLOW',
        title: 'Firewall INPUT chain defaults to ACCEPT',
        category: 'Firewall configuration',
        severity: 'high',
        confidence: 0.9,
        cwe: 'CWE-284',
        file,
        line: inputPolicy ? inputPolicy.line : 1,
        snippet: inputPolicy ? inputPolicy.text : 'No default INPUT DROP/REJECT policy found',
        message: 'Unmatched inbound traffic is accepted by default. Every service that binds a port is therefore reachable unless a later explicit deny rule exists, and rule ordering mistakes become dangerous.',
        remediation: 'Set the INPUT chain policy to DROP, explicitly allow loopback and established/related connections, then permit only required services from specific source networks. Log drops and review rules regularly.',
        references: REFS.fw,
      }),
    );
  }

  let hasUnconditional = false;
  let hasInsecureProtocol = [];
  let hasManagementRestricted = false;
  let hasEstablished = false;
  for (const r of acceptRules) {
    const l = r.text;
    if (/-i\s+lo\b/.test(l)) continue;
    if (/--(?:ctstate|state)\s+(?:ESTABLISHED|RELATED)/i.test(l)) {
      hasEstablished = true;
      continue;
    }
    const dportMatch = l.match(/--(?:dport|destination-port)\s+(\d+)/);
    const sportRange = /--(?:dport|destination-port)\s+(\d+)/.test(l);
    const sourceMatch = l.match(/(?:^|\s)(?:-s|--source)\s+(\S+)/);
    const source = sourceMatch ? sourceMatch[1] : null;
    const unrestrictedSource = !source || /^0\.0\.0\.0\/0$|^any$/i.test(source);
    const isPublicWeb = dportMatch && (Number(dportMatch[1]) === 443 || Number(dportMatch[1]) === 80);
    if (!dportMatch && !/--(?:dport|destination-port)\s+\d+:\d+/.test(l) && /-j\s+ACCEPT\b/.test(l) && !/(?:-s|--source|-i|--in-interface|-p|--protocol)/.test(l)) {
      hasUnconditional = true;
      findings.push(
        finding({
          ruleId: 'FW-UNCONDITIONAL-ACCEPT',
          title: 'Unconditional ACCEPT rule in INPUT chain',
          category: 'Firewall configuration',
          severity: 'high',
          confidence: 0.9,
          cwe: 'CWE-284',
          file,
          line: r.line,
          snippet: l,
          message: 'A rule accepts all inbound traffic without matching interface, source, state or port. This effectively disables filtering for anything that reaches it.',
          remediation: 'Remove the catch-all ACCEPT and replace it with deny-by-default plus narrowly scoped allow rules (protocol, source, port). Place a LOG + DROP at the end of the chain.',
          references: REFS.fw,
        }),
      );
      continue;
    }
    if (dportMatch) {
      const port = Number(dportMatch[1]);
      const meta = SENSITIVE_PORTS[port];
      if (meta && (unrestrictedSource || !isPrivateIpSource(source)) && !isPublicWeb) {
        findings.push(
          finding({
            ruleId: `FW-EXPOSED-${port}`,
            title: `${meta.name} port ${port} reachable from untrusted sources`,
            category: port === 23 || port === 21 ? 'Insecure protocols' : 'Firewall configuration',
            severity: meta.severity,
            confidence: 0.88,
            cwe: 'CWE-284',
            file,
            line: r.line,
            snippet: l,
            message: `Inbound ${meta.name} (port ${port}) is accepted ${source ? `from ${source}` : 'from any source'}. ${meta.note}. Exposure of this service increases the attack surface for credential attacks, exploitation and lateral movement.`,
            remediation: `Restrict port ${port} to a specific management or application subnet (add -s <cidr>) and a specific interface, or require a VPN/bastion. Retire legacy protocols (Telnet/FTP) in favour of SSH/SFTP/HTTPS.`,
            references: port === 23 || port === 21 ? REFS.proto : REFS.fw,
          }),
        );
        if (port === 23 || port === 21) hasInsecureProtocol.push(port);
      } else if (meta && isPrivateIpSource(source)) {
        if ([22, 3389].includes(port)) hasManagementRestricted = true;
      } else if (port === 23 || port === 21) {
        hasInsecureProtocol.push(port);
      }
      const rateLimited = /(?:-m\s+(?:limit|hashlimit|recent)|--limit|--hitcount)/.test(l);
      if (port === 22 && unrestrictedSource && !rateLimited) {
        // already reported above via SENSITIVE_PORTS
      }
    }
  }

  checks.fw.push({
    id: 'FW-ESTABLISHED',
    label: 'Established / related connections explicitly allowed',
    status: hasEstablished ? 'pass' : 'warn',
    detail: hasEstablished ? 'conntrack ESTABLISHED,RELATED rule present' : 'No stateful established/related rule found — verify return traffic handling',
  });
  checks.fw.push({
    id: 'FW-MGMT-RESTRICTED',
    label: 'Management access restricted to a trusted subnet',
    status: hasManagementRestricted ? 'pass' : 'fail',
    detail: hasManagementRestricted ? 'SSH/RDP allow rule is scoped to a private source range' : 'No source-restricted SSH/RDP allow rule found',
  });
  checks.fw.push({
    id: 'FW-LEGACY-PROTOCOLS',
    label: 'Legacy cleartext protocols (Telnet / FTP) not permitted',
    status: hasInsecureProtocol.length === 0 ? 'pass' : 'fail',
    detail: hasInsecureProtocol.length === 0 ? 'No Telnet/FTP allow rules detected' : `Insecure protocol ports allowed: ${[...new Set(hasInsecureProtocol)].join(', ')}`,
  });
  // Note: default-deny is still reported as failing if the policy is ACCEPT even when
  // scoped allow rules exist; both findings are useful for the reviewer.
}

function isPrivateIpSource(source) {
  if (!source) return false;
  const ip = source.split('/')[0];
  if (source === 'localhost') return true;
  return isPrivateIp(ip);
}

// ---------------------------------------------------------------------------
// sshd_config review
// ---------------------------------------------------------------------------
function analyzeSshd(file, content, findings, checks) {
  const lines = content.split(/\r?\n/);
  const directives = {};
  lines.forEach((l, i) => {
    const clean = l.replace(/#.*$/, '').trim();
    if (!clean) return;
    const m = clean.match(/^(\w+)\s+(.+)$/);
    if (!m) return;
    const key = m[1].toLowerCase();
    if (!(key in directives)) directives[key] = { value: m[2].trim(), line: i + 1, text: l.trim() };
  });
  const get = (k) => directives[k.toLowerCase()];

  const root = get('PermitRootLogin');
  const rootSafe = root && /^(no|prohibit-password|without-password|forced-commands-only)$/i.test(root.value);
  checks.ssh.push({
    id: 'SSH-ROOT-LOGIN',
    label: 'Direct root login disabled',
    status: rootSafe ? 'pass' : root ? 'fail' : 'warn',
    detail: root ? `PermitRootLogin ${root.value}` : 'PermitRootLogin not set — OpenSSH default is prohibit-password',
  });
  if (root && /^yes$/i.test(root.value)) {
    findings.push(
      finding({
        ruleId: 'SSH-ROOT-LOGIN-YES',
        title: 'SSH permits direct root login',
        category: 'Remote access configuration',
        severity: 'high',
        confidence: 0.95,
        cwe: 'CWE-250',
        file,
        line: root.line,
        snippet: root.text,
        message: 'PermitRootLogin yes allows password or key authentication directly as root. The root account is a high-value, well-known target and direct login removes accountability and limits response options.',
        remediation: 'Set "PermitRootLogin no" and require administrators to authenticate with individual accounts, then elevate through sudo with logging.',
        references: REFS.ssh,
      }),
    );
  }

  const empty = get('PermitEmptyPasswords');
  const emptySafe = !empty || /^no$/i.test(empty.value);
  checks.ssh.push({
    id: 'SSH-EMPTY-PASSWORDS',
    label: 'Empty passwords rejected',
    status: emptySafe ? 'pass' : 'fail',
    detail: empty ? `PermitEmptyPasswords ${empty.value}` : 'Default (no) applies',
  });
  if (empty && /^yes$/i.test(empty.value)) {
    findings.push(
      finding({
        ruleId: 'SSH-EMPTY-PASSWORDS-YES',
        title: 'SSH permits accounts with empty passwords',
        category: 'Remote access configuration',
        severity: 'high',
        confidence: 0.95,
        cwe: 'CWE-258',
        file,
        line: empty.line,
        snippet: empty.text,
        message: 'PermitEmptyPasswords yes lets accounts with blank passwords authenticate remotely.',
        remediation: 'Set "PermitEmptyPasswords no" and enforce non-empty credentials or, preferably, public-key authentication only.',
        references: REFS.ssh,
      }),
    );
  }

  const pubkey = get('PubkeyAuthentication');
  const passwordAuth = get('PasswordAuthentication');
  const passwordOff = passwordAuth && /^no$/i.test(passwordAuth.value);
  checks.ssh.push({
    id: 'SSH-PASSWORD-AUTH',
    label: 'Password authentication disabled in favour of keys',
    status: passwordOff ? 'pass' : passwordAuth ? 'fail' : 'warn',
    detail: passwordAuth ? `PasswordAuthentication ${passwordAuth.value}` : 'PasswordAuthentication not set — OpenSSH default is yes',
  });
  if (passwordAuth && /^yes$/i.test(passwordAuth.value)) {
    findings.push(
      finding({
        ruleId: 'SSH-PASSWORD-AUTH-YES',
        title: 'SSH password authentication enabled',
        category: 'Remote access configuration',
        severity: 'medium',
        confidence: 0.8,
        cwe: 'CWE-308',
        file,
        line: passwordAuth.line,
        snippet: passwordAuth.text,
        message: 'Password logins can be brute-forced or reused from breaches. Key-based authentication removes this path and resists credential stuffing.',
        remediation: 'Set "PasswordAuthentication no" and "PubkeyAuthentication yes" after distributing keys. Consider requiring MFA at the bastion/VPN layer.',
        references: REFS.ssh,
      }),
    );
  }
  checks.ssh.push({
    id: 'SSH-PUBKEY-AUTH',
    label: 'Public-key authentication enabled',
    status: pubkey && /^yes$/i.test(pubkey.value) ? 'pass' : pubkey && /^no$/i.test(pubkey.value) ? 'fail' : 'warn',
    detail: pubkey ? `PubkeyAuthentication ${pubkey.value}` : 'PubkeyAuthentication not set — default yes',
  });

  const x11 = get('X11Forwarding');
  if (x11 && /^yes$/i.test(x11.value)) {
    findings.push(
      finding({
        ruleId: 'SSH-X11-FORWARDING',
        title: 'SSH X11 forwarding enabled',
        category: 'Remote access configuration',
        severity: 'low',
        confidence: 0.78,
        cwe: 'CWE-284',
        file,
        line: x11.line,
        snippet: x11.text,
        message: 'X11 forwarding expands the remote-access attack surface and is rarely required on servers.',
        remediation: 'Set "X11Forwarding no" unless explicitly needed; prefer SSH port forwarding or dedicated remote-desktop gateways.',
        references: REFS.ssh,
      }),
    );
  }

  const maxAuth = get('MaxAuthTries');
  if (maxAuth) {
    const n = Number(maxAuth.value);
    if (!Number.isNaN(n) && n > 4) {
      findings.push(
        finding({
          ruleId: 'SSH-MAX-AUTH-TRIES',
          title: `SSH MaxAuthTries is higher than recommended (${n})`,
          category: 'Remote access configuration',
          severity: 'low',
          confidence: 0.7,
          cwe: 'CWE-307',
          file,
          line: maxAuth.line,
          snippet: maxAuth.text,
          message: 'Allowing many authentication attempts per connection widens the window for online guessing.',
          remediation: 'Set MaxAuthTries to 3–4 and combine with connection rate limiting/fail2ban or a bastion that enforces MFA.',
          references: REFS.ssh,
        }),
      );
    }
  }

  const userEnv = get('PermitUserEnvironment');
  if (userEnv && /^yes$/i.test(userEnv.value)) {
    findings.push(
      finding({
        ruleId: 'SSH-USER-ENVIRONMENT',
        title: 'SSH PermitUserEnvironment enabled',
        category: 'Remote access configuration',
        severity: 'medium',
        confidence: 0.8,
        cwe: 'CWE-426',
        file,
        line: userEnv.line,
        snippet: userEnv.text,
        message: 'PermitUserEnvironment allows users to influence the login environment through ~/.ssh/environment, which can enable library-path hijacking or bypass restrictions.',
        remediation: 'Set "PermitUserEnvironment no" unless a documented requirement exists, and restrict write access to ~/.ssh.',
        references: REFS.ssh,
      }),
    );
  }

  const protocol = get('Protocol');
  if (protocol && /^1\b/.test(protocol.value)) {
    findings.push(
      finding({
        ruleId: 'SSH-PROTOCOL-1',
        title: 'Legacy SSH protocol version 1 enabled',
        category: 'Insecure protocols',
        severity: 'high',
        confidence: 0.92,
        cwe: 'CWE-327',
        file,
        line: protocol.line,
        snippet: protocol.text,
        message: 'SSH protocol 1 is cryptographically broken and deprecated.',
        remediation: 'Remove the Protocol directive or set "Protocol 2" and upgrade the OpenSSH server.',
        references: REFS.ssh,
      }),
    );
  }
}

// ---------------------------------------------------------------------------
// docker-compose review
// ---------------------------------------------------------------------------
function analyzeCompose(file, content, findings, checks) {
  const lines = content.split(/\r?\n/);

  let privileged = false;
  let hostNetwork = false;
  let publishedSensitive = false;
  let plaintextSecret = false;
  let unpinned = false;
  let dockerSock = false;
  let addedCapabilities = false;
  let currentKey = '';

  lines.forEach((raw, i) => {
    const line = raw.replace(/#.*$/, '');
    if (!line.trim()) return;
    const trimmed = line.trim();
    const keyMatch = trimmed.match(/^([a-z_][\w-]*)\s*:/i);
    if (keyMatch && !/^(?:-\s*)?[A-Z_]/i.test(trimmed)) currentKey = keyMatch[1].toLowerCase();

    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      privileged = true;
      findings.push(
        finding({
          ruleId: 'COMPOSE-PRIVILEGED',
          title: 'Container runs with privileged: true',
          category: 'Container security',
          severity: 'high',
          confidence: 0.95,
          cwe: 'CWE-250',
          file,
          line: i + 1,
          snippet: trimmed,
          message: 'A privileged container receives almost all host capabilities and device access, making container escape equivalent to host root compromise.',
          remediation: 'Remove privileged: true. Grant only the specific Linux capabilities required (cap_add) and drop all others, use a non-root user and read-only filesystem.',
          references: REFS.docker,
        }),
      );
    }

    if (/^network_mode\s*:\s*['"]?host['"]?\s*$/i.test(trimmed)) {
      hostNetwork = true;
      findings.push(
        finding({
          ruleId: 'COMPOSE-HOST-NETWORK',
          title: 'Container shares the host network namespace',
          category: 'Container security',
          severity: 'high',
          confidence: 0.9,
          cwe: 'CWE-653',
          file,
          line: i + 1,
          snippet: trimmed,
          message: 'network_mode: host removes network isolation. Services bind directly to host interfaces and can reach host loopback services, bypassing container network policy.',
          remediation: 'Attach the service to a dedicated user-defined bridge network and publish only required ports bound to a specific interface.',
          references: REFS.docker,
        }),
      );
    }

    const imageMatch = trimmed.match(/^image\s*:\s*['"]?([^\s'"]+)['"]?/i);
    if (imageMatch) {
      const image = imageMatch[1];
      if (!/[@]sha256:/.test(image) && (/:latest$/.test(image) || !/:[^/]+$/.test(image))) {
        unpinned = true;
        findings.push(
          finding({
            ruleId: 'COMPOSE-IMAGE-UNPINNED',
            title: `Container image uses an unpinned tag (${image})`,
            category: 'Container security',
            severity: 'low',
            confidence: 0.7,
            cwe: 'CWE-494',
            file,
            line: i + 1,
            snippet: trimmed,
            message: 'Using :latest or an untagged image makes deployments non-reproducible and can silently introduce unreviewed changes.',
            remediation: 'Pin a specific version and preferably a digest (image@sha256:...). Update images deliberately through a reviewed process.',
            references: REFS.docker,
          }),
        );
      }
    }

    if (/\/var\/run\/docker\.sock\s*:/.test(trimmed)) {
      dockerSock = true;
      findings.push(
        finding({
          ruleId: 'COMPOSE-DOCKER-SOCKET',
          title: 'Docker daemon socket mounted into container',
          category: 'Container security',
          severity: 'high',
          confidence: 0.9,
          cwe: 'CWE-250',
          file,
          line: i + 1,
          snippet: trimmed,
          message: 'Mounting /var/run/docker.sock grants the container control of the Docker daemon, which is typically equivalent to root on the host.',
          remediation: 'Remove the socket mount. Use a scoped API proxy or dedicated deployment mechanism instead of exposing the daemon to workloads.',
          references: REFS.docker,
        }),
      );
    }

    if (currentKey === 'cap_add' && /^(?:-\s*)?(?:SYS_ADMIN|NET_ADMIN|ALL|SYS_PTRACE|DAC_READ_SEARCH)\s*$/i.test(trimmed)) {
      addedCapabilities = true;
    }

    // Environment entry: KEY: value or - KEY=value
    const envMatch = line.match(/^\s*(?:-\s*)?([A-Za-z_][\w.-]*)\s*[:=]\s*(['"]?)([^\s'"#]+)\2\s*$/);
    if (envMatch) {
      const key = envMatch[1];
      const value = envMatch[3];
      const sensitiveKey = /(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)/i.test(key);
      if (sensitiveKey && !/^(?:\$\{|\$[A-Z_]|<|\{\{|changeme$|example$)/i.test(value) && value.length >= 4) {
        plaintextSecret = true;
        findings.push(
          finding({
            ruleId: 'COMPOSE-PLAINTEXT-SECRET',
            title: `Plaintext secret in compose environment (${key})`,
            category: 'Hardcoded credentials',
            severity: 'high',
            confidence: 0.84,
            cwe: 'CWE-798',
            file,
            line: i + 1,
            snippet: trimmed,
            message: `The compose file sets ${key} to a literal value. Compose files are often committed to source control, copied into images or printed by diagnostic commands.`,
            remediation: 'Use an env_file that is git-ignored, Docker secrets, or ${VARIABLE} interpolation populated by the orchestrator from a secret manager. Rotate any exposed secret.',
            references: REFS.docker,
          }),
        );
      }
    }

    // Published ports
    const portMatch = trimmed.match(/^-\s*['"]?(?:(?:(\d+\.\d+\.\d+\.\d+|\[::1\]):)?(\d{2,5}):)?(\d{2,5})(?:\/(tcp|udp))?['"]?\s*$/);
    if (portMatch && /ports\s*:/.test(lines.slice(Math.max(0, i - 3), i).join('\n'))) {
      const hostIp = portMatch[1] || null;
      const published = portMatch[2] || portMatch[3];
      const containerPort = Number(portMatch[3]);
      const meta = SENSITIVE_PORTS[containerPort] || SENSITIVE_PORTS[Number(published)];
      const loopbackOnly = hostIp === '127.0.0.1' || hostIp === '[::1]';
      if (meta && !loopbackOnly && ['3306', '5432', '6379', '27017', '9200', '11211', '2375', '1433'].includes(String(containerPort))) {
        publishedSensitive = true;
        findings.push(
          finding({
            ruleId: `COMPOSE-PUBLISHED-${containerPort}`,
            title: `${meta.name} container port ${containerPort} published beyond localhost`,
            category: 'Container security',
            severity: 'high',
            confidence: 0.82,
            cwe: 'CWE-284',
            file,
            line: i + 1,
            snippet: trimmed,
            message: `${meta.name} is published to a host interface (${hostIp || 'all interfaces'}). Publishing a data service from a container bypasses internal network isolation and exposes it to the host network.`,
            remediation: `Do not publish port ${containerPort}; keep the database on an internal container network and bind only to 127.0.0.1 when host access is strictly required.`,
            references: REFS.docker,
          }),
        );
      }
    }
  });

  checks.compose.push({
    id: 'COMPOSE-PRIVILEGED',
    label: 'No privileged containers',
    status: privileged ? 'fail' : 'pass',
    detail: privileged ? 'privileged: true found' : 'No privileged: true entries',
  });
  checks.compose.push({
    id: 'COMPOSE-HOST-NETWORK',
    label: 'No host-network containers',
    status: hostNetwork ? 'fail' : 'pass',
    detail: hostNetwork ? 'network_mode: host found' : 'No network_mode: host entries',
  });
  checks.compose.push({
    id: 'COMPOSE-PUBLISHED-DB',
    label: 'Data-store ports not published to host interfaces',
    status: publishedSensitive ? 'fail' : 'pass',
    detail: publishedSensitive ? 'Sensitive service published outside loopback' : 'No sensitive published ports',
  });
  checks.compose.push({
    id: 'COMPOSE-SECRETS',
    label: 'No plaintext secrets in environment',
    status: plaintextSecret ? 'fail' : 'pass',
    detail: plaintextSecret ? 'Literal secret value found' : 'All secret values are interpolated or absent',
  });
  checks.compose.push({
    id: 'COMPOSE-IMAGES',
    label: 'Images pinned to explicit tags',
    status: unpinned ? 'warn' : 'pass',
    detail: unpinned ? 'One or more images use :latest or no tag' : 'All images use explicit tags',
  });
  checks.compose.push({
    id: 'COMPOSE-DOCKER-SOCKET',
    label: 'Docker socket not mounted into workloads',
    status: dockerSock ? 'fail' : 'pass',
    detail: dockerSock ? '/var/run/docker.sock mounted' : 'No docker socket mounts',
  });
  checks.compose.push({
    id: 'COMPOSE-CAPABILITIES',
    label: 'No broad capability additions',
    status: addedCapabilities ? 'warn' : 'pass',
    detail: addedCapabilities ? 'cap_add present — review least privilege' : 'No cap_add directives',
  });
}

// ---------------------------------------------------------------------------
// Network topology model review
// ---------------------------------------------------------------------------
function analyzeTopology(file, content, findings, checks) {
  let model;
  try {
    model = JSON.parse(content);
  } catch {
    findings.push(
      finding({
        ruleId: 'TOPO-INVALID-JSON',
        title: 'Network topology file is not valid JSON',
        category: 'Segmentation & exposure',
        severity: 'low',
        confidence: 1,
        cwe: 'CWE-20',
        file,
        message: 'The topology model could not be parsed, so no structural review was performed.',
        remediation: 'Fix the JSON syntax and re-run the review.',
      }),
    );
    return;
  }
  const lines = content.split(/\r?\n/);
  const lineFor = (needle) => {
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx >= 0 ? idx + 1 : 1;
  };
  const segments = Array.isArray(model.segments) ? model.segments : [];
  const services = Array.isArray(model.services) ? model.services : [];
  const flows = Array.isArray(model.flows) ? model.flows : [];
  const segmentation = model.segmentation || {};

  const flat = segmentation.flat === true || (segments.length <= 1 && services.length > 1);
  checks.topology.push({
    id: 'TOPO-SEGMENTATION',
    label: 'Network is segmented into security zones',
    status: flat ? 'fail' : segments.length >= 3 ? 'pass' : 'warn',
    detail: flat ? 'Model marked flat / single segment' : `${segments.length} segments defined`,
  });
  if (flat) {
    findings.push(
      finding({
        ruleId: 'TOPO-FLAT-NETWORK',
        title: 'Flat network with no separation between users and sensitive systems',
        category: 'Segmentation & exposure',
        severity: 'high',
        confidence: 0.85,
        cwe: 'CWE-653',
        file,
        line: lineFor('"flat"') || 1,
        snippet: segments[0] ? `${segments[0].name || 'segment'} (${segments[0].cidr || 'n/a'})` : 'single segment',
        message: 'Workstations and sensitive services share one broadcast/routing domain. A compromised endpoint can reach databases and management interfaces directly, with no chokepoint for monitoring or containment.',
        remediation: 'Split the network into DMZ, application, data and management zones with deny-by-default inter-zone rules; allow only required flows and log them.',
        references: REFS.network,
      }),
    );
  }

  const hasManagement = segments.some((s) => /manag|admin|oob|bastion/i.test(`${s.name || ''} ${s.purpose || ''}`));
  checks.topology.push({
    id: 'TOPO-MANAGEMENT-ZONE',
    label: 'Dedicated management / administration zone exists',
    status: hasManagement ? 'pass' : 'fail',
    detail: hasManagement ? 'Management segment present' : 'No management segment defined',
  });
  if (!hasManagement) {
    findings.push(
      finding({
        ruleId: 'TOPO-NO-MGMT-ZONE',
        title: 'No dedicated management zone in network model',
        category: 'Segmentation & exposure',
        severity: 'medium',
        confidence: 0.6,
        cwe: 'CWE-653',
        file,
        line: lineFor('"segments"') || 1,
        snippet: 'No segment with management purpose found',
        message: 'Administration traffic appears to share general-purpose segments, increasing the chance that a compromised workload can reach management interfaces or intercept credentials.',
        remediation: 'Create a dedicated management VLAN/zone reachable only through a bastion with MFA, and restrict management ports to that zone.',
        references: REFS.network,
      }),
    );
  }

  let sensitiveExposed = false;
  let insecureService = false;
  let unencryptedService = false;
  let openFlow = false;
  const sensitivePorts = new Set([22, 23, 21, 445, 1433, 3306, 3389, 5432, 6379, 9200, 11211, 27017, 2375]);

  for (const svc of services) {
    const port = Number(svc.port);
    const exposed = String(svc.exposedTo || '').toLowerCase();
    const internet = exposed === 'internet' || exposed === 'any' || exposed === 'public';
    const legacy = [21, 23, 161].includes(port);
    const line = lineFor(`"port": ${port}`) || lineFor(`"port":${port}`) || 1;
    const rationale = [];
    if (internet && sensitivePorts.has(port)) rationale.push(`exposed directly to ${svc.exposedTo}`);
    if (svc.encrypted === false) rationale.push('traffic is not encrypted');
    if (legacy) rationale.push('legacy insecure protocol');
    if (svc.authentication === 'none' && sensitivePorts.has(port)) rationale.push('no authentication');

    if (rationale.length > 0) {
      let severity = 'medium';
      if (internet && sensitivePorts.has(port)) severity = 'high';
      if (legacy) severity = 'high';
      if (port === 6379 && svc.authentication === 'none') severity = 'high';
      findings.push(
        finding({
          ruleId: `TOPO-SERVICE-${port}`,
          title: `${svc.name || 'Service'} (port ${port}) has ${rationale.length} exposure risk${rationale.length > 1 ? 's' : ''}`,
          category: legacy ? 'Insecure protocols' : 'Segmentation & exposure',
          severity,
          confidence: 0.8,
          cwe: legacy ? 'CWE-319' : 'CWE-653',
          file,
          line,
          snippet: JSON.stringify(svc),
          message: `${svc.name || 'Service'} on ${svc.host || 'unknown host'} (${svc.segment || 'unspecified segment'}): ${rationale.join('; ')}.`,
          remediation: legacy
            ? 'Retire Telnet/SNMPv1-2c for encrypted, authenticated alternatives (SSH, SNMPv3, HTTPS) and restrict access to the management zone.'
            : `Do not expose ${svc.name || 'the service'} to untrusted zones; restrict it to the application tier, enable encryption in transit, and require authentication.`,
          references: legacy ? REFS.proto : REFS.network,
        }),
      );
      if (internet && sensitivePorts.has(port)) sensitiveExposed = true;
      if (legacy) insecureService = true;
      if (svc.encrypted === false) unencryptedService = true;
    }
  }

  for (const flow of flows) {
    const from = String(flow.from || '');
    const to = String(flow.to || '');
    const ports = Array.isArray(flow.ports) ? flow.ports : [];
    const fromInternet = /internet|untrusted|public|any/i.test(from);
    const riskyPorts = ports.filter((p) => sensitivePorts.has(Number(p)));
    if (fromInternet && flow.action === 'allow' && riskyPorts.length > 0) {
      openFlow = true;
      findings.push(
        finding({
          ruleId: 'TOPO-INTERNET-TO-INTERNAL',
          title: `Internet traffic allowed directly to sensitive ports (${riskyPorts.join(', ')})`,
          category: 'Segmentation & exposure',
          severity: 'high',
          confidence: 0.82,
          cwe: 'CWE-284',
          file,
          line: lineFor(`"from": "${from}"`) || 1,
          snippet: JSON.stringify(flow),
          message: `A flow permits ${from} → ${to} on ports ${ports.join(', ')}${flow.restricted === false ? ' without source or protocol restriction' : ''}. Management and database services should never be directly reachable from untrusted networks.`,
          remediation: 'Publish only the reverse proxy/load balancer (443) in the DMZ. Remove direct internet allows to management and database ports and route administrative access through a bastion/VPN with MFA.',
          references: REFS.network,
        }),
      );
    } else if (flow.action === 'allow' && flow.restricted === false && ports.length >= 4) {
      openFlow = true;
      findings.push(
        finding({
          ruleId: 'TOPO-BROAD-FLOW',
          title: `Broad unrestricted allow rule (${ports.length} ports)`,
          category: 'Segmentation & exposure',
          severity: 'medium',
          confidence: 0.68,
          cwe: 'CWE-653',
          file,
          line: lineFor(`"from": "${from}"`) || 1,
          snippet: JSON.stringify(flow),
          message: `The flow ${from} → ${to} allows many ports without restriction, which weakens least-privilege segmentation.`,
          remediation: 'Replace broad allow rules with per-service, per-port rules scoped to the minimum source set, and log allowed inter-zone traffic.',
          references: REFS.network,
        }),
      );
    }
  }

  checks.topology.push({
    id: 'TOPO-SENSITIVE-EXPOSURE',
    label: 'Sensitive services not directly exposed to internet/any',
    status: sensitiveExposed ? 'fail' : 'pass',
    detail: sensitiveExposed ? 'Sensitive service exposed to untrusted zone' : 'No sensitive service directly internet-exposed',
  });
  checks.topology.push({
    id: 'TOPO-ENCRYPTION',
    label: 'All modelled services transmit data encrypted',
    status: unencryptedService ? 'fail' : 'pass',
    detail: unencryptedService ? 'At least one service marked encrypted: false' : 'All services marked encrypted',
  });
  checks.topology.push({
    id: 'TOPO-LEGACY-PROTOCOLS',
    label: 'No legacy cleartext protocols on the network',
    status: insecureService ? 'fail' : 'pass',
    detail: insecureService ? 'Telnet/FTP/SNMP legacy service present' : 'No legacy protocols modelled',
  });
  checks.topology.push({
    id: 'TOPO-INTERNET-ALLOWS',
    label: 'Internet-to-internal allow rules are minimal',
    status: openFlow ? 'fail' : 'pass',
    detail: openFlow ? 'Broad or sensitive internet allow flow present' : 'Internet exposure limited',
  });
}

export function analyzeNetwork({ files = [] }) {
  const started = Date.now();
  const tooling = { semgrep: null };
  const findings = [];
  const checks = checksFor();
  const reviewedFiles = [];
  const unrecognized = [];

  for (const file of files) {
    const name = String(file.name || 'untitled.conf').replace(/\\/g, '/').slice(0, 200);
    const content = String(file.content ?? '');
    const kind = fileKind(name);
    reviewedFiles.push({ name, kind, bytes: Buffer.byteLength(content), lines: content.split(/\r?\n/).length });
    if (kind === 'firewall') analyzeFirewall(name, content, findings, checks);
    else if (kind === 'sshd') analyzeSshd(name, content, findings, checks);
    else if (kind === 'compose') analyzeCompose(name, content, findings, checks);
    else if (kind === 'topology' || /\.json$/i.test(name)) analyzeTopology(name, content, findings, checks);
    else if (/\.(rules|conf|cfg|ini|yaml|yml|txt)$/i.test(name) && /iptables|ufw|nft|firewall/i.test(content.slice(0, 400))) {
      reviewedFiles[reviewedFiles.length - 1].kind = 'firewall';
      analyzeFirewall(name, content, findings, checks);
    } else {
      unrecognized.push(name);
    }
  }

  const seen = new Set();
  const deduped = findings.filter((f) => {
    const k = `${f.ruleId}|${f.file}|${f.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  deduped.sort((a, b) => (order[a.severity] - order[b.severity]) || a.file.localeCompare(b.file) || a.line - b.line);

  const allChecks = [...checks.fw, ...checks.ssh, ...checks.compose, ...checks.topology];
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let penalty = 0;
  const weights = { critical: 25, high: 15, medium: 8, low: 3, info: 1 };
  for (const f of deduped) {
    severityCounts[f.severity] += 1;
    penalty += (weights[f.severity] || 1) * (0.6 + 0.4 * f.confidence);
  }
  const riskScore = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  let riskRating = 'Low';
  if (riskScore < 35) riskRating = 'High';
  else if (riskScore < 60) riskRating = 'Elevated';
  else if (riskScore < 80) riskRating = 'Moderate';
  const categories = {};
  for (const f of deduped) categories[f.category] = (categories[f.category] || 0) + 1;
  const passed = allChecks.filter((c) => c.status === 'pass').length;
  const failed = allChecks.filter((c) => c.status === 'fail').length;
  const warned = allChecks.filter((c) => c.status === 'warn').length;

  return {
    analysisId: `net_${Date.now().toString(36)}`,
    generatedAt: new Date().toISOString(),
    files: reviewedFiles,
    unrecognized,
    findings: deduped,
    checks: allChecks,
    summary: {
      riskScore,
      riskRating,
      severityCounts,
      totalFindings: deduped.length,
      filesReviewed: reviewedFiles.length,
      checksRun: allChecks.length,
      checksPassed: passed,
      checksFailed: failed,
      checksWarned: warned,
      categories,
      analysisTool: NETWORK_ENGINE_INFO.name,
      elapsedMs: Date.now() - started,
      posture: deduped.length === 0 ? 'No issues were identified by the configuration checks that ran. Confirm the files reflect the running configuration.' : 'Configuration gaps were identified. Review each finding and validate against the live device before changing it.',
    },
    engine: NETWORK_ENGINE_INFO,
    reasoningMode: 'deterministic-rule-engine',
  };
}
