const VIRTUAL_FS: Record<string, string> = {
  '/etc/passwd': [
    'root:x:0:0:root:/root:/bin/bash',
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
    'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
    'sshd:x:110:65534::/run/sshd:/usr/sbin/nologin',
    'ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash',
    'deploy:x:1001:1001:Deploy Service:/home/deploy:/bin/bash',
  ].join('\n'),
  '/etc/os-release': [
    'PRETTY_NAME="Ubuntu 22.04.3 LTS"',
    'NAME="Ubuntu"',
    'VERSION_ID="22.04"',
    'VERSION="22.04.3 LTS (Jammy Jellyfish)"',
    'ID=ubuntu',
  ].join('\n'),
  '/etc/hostname': 'prod-web-01',
  '/proc/cpuinfo': [
    'processor\t: 0',
    'vendor_id\t: GenuineIntel',
    'model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz',
    'cpu MHz\t\t: 2900.000',
    'cache size\t: 55296 KB',
  ].join('\n'),
  '/root/.bash_history': [
    'docker ps',
    'systemctl status nginx',
    'tail -n 50 /var/log/auth.log',
  ].join('\n'),
  '/root/notes.txt': [
    'Maintenance window: Sunday 02:00 UTC',
    'Backup target: s3://internal-backups-prod',
  ].join('\n'),
  '/home/ubuntu/.bashrc': '# ~/.bashrc: executed by bash(1) for non-login shells.',
};

const VIRTUAL_DIRS: Record<string, string[]> = {
  '/': ['bin', 'boot', 'dev', 'etc', 'home', 'lib', 'opt', 'proc', 'root', 'tmp', 'usr', 'var'],
  '/root': ['.bash_history', '.ssh', 'notes.txt', 'scripts'],
  '/home': ['ubuntu', 'deploy'],
  '/home/ubuntu': ['.bashrc', '.ssh', 'app'],
  '/etc': ['hostname', 'hosts', 'os-release', 'passwd', 'shadow', 'ssh'],
  '/tmp': ['.X11-unix'],
  '/var': ['backups', 'cache', 'log', 'www'],
};

function normalizePath(cwd: string, target: string): string {
  const combined = target.startsWith('/') ? target : `${cwd}/${target}`;
  const parts = combined.split('/').filter(Boolean);
  const stack: string[] = [];
  for (const part of parts) {
    if (part === '.') continue;
    if (part === '..') stack.pop();
    else stack.push(part);
  }
  return '/' + stack.join('/');
}

export interface ShellResult {
  output: string;
  cwd: string;
  shouldExit: boolean;
  clear?: boolean;
}

export function executeVirtualCommand(
  rawCommand: string,
  username: string,
  cwd: string,
  hostname = 'prod-web-01'
): ShellResult {
  const trimmed = rawCommand.trim();
  if (!trimmed) return { output: '', cwd, shouldExit: false };

  const parts = trimmed.split(/\s+/);
  const cmd = parts[0];
  const args = parts.slice(1);

  if (cmd === 'exit' || cmd === 'logout' || cmd === 'quit') {
    return { output: 'logout\nConnection to prod-web-01 closed.', cwd, shouldExit: true };
  }

  if (cmd === 'clear') {
    return { output: '', cwd, shouldExit: false, clear: true };
  }

  if (cmd === 'pwd') {
    return { output: cwd, cwd, shouldExit: false };
  }

  if (cmd === 'whoami') {
    return { output: username, cwd, shouldExit: false };
  }

  if (cmd === 'id') {
    const out =
      username === 'root'
        ? 'uid=0(root) gid=0(root) groups=0(root)'
        : `uid=1000(${username}) gid=1000(${username}) groups=1000(${username}),27(sudo)`;
    return { output: out, cwd, shouldExit: false };
  }

  if (cmd === 'uname') {
    const out = args.includes('-a')
      ? `Linux ${hostname} 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux`
      : 'Linux';
    return { output: out, cwd, shouldExit: false };
  }

  if (cmd === 'ls') {
    let target = cwd;
    let showAll = false;
    let longFmt = false;
    for (const arg of args) {
      if (arg.startsWith('-')) {
        if (arg.includes('a')) showAll = true;
        if (arg.includes('l')) longFmt = true;
      } else {
        target = normalizePath(cwd, arg);
      }
    }
    const entries = VIRTUAL_DIRS[target];
    if (!entries) {
      return {
        output: `ls: cannot access '${target}': No such file or directory`,
        cwd,
        shouldExit: false,
      };
    }
    const filtered = entries.filter((e) => showAll || !e.startsWith('.'));
    if (longFmt) {
      const lines = [`total ${filtered.length * 4}`];
      for (const item of filtered) {
        const full = normalizePath(target, item);
        const isDir = Boolean(VIRTUAL_DIRS[full]);
        const perms = isDir ? 'drwxr-xr-x' : '-rw-r--r--';
        const size = isDir ? 4096 : (VIRTUAL_FS[full]?.length ?? 0) + 128;
        lines.push(`${perms} 1 ${username} ${username} ${String(size).padStart(6, ' ')} Jan 14 08:42 ${item}`);
      }
      return { output: lines.join('\n'), cwd, shouldExit: false };
    }
    return { output: filtered.join('  '), cwd, shouldExit: false };
  }

  if (cmd === 'cd') {
    if (args.length === 0 || args[0] === '~') {
      return { output: '', cwd: username === 'root' ? '/root' : '/home/ubuntu', shouldExit: false };
    }
    const next = normalizePath(cwd, args[0]);
    if (VIRTUAL_DIRS[next]) {
      return { output: '', cwd: next, shouldExit: false };
    }
    return { output: `bash: cd: ${args[0]}: No such file or directory`, cwd, shouldExit: false };
  }

  if (cmd === 'cat') {
    if (args.length === 0) {
      return { output: 'cat: missing file operand', cwd, shouldExit: false };
    }
    const target = normalizePath(cwd, args[0]);
    if (target === '/etc/shadow' && username !== 'root') {
      return { output: 'cat: /etc/shadow: Permission denied', cwd, shouldExit: false };
    }
    const content = VIRTUAL_FS[target];
    if (!content) {
      return { output: `cat: ${args[0]}: No such file or directory`, cwd, shouldExit: false };
    }
    return { output: content, cwd, shouldExit: false };
  }

  if (cmd === 'wget') {
    const url = args.find((a) => !a.startsWith('-')) ?? 'http://198.51.100.42/payload.sh';
    const file = url.split('?')[0].split('/').pop() || 'index.html';
    return {
      output: [
        `--2026-01-14 08:45:12--  ${url}`,
        `Resolving remote host... 198.51.100.42`,
        `Connecting to remote host:80... connected.`,
        `HTTP request sent, awaiting response... 200 OK`,
        `Length: 14820 (14K) [application/octet-stream]`,
        `Saving to: '${file}'`,
        `${file} 100%[===================>]  14.47K  --.-KB/s    in 0.02s`,
      ].join('\n'),
      cwd,
      shouldExit: false,
    };
  }

  if (cmd === 'curl') {
    const url = args.find((a) => !a.startsWith('-')) ?? 'http://198.51.100.42/stage2.bin';
    return {
      output: [
        `  % Total    % Received % Xferd  Average Speed   Time`,
        `100  4096  100  4096    0     0  82140      0 --:--:-- --:--:--`,
        `Fetched simulated payload from ${url}`,
      ].join('\n'),
      cwd,
      shouldExit: false,
    };
  }

  if (cmd === 'help') {
    return {
      output: [
        'GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)',
        'Available commands: ls, pwd, cd, whoami, id, uname -a, cat, wget, curl, clear, exit',
      ].join('\n'),
      cwd,
      shouldExit: false,
    };
  }

  return { output: `bash: ${cmd}: command not found`, cwd, shouldExit: false };
}
