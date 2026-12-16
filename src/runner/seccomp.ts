/**
 * Custom seccomp profile for the sandbox runner.
 *
 * Bubblewrap's own defaults block only a handful of syscalls (it relies on
 * namespaces and dropped capabilities). This module compiles an explicit
 * deny-list into a classic-BPF program in the exact `struct sock_filter[]`
 * layout bubblewrap's `--seccomp FD` expects (the format `seccomp_export_bpf`
 * produces), so no libseccomp is needed on the runner host and the program
 * bytes are reproducible: their sha256 is recorded in every execution's
 * enforcement evidence.
 *
 * The program, in order:
 *  1. kills the process if the syscall ABI is not the one the profile was
 *     written for (a 32-bit `int 0x80` entry or the x32 ABI would otherwise
 *     reach syscall numbers this table never names);
 *  2. returns EPERM for kernel-attack-surface and escape syscalls (namespace
 *     creation, mounts, ptrace, module loading, bpf, perf, keyrings,
 *     io_uring, userfaultfd, cross-process memory access, clock/host
 *     administration);
 *  3. returns EPERM for `clone` carrying any namespace flag, so a tool cannot
 *     build a new user namespace and regain capabilities inside it;
 *  4. returns ENOSYS for `clone3` (its flags live behind a pointer a cBPF
 *     filter cannot read; libc falls back to `clone`, which step 3 checks);
 *  5. returns ENOSYS for every syscall number above `LAST_REVIEWED_X86_64`,
 *     so a syscall added by a newer kernel is not allowed before it has been
 *     reviewed here (libc treats ENOSYS as "not available" and falls back);
 *  6. allows everything else.
 *
 * Why a deny-list with a closed tail and not a full allow-list: the runner
 * executes arbitrary interpreters (node, python, shells) whose syscall needs
 * vary by libc and runtime version; an allow-list would break them in ways
 * that only show up at run time. The reviewed range 0..LAST_REVIEWED_X86_64 is
 * what Docker's default profile also allows minus its explicit denials, and
 * every denial of Docker's default profile that exists on x86_64 is here
 * (see `docs/TOOL_PLANE.md`, seccomp). Namespaces, dropped capabilities,
 * no_new_privs, cgroups and the network namespace are the other layers.
 *
 * Unsupported architectures get no profile, and the runner refuses to start
 * a sandbox without one (fail closed).
 */

import { createHash } from 'node:crypto';

/** linux/audit.h */
export const AUDIT_ARCH_X86_64 = 0xc000003e;
/** x32 syscalls are numbered from this bit on x86_64. */
const X32_SYSCALL_BIT = 0x40000000;

export const SECCOMP_RET_KILL_PROCESS = 0x80000000;
export const SECCOMP_RET_ERRNO = 0x00050000;
export const SECCOMP_RET_ALLOW = 0x7fff0000;
export const EPERM = 1;
export const ENOSYS = 38;

// cBPF opcodes (linux/filter.h)
const BPF_LD_W_ABS = 0x20;
const BPF_JMP_JEQ_K = 0x15;
const BPF_JMP_JGE_K = 0x35;
const BPF_JMP_JSET_K = 0x45;
const BPF_RET_K = 0x06;

// struct seccomp_data offsets
const OFF_NR = 0;
const OFF_ARCH = 4;
/** low 32 bits of args[0] on a little-endian ABI */
const OFF_ARG0_LO = 16;

/** Namespace flags of clone(2). */
export const CLONE_NS_FLAGS =
  0x00020000 /* NEWNS */ |
  0x02000000 /* NEWCGROUP */ |
  0x04000000 /* NEWUTS */ |
  0x08000000 /* NEWIPC */ |
  0x10000000 /* NEWUSER */ |
  0x20000000 /* NEWPID */ |
  0x40000000; /* NEWNET */

/** x86_64 syscall numbers denied with EPERM. Kept by name so review reads the table, not numbers. */
export const DENIED_X86_64: Record<string, number> = {
  ptrace: 101,
  syslog: 103,
  uselib: 134,
  ustat: 136,
  sysfs: 139,
  vhangup: 153,
  pivot_root: 155,
  _sysctl: 156,
  adjtimex: 159,
  chroot: 161,
  acct: 163,
  settimeofday: 164,
  mount: 165,
  umount2: 166,
  swapon: 167,
  swapoff: 168,
  reboot: 169,
  sethostname: 170,
  setdomainname: 171,
  iopl: 172,
  ioperm: 173,
  create_module: 174,
  init_module: 175,
  delete_module: 176,
  get_kernel_syms: 177,
  query_module: 178,
  quotactl: 179,
  nfsservctl: 180,
  lookup_dcookie: 212,
  clock_settime: 227,
  kexec_load: 246,
  add_key: 248,
  request_key: 249,
  keyctl: 250,
  unshare: 272,
  move_pages: 279,
  perf_event_open: 298,
  fanotify_init: 300,
  name_to_handle_at: 303,
  open_by_handle_at: 304,
  clock_adjtime: 305,
  setns: 308,
  process_vm_readv: 310,
  process_vm_writev: 311,
  kcmp: 312,
  finit_module: 313,
  kexec_file_load: 320,
  bpf: 321,
  userfaultfd: 323,
  io_uring_setup: 425,
  io_uring_enter: 426,
  io_uring_register: 427,
  open_tree: 428,
  move_mount: 429,
  fsopen: 430,
  fsconfig: 431,
  fsmount: 432,
  fspick: 433,
  migrate_pages: 256,
  pidfd_getfd: 438,
  process_madvise: 440,
  mount_setattr: 442,
  quotactl_fd: 443,
  open_tree_attr: 467,
};

/**
 * Highest x86_64 syscall number reviewed for this profile (`open_tree_attr`,
 * Linux 6.15). Anything above is answered ENOSYS until it is reviewed.
 */
export const LAST_REVIEWED_X86_64 = 467;

const SYS_CLONE_X86_64 = 56;
const SYS_CLONE3_X86_64 = 435;

interface Insn {
  code: number;
  jt: number;
  jf: number;
  k: number;
}

const stmt = (code: number, k: number): Insn => ({ code, jt: 0, jf: 0, k });
const jump = (code: number, k: number, jt: number, jf: number): Insn => ({ code, jt, jf, k });

export interface SeccompProfile {
  /** Name and version recorded in evidence. */
  name: string;
  arch: string;
  /** Raw `struct sock_filter[]` bytes for `bwrap --seccomp FD`. */
  program: Buffer;
  /** `sha256:` of `program`. */
  digest: string;
  denied: string[];
}

function encode(insns: Insn[]): Buffer {
  const buf = Buffer.alloc(insns.length * 8);
  insns.forEach((insn, i) => {
    buf.writeUInt16LE(insn.code, i * 8);
    buf.writeUInt8(insn.jt, i * 8 + 2);
    buf.writeUInt8(insn.jf, i * 8 + 3);
    buf.writeUInt32LE(insn.k >>> 0, i * 8 + 4);
  });
  return buf;
}

export function compileX86_64(): Insn[] {
  const errno = (e: number): Insn => stmt(BPF_RET_K, SECCOMP_RET_ERRNO | e);
  const insns: Insn[] = [
    stmt(BPF_LD_W_ABS, OFF_ARCH),
    jump(BPF_JMP_JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
    stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
    stmt(BPF_LD_W_ABS, OFF_NR),
    jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1),
    stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
    jump(BPF_JMP_JGE_K, LAST_REVIEWED_X86_64 + 1, 0, 1),
    errno(ENOSYS),
  ];
  for (const nr of Object.values(DENIED_X86_64)) {
    insns.push(jump(BPF_JMP_JEQ_K, nr, 0, 1), errno(EPERM));
  }
  insns.push(jump(BPF_JMP_JEQ_K, SYS_CLONE3_X86_64, 0, 1), errno(ENOSYS));
  // clone: inspect flags (args[0]); the accumulator is reloaded with nr after.
  insns.push(
    jump(BPF_JMP_JEQ_K, SYS_CLONE_X86_64, 0, 3),
    stmt(BPF_LD_W_ABS, OFF_ARG0_LO),
    jump(BPF_JMP_JSET_K, CLONE_NS_FLAGS, 0, 1),
    errno(EPERM),
    stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
  );
  return insns;
}

/** The profile for this host's architecture, or null when none is written (callers must refuse). */
export function seccompProfile(arch: string = process.arch): SeccompProfile | null {
  if (arch !== 'x64') return null;
  const program = encode(compileX86_64());
  return {
    name: 'wasla-tools-default/v2',
    arch: 'x86_64',
    program,
    digest: `sha256:${createHash('sha256').update(program).digest('hex')}`,
    denied: [...Object.keys(DENIED_X86_64), 'clone(namespace flags)', 'clone3(ENOSYS)', `nr>${LAST_REVIEWED_X86_64}(ENOSYS)`],
  };
}

/**
 * Minimal cBPF interpreter for the subset this module emits. Used by the
 * tests to prove what the program returns for a given syscall without
 * relying on the kernel; the kernel integration test proves it is loaded.
 */
export function evaluate(program: Buffer, data: { nr: number; arch: number; args?: number[] }): number {
  const word = (off: number): number => {
    if (off === OFF_NR) return data.nr >>> 0;
    if (off === OFF_ARCH) return data.arch >>> 0;
    if (off >= 16 && off < 64 && (off - 16) % 8 === 0) return (data.args?.[(off - 16) / 8] ?? 0) >>> 0;
    throw new Error(`unsupported load offset ${off}`);
  };
  let acc = 0;
  let pc = 0;
  const n = program.length / 8;
  while (pc < n) {
    const code = program.readUInt16LE(pc * 8);
    const jt = program.readUInt8(pc * 8 + 2);
    const jf = program.readUInt8(pc * 8 + 3);
    const k = program.readUInt32LE(pc * 8 + 4);
    switch (code) {
      case BPF_LD_W_ABS:
        acc = word(k);
        pc += 1;
        break;
      case BPF_JMP_JEQ_K:
        pc += 1 + (acc === k ? jt : jf);
        break;
      case BPF_JMP_JGE_K:
        pc += 1 + (acc >= k ? jt : jf);
        break;
      case BPF_JMP_JSET_K:
        pc += 1 + ((acc & k) !== 0 ? jt : jf);
        break;
      case BPF_RET_K:
        return k;
      default:
        throw new Error(`unsupported opcode 0x${code.toString(16)}`);
    }
  }
  throw new Error('program fell off the end');
}
