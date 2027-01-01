// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Observes processes inside one cgroup. Nothing here blocks or changes
 * behaviour: every program only records.
 *
 * File and socket activity is observed on entry to the security_* functions
 * instead of with BPF LSM programs. They see the same calls, but also work when
 * "bpf" is not in the active LSM list, which is the default on Ubuntu 24.04.
 *
 * There are two ways to attach there, and user space loads only one: a single
 * kprobe.multi program, or one fentry program per function. The kernel needs
 * about 0.1s to attach, and again to detach, every fentry program.
 */
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "kernel.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define PATH_LEN 4096
#define NAME_LEN 256
#define MAX_DEPTH 100
#define MAX_ENV 512
#define PKG_NAME_LEN 256
#define PKG_VERSION_LEN 64
#define SLOTS 4

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10

/* Keep in step with internal/trace/event.go. */
enum event_type {
	EV_FORK = 1,
	EV_EXEC = 2,
	EV_EXIT = 3,
	EV_OPEN = 4,
	EV_PATH = 5,
	EV_CONNECT = 6,
	EV_ESCAPE = 7,
	EV_DNS = 8,
	EV_CWD = 9,
	EV_PACKAGE = 10,
};

enum event_flags {
	FL_TRUNCATED = 1 << 0,
	FL_READ = 1 << 1,
	FL_WRITE = 1 << 2,
};

struct event {
	__u32 type;
	__u32 flags;
	__u32 pid;
	__u32 ppid;
	__u64 ino;
	__u32 dev;
	__u16 family;
	__u16 port;
	__u8 addr[16];
	__u32 proto;
	__u32 path_len;
	__u32 args_len;
	__u32 pad;
	char data[2 * PATH_LEN];
};

#define HDR_LEN (__builtin_offsetof(struct event, data))

struct scratch {
	__u64 busy;
	struct event e;
};

/* [0]: the cgroup to watch, including any children. */
struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} target SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 16 << 20);
} events SEC(".maps");

/* [0]: events that could not be delivered in full. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

/* Monitored process ids, so that a process moved out of the cgroup (by systemd,
 * for example) is still followed. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, __u8);
} tracked SEC(".maps");

/* Events are too big for the BPF stack. A program can be preempted by another
 * one on the same CPU, so each claims its own slot. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SLOTS);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch SEC(".maps");

static __always_inline void count_lost(void)
{
	__u32 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&lost, &zero);

	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline __u32 current_tgid(void)
{
	return bpf_get_current_pid_tgid() >> 32;
}

static __always_inline bool monitored(void)
{
	__u32 tgid;

	if (bpf_current_task_under_cgroup(&target, 0) == 1)
		return true;
	tgid = current_tgid();
	return bpf_map_lookup_elem(&tracked, &tgid) != NULL;
}

static __always_inline void track(__u32 tgid)
{
	__u8 one = 1;

	if (bpf_map_update_elem(&tracked, &tgid, &one, BPF_ANY))
		count_lost();
}

static __always_inline struct scratch *claim(__u32 type, __u32 pid)
{
	for (__u32 i = 0; i < SLOTS; i++) {
		__u32 key = i;
		struct scratch *s = bpf_map_lookup_elem(&scratch, &key);

		if (!s)
			break;
		if (__sync_val_compare_and_swap(&s->busy, 0, 1) != 0)
			continue;
		__builtin_memset(&s->e, 0, HDR_LEN);
		s->e.type = type;
		s->e.pid = pid;
		return s;
	}
	count_lost();
	return NULL;
}

static __always_inline void release(struct scratch *s)
{
	__sync_lock_test_and_set(&s->busy, 0);
}

static __always_inline void submit(struct scratch *s, __u32 data_len)
{
	__u64 flags = BPF_RB_NO_WAKEUP;

	if (data_len > sizeof(s->e.data))
		data_len = sizeof(s->e.data);
	/* Waking the reader for every event is slow. It polls on a timer, and
	 * is only woken early when the buffer starts to fill. */
	if (bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) >
	    bpf_ringbuf_query(&events, BPF_RB_RING_SIZE) / 16)
		flags = BPF_RB_FORCE_WAKEUP;
	if (bpf_ringbuf_output(&events, &s->e, HDR_LEN + data_len, flags))
		count_lost();
	release(s);
}

/*
 * Sends a path as NUL-terminated names, last component first. bpf_d_path would
 * be simpler, but is not allowed in most of the places that need it.
 */
static __always_inline int record_path(__u32 type, __u32 flags, struct vfsmount *vfsmnt,
				       struct dentry *leaf, struct inode *inode)
{
	struct dentry *d = leaf;
	struct scratch *s;
	struct mount *mnt;
	bool done = false;

	s = claim(type, current_tgid());
	if (!s)
		return 0;
	s->e.flags = flags;
	if (inode) {
		s->e.ino = BPF_CORE_READ(inode, i_ino);
		s->e.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	}
	mnt = (void *)vfsmnt - bpf_core_field_offset(struct mount, mnt);

	/* The offset lives in the map, not in a register, so that the verifier
	 * does not follow every combination of offsets separately. */
	for (int i = 0; i < MAX_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		const unsigned char *name;
		__u32 off;
		long n;

		if (d == BPF_CORE_READ(mnt, mnt.mnt_root) || d == parent) {
			struct mount *up = BPF_CORE_READ(mnt, mnt_parent);

			if (up == mnt) {
				done = true;
				break;
			}
			d = BPF_CORE_READ(mnt, mnt_mountpoint);
			mnt = up;
			continue;
		}
		off = *(volatile __u32 *)&s->e.path_len;
		if (off > PATH_LEN - NAME_LEN)
			break;
		name = BPF_CORE_READ(d, d_name.name);
		n = bpf_probe_read_kernel_str(&s->e.data[off & (PATH_LEN - 1)], NAME_LEN, name);
		if (n <= 0 || n > NAME_LEN)
			break;
		*(volatile __u32 *)&s->e.path_len = off + n;
		d = parent;
	}
	if (!done) {
		count_lost();
		s->e.flags |= FL_TRUNCATED;
	}
	submit(s, s->e.path_len);
	return 0;
}

/*
 * Sends npm_package_name and npm_package_version from the environment of a new
 * program, or empty strings. No other variable leaves the kernel.
 */
static __always_inline void record_package(struct task_struct *task)
{
	unsigned long p = BPF_CORE_READ(task, mm, env_start);
	unsigned long end = BPF_CORE_READ(task, mm, env_end);
	struct scratch *s = claim(EV_PACKAGE, current_tgid());
	char *var;

	if (!s)
		return;
	__builtin_memset(s->e.data, 0, PKG_NAME_LEN + PKG_VERSION_LEN);
	var = &s->e.data[PATH_LEN];

	for (int i = 0; i < MAX_ENV && p < end; i++) {
		long n = bpf_probe_read_user_str(var, PATH_LEN, (void *)p);

		if (n <= 0)
			break;
		p += n;
		if (__builtin_memcmp(var, "npm_package_", 12))
			continue;
		if (!__builtin_memcmp(var + 12, "name=", 5))
			bpf_probe_read_kernel_str(s->e.data, PKG_NAME_LEN, var + 17);
		else if (!__builtin_memcmp(var + 12, "version=", 8))
			bpf_probe_read_kernel_str(&s->e.data[PKG_NAME_LEN], PKG_VERSION_LEN, var + 20);
	}
	s->e.path_len = PKG_NAME_LEN;
	s->e.args_len = PKG_VERSION_LEN;
	submit(s, PKG_NAME_LEN + PKG_VERSION_LEN);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 tgid = child->tgid;
	struct scratch *s;

	if (child->pid != child->tgid || !monitored())
		return 0;
	track(tgid);
	s = claim(EV_FORK, tgid);
	if (!s)
		return 0;
	s->e.ppid = current_tgid();
	submit(s, 0);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *task, int old_pid, struct linux_binprm *bprm)
{
	unsigned long start, end;
	struct scratch *s;
	__u32 path_len, args_len = 0;
	long n;

	if (!monitored())
		return 0;
	/* The first process was created inside the cgroup by InstallWitness, which is
	 * not monitored, so on_fork did not see it. */
	track(current_tgid());
	s = claim(EV_EXEC, current_tgid());
	if (!s)
		return 0;
	s->e.ppid = BPF_CORE_READ(task, real_parent, tgid);

	n = bpf_probe_read_kernel_str(s->e.data, PATH_LEN, bprm->filename);
	if (n < 0) {
		n = 0;
		s->e.flags |= FL_TRUNCATED;
	}
	path_len = n & (PATH_LEN - 1);
	s->e.path_len = path_len;

	start = BPF_CORE_READ(task, mm, arg_start);
	end = BPF_CORE_READ(task, mm, arg_end);
	if (end > start) {
		unsigned long want = end - start;

		if (want > PATH_LEN - 1) {
			want = PATH_LEN - 1;
			s->e.flags |= FL_TRUNCATED;
		}
		args_len = want & (PATH_LEN - 1);
		if (bpf_probe_read_user(&s->e.data[path_len], args_len, (void *)start)) {
			args_len = 0;
			s->e.flags |= FL_TRUNCATED;
		}
	}
	s->e.args_len = args_len;
	submit(s, path_len + args_len);

	/* Who this program works for. The order matters to user space. */
	record_path(EV_CWD, 0, BPF_CORE_READ(task, fs, pwd.mnt), BPF_CORE_READ(task, fs, pwd.dentry), NULL);
	record_package(task);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *task)
{
	__u32 tgid = task->tgid;
	struct scratch *s;

	/* Runs for every thread; only the last one ends the process. */
	if (BPF_CORE_READ(task, signal, live.counter) != 0 || !monitored())
		return 0;
	bpf_map_delete_elem(&tracked, &tgid);
	s = claim(EV_EXIT, current_tgid());
	if (s)
		submit(s, 0);
	return 0;
}

SEC("tp_btf/cgroup_attach_task")
int BPF_PROG(on_cgroup_move, void *dst, const char *path, struct task_struct *task)
{
	__u32 tgid = task->tgid;
	struct scratch *s;

	/* `current` is whoever did the move, usually not the moved task. The
	 * cgroup belongs to root and has no children, so any move leaves it. */
	if (!bpf_map_lookup_elem(&tracked, &tgid))
		return 0;
	s = claim(EV_ESCAPE, tgid);
	if (!s)
		return 0;
	submit(s, 0);
	return 0;
}

static __always_inline int record_address(struct socket *sock, void *addr, int len)
{
	struct scratch *s;
	__u16 family = 0;
	__u32 path_len = 0;

	if (len < (int)sizeof(family) || !monitored())
		return 0;
	bpf_probe_read_kernel(&family, sizeof(family), addr);
	if (family != AF_INET && family != AF_INET6 && family != AF_UNIX)
		return 0;
	s = claim(EV_CONNECT, current_tgid());
	if (!s)
		return 0;
	s->e.family = family;
	s->e.proto = BPF_CORE_READ(sock, sk, sk_protocol);

	if (family == AF_INET) {
		struct sockaddr_in in = {};

		bpf_probe_read_kernel(&in, sizeof(in), addr);
		s->e.port = bpf_ntohs(in.sin_port);
		__builtin_memcpy(s->e.addr, in.sin_addr, 4);
	} else if (family == AF_INET6) {
		struct sockaddr_in6 in6 = {};

		bpf_probe_read_kernel(&in6, sizeof(in6), addr);
		s->e.port = bpf_ntohs(in6.sin6_port);
		__builtin_memcpy(s->e.addr, in6.sin6_addr, 16);
	} else {
		/* sun_path need not be NUL-terminated, and starts with NUL for
		 * an abstract socket, so copy exactly the given length. */
		__u32 n = len - sizeof(family);

		if (n > 108)
			n = 108;
		if (n && !bpf_probe_read_kernel(s->e.data, n, addr + sizeof(family)))
			path_len = n;
	}
	s->e.path_len = path_len;
	submit(s, path_len);
	return 0;
}

/* A file is being opened. */
static __always_inline int handle_open(struct file *file)
{
	__u32 mode, flags = 0;

	if (!monitored())
		return 0;
	mode = BPF_CORE_READ(file, f_mode);
	if (mode & 1)
		flags |= FL_READ;
	if (mode & 2)
		flags |= FL_WRITE;
	return record_path(EV_OPEN, flags, BPF_CORE_READ(file, f_path.mnt),
			   BPF_CORE_READ(file, f_path.dentry), BPF_CORE_READ(file, f_inode));
}

/*
 * A directory entry is about to be created or replaced. Without this, writing a
 * file elsewhere and renaming it over ~/.bashrc would go unseen.
 */
static __always_inline int handle_entry(const struct path *dir, struct dentry *leaf,
					struct dentry *source)
{
	struct inode *inode = NULL;

	if (!monitored())
		return 0;
	if (source)
		inode = BPF_CORE_READ(source, d_inode);
	return record_path(EV_PATH, FL_WRITE, BPF_CORE_READ(dir, mnt), leaf, inode);
}

/* Covers sendto() and sendmsg() with an explicit destination: unconnected UDP
 * and TCP Fast Open. */
static __always_inline int handle_sendmsg(struct socket *sock, struct msghdr *msg)
{
	void *name = BPF_CORE_READ(msg, msg_name);

	if (!name)
		return 0;
	return record_address(sock, name, BPF_CORE_READ(msg, msg_namelen));
}

/* Keep in step with internal/monitor/probe.go, which sets the cookies. */
enum hook {
	HOOK_OPEN = 1,
	HOOK_RENAME = 2,
	HOOK_LINK = 3,
	HOOK_SYMLINK = 4,
	HOOK_CONNECT = 5,
	HOOK_SENDMSG = 6,
};

SEC("kprobe.multi")
int on_hook(struct pt_regs *ctx)
{
	void *a = (void *)PT_REGS_PARM1(ctx);
	void *b = (void *)PT_REGS_PARM2(ctx);
	void *c = (void *)PT_REGS_PARM3(ctx);
	void *d = (void *)PT_REGS_PARM4(ctx);

	switch (bpf_get_attach_cookie(ctx)) {
	case HOOK_OPEN:
		return handle_open(a);
	case HOOK_RENAME:
		return handle_entry(c, d, b);
	case HOOK_LINK:
		return handle_entry(b, c, a);
	case HOOK_SYMLINK:
		return handle_entry(a, b, NULL);
	case HOOK_CONNECT:
		return record_address(a, b, (int)(long)c);
	case HOOK_SENDMSG:
		return handle_sendmsg(a, b);
	}
	return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(on_open, struct file *file)
{
	return handle_open(file);
}

SEC("fentry/security_path_rename")
int BPF_PROG(on_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry)
{
	return handle_entry(new_dir, new_dentry, old_dentry);
}

SEC("fentry/security_path_link")
int BPF_PROG(on_link, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry)
{
	return handle_entry(new_dir, new_dentry, old_dentry);
}

SEC("fentry/security_path_symlink")
int BPF_PROG(on_symlink, const struct path *dir, struct dentry *dentry)
{
	return handle_entry(dir, dentry, NULL);
}

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	return record_address(sock, address, addrlen);
}

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_sendmsg, struct socket *sock, struct msghdr *msg)
{
	return handle_sendmsg(sock, msg);
}

/*
 * Copies DNS replies that arrive at sockets in the cgroup, so that reports can
 * show names next to addresses. Returning 1 lets the packet through; this
 * program never returns anything else.
 */
SEC("cgroup_skb/ingress")
int on_dns_reply(struct __sk_buff *skb)
{
	__u32 off, len, want;
	struct scratch *s;
	bool v6 = false;
	__be16 port;
	__u8 b;

	/* The packet starts at the IP header. */
	if (skb->protocol == bpf_htons(0x0800)) {
		if (bpf_skb_load_bytes(skb, 9, &b, 1) || b != 17 ||
		    bpf_skb_load_bytes(skb, 0, &b, 1))
			return 1;
		off = (b & 0xf) * 4;
	} else if (skb->protocol == bpf_htons(0x86dd)) {
		if (bpf_skb_load_bytes(skb, 6, &b, 1) || b != 17)
			return 1;
		off = 40;
		v6 = true;
	} else {
		return 1;
	}
	if (bpf_skb_load_bytes(skb, off, &port, sizeof(port)) || port != bpf_htons(53))
		return 1;
	off += 8;
	len = skb->len;
	if (len <= off)
		return 1;

	s = claim(EV_DNS, 0);
	if (!s)
		return 1;
	want = len - off;
	if (want > PATH_LEN - 1) {
		want = PATH_LEN - 1;
		s->e.flags |= FL_TRUNCATED;
	}
	s->e.port = 53;
	if (v6) {
		s->e.family = AF_INET6;
		bpf_skb_load_bytes(skb, 8, s->e.addr, 16);
	} else {
		s->e.family = AF_INET;
		bpf_skb_load_bytes(skb, 12, s->e.addr, 4);
	}
	/* `want` is already between 1 and PATH_LEN - 1. This repeats it in a form
	 * that the verifier in kernel 6.8 can follow, and the barrier stops clang
	 * from removing it as redundant. */
	barrier_var(want);
	want = ((want - 1) & (PATH_LEN - 1)) + 1;
	if (bpf_skb_load_bytes(skb, off, s->e.data, want)) {
		release(s);
		return 1;
	}
	s->e.path_len = want;
	submit(s, want);
	return 1;
}
