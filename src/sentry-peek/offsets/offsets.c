// SPDX-License-Identifier: GPL-2.0-only
/* Compiled, never linked or loaded: its assembly names the offsets sentry-peek reads the guest's kernel with. */
#include <linux/kbuild.h>
#include <linux/cred.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/mm_types.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <net/inet_hashtables.h>
#include <net/inet_sock.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/udp.h>
#include <fs/mount.h>

#define AT(name, type, member) DEFINE(name, offsetof(type, member))

union bits {
	struct sock_common sk;
	unsigned char byte[sizeof(struct sock_common)];
};

void offsets(void);
void offsets(void)
{
	AT(TASK_TASKS, struct task_struct, tasks);
	AT(TASK_THREAD_NODE, struct task_struct, thread_node);
	AT(TASK_PID, struct task_struct, pid);
	AT(TASK_TGID, struct task_struct, tgid);
	AT(TASK_COMM, struct task_struct, comm);
	AT(TASK_FLAGS, struct task_struct, flags);
	AT(TASK_REAL_PARENT, struct task_struct, real_parent);
	AT(TASK_GROUP_LEADER, struct task_struct, group_leader);
	AT(TASK_START, struct task_struct, start_boottime);
	AT(TASK_SIGNAL, struct task_struct, signal);
	AT(TASK_FILES, struct task_struct, files);
	AT(TASK_MM, struct task_struct, mm);
	AT(TASK_THREAD_PID, struct task_struct, thread_pid);
	AT(TASK_CRED, struct task_struct, real_cred);
	AT(CRED_UID, struct cred, uid);
	AT(CRED_USER_NS, struct cred, user_ns);
	AT(SIGNAL_THREADS, struct signal_struct, thread_head);
	AT(PID_LEVEL, struct pid, level);
	AT(PID_NUMBERS, struct pid, numbers);
	DEFINE(UPID_SIZE, sizeof(struct upid));
	AT(UPID_NR, struct upid, nr);
	AT(FILES_FDT, struct files_struct, fdt);
	AT(FDT_MAX, struct fdtable, max_fds);
	AT(FDT_FD, struct fdtable, fd);
	AT(FILE_OP, struct file, f_op);
	AT(FILE_PRIVATE, struct file, private_data);
	AT(FILE_MNT, struct file, f_path.mnt);
	AT(FILE_DENTRY, struct file, f_path.dentry);
	AT(MM_EXE_FILE, struct mm_struct, exe_file);
	AT(DENTRY_PARENT, struct dentry, d_parent);
	AT(DENTRY_NAME, struct dentry, d_name.name);
	AT(DENTRY_NAME_LEN, struct dentry, d_name.len);
	AT(MOUNT_MNT, struct mount, mnt);
	AT(MOUNT_PARENT, struct mount, mnt_parent);
	AT(MOUNT_MOUNTPOINT, struct mount, mnt_mountpoint);
	AT(MOUNT_NS, struct mount, mnt_ns);
	AT(MOUNT_NS_USER_NS, struct mnt_namespace, user_ns);
	AT(VFSMOUNT_ROOT, struct vfsmount, mnt_root);
	AT(SOCKET_FILE, struct socket, file);
	AT(SOCKET_SK, struct socket, sk);
	AT(SK_DADDR, struct sock, sk_daddr);
	AT(SK_RCV_SADDR, struct sock, sk_rcv_saddr);
	AT(SK_DPORT, struct sock, sk_dport);
	AT(SK_NUM, struct sock, sk_num);
	AT(SK_FAMILY, struct sock, sk_family);
	AT(SK_STATE, struct sock, sk_state);
	AT(SK_NET, struct sock, sk_net);
	/* A bit has no offset: its byte, and the byte's value with only this bit set. */
	DEFINE(SK_BITS, offsetof(struct sock_common, skc_state) + 1);
	DEFINE(BIT_V6ONLY, ((union bits){ .sk.skc_ipv6only = 1 }).byte[offsetof(struct sock_common, skc_state) + 1]);
	AT(SK_NODE, struct sock, sk_node);
	AT(SK_NULLS_NODE, struct sock, sk_nulls_node);
	AT(SK_SOCKET, struct sock, sk_socket);
	AT(HASHINFO_EHASH, struct inet_hashinfo, ehash);
	AT(HASHINFO_EHASH_MASK, struct inet_hashinfo, ehash_mask);
	DEFINE(EHASH_BUCKET_SIZE, sizeof(struct inet_ehash_bucket));
	AT(UDP_HASH, struct udp_table, hash);
	AT(UDP_MASK, struct udp_table, mask);
	AT(UDP_BUCKET_HEAD, struct udp_hslot, head);
	DEFINE(UDP_BUCKET_SIZE, sizeof(struct udp_hslot));
	DEFINE(FLAG_KTHREAD, PF_KTHREAD);
}
