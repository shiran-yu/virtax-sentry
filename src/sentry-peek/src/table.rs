//! Kernel symbol and struct offset tables for the guest kernels virtax ships.
//! Each submodule is written verbatim by `offsets/table.py` (`offsets/build.sh`).

#[rustfmt::skip]
pub mod v0120;
#[rustfmt::skip]
pub mod v0122;
#[rustfmt::skip]
pub mod v0123;

pub use v0120::{BANNER, BUILD_ID, at, of};

/// Link-time addresses of one guest kernel image.
#[derive(Debug, Clone, Copy)]
pub struct At {
    pub build_id: u64,
    pub text: u64,
    pub linux_banner: u64,
    pub init_top_pgt: u64,
    pub level4_kernel_pgt: u64,
    pub level3_kernel_pgt: u64,
    pub init_task: u64,
    pub socket_file_ops: u64,
    pub tcp_hashinfo: u64,
    pub udp_table: u64,
    pub init_net: u64,
    pub init_user_ns: u64,
}

/// Struct field offsets and sizes, in bytes, for one guest kernel image.
#[derive(Debug, Clone, Copy)]
pub struct Of {
    pub task_tasks: u64,
    pub task_thread_node: u64,
    pub task_pid: u64,
    pub task_tgid: u64,
    pub task_comm: u64,
    pub task_flags: u64,
    pub task_real_parent: u64,
    pub task_group_leader: u64,
    pub task_start: u64,
    pub task_signal: u64,
    pub task_files: u64,
    pub task_mm: u64,
    pub task_thread_pid: u64,
    pub task_cred: u64,
    pub cred_uid: u64,
    pub cred_user_ns: u64,
    pub signal_threads: u64,
    pub pid_level: u64,
    pub pid_numbers: u64,
    pub upid_size: u64,
    pub upid_nr: u64,
    pub files_fdt: u64,
    pub fdt_max: u64,
    pub fdt_fd: u64,
    pub file_op: u64,
    pub file_private: u64,
    pub file_mnt: u64,
    pub file_dentry: u64,
    pub mm_exe_file: u64,
    pub dentry_parent: u64,
    pub dentry_name: u64,
    pub dentry_name_len: u64,
    pub mount_mnt: u64,
    pub mount_parent: u64,
    pub mount_mountpoint: u64,
    pub mount_ns: u64,
    pub mount_ns_user_ns: u64,
    pub vfsmount_root: u64,
    pub socket_file: u64,
    pub socket_sk: u64,
    pub sk_daddr: u64,
    pub sk_rcv_saddr: u64,
    pub sk_dport: u64,
    pub sk_num: u64,
    pub sk_family: u64,
    pub sk_state: u64,
    pub sk_net: u64,
    pub sk_bits: u64,
    pub bit_v6only: u64,
    pub sk_node: u64,
    pub sk_nulls_node: u64,
    pub sk_socket: u64,
    pub hashinfo_ehash: u64,
    pub hashinfo_ehash_mask: u64,
    pub ehash_bucket_size: u64,
    pub udp_hash: u64,
    pub udp_mask: u64,
    pub udp_bucket_head: u64,
    pub udp_bucket_size: u64,
    pub flag_kthread: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Table {
    pub banner: &'static str,
    pub build_id: [u8; 20],
    pub at: At,
    pub of: Of,
}

macro_rules! entry {
    ($m:ident) => {
        Table {
            banner: $m::BANNER,
            build_id: $m::BUILD_ID,
            at: At {
                build_id: $m::at::BUILD_ID,
                text: $m::at::TEXT,
                linux_banner: $m::at::LINUX_BANNER,
                init_top_pgt: $m::at::INIT_TOP_PGT,
                level4_kernel_pgt: $m::at::LEVEL4_KERNEL_PGT,
                level3_kernel_pgt: $m::at::LEVEL3_KERNEL_PGT,
                init_task: $m::at::INIT_TASK,
                socket_file_ops: $m::at::SOCKET_FILE_OPS,
                tcp_hashinfo: $m::at::TCP_HASHINFO,
                udp_table: $m::at::UDP_TABLE,
                init_net: $m::at::INIT_NET,
                init_user_ns: $m::at::INIT_USER_NS,
            },
            of: Of {
                task_tasks: $m::of::TASK_TASKS,
                task_thread_node: $m::of::TASK_THREAD_NODE,
                task_pid: $m::of::TASK_PID,
                task_tgid: $m::of::TASK_TGID,
                task_comm: $m::of::TASK_COMM,
                task_flags: $m::of::TASK_FLAGS,
                task_real_parent: $m::of::TASK_REAL_PARENT,
                task_group_leader: $m::of::TASK_GROUP_LEADER,
                task_start: $m::of::TASK_START,
                task_signal: $m::of::TASK_SIGNAL,
                task_files: $m::of::TASK_FILES,
                task_mm: $m::of::TASK_MM,
                task_thread_pid: $m::of::TASK_THREAD_PID,
                task_cred: $m::of::TASK_CRED,
                cred_uid: $m::of::CRED_UID,
                cred_user_ns: $m::of::CRED_USER_NS,
                signal_threads: $m::of::SIGNAL_THREADS,
                pid_level: $m::of::PID_LEVEL,
                pid_numbers: $m::of::PID_NUMBERS,
                upid_size: $m::of::UPID_SIZE,
                upid_nr: $m::of::UPID_NR,
                files_fdt: $m::of::FILES_FDT,
                fdt_max: $m::of::FDT_MAX,
                fdt_fd: $m::of::FDT_FD,
                file_op: $m::of::FILE_OP,
                file_private: $m::of::FILE_PRIVATE,
                file_mnt: $m::of::FILE_MNT,
                file_dentry: $m::of::FILE_DENTRY,
                mm_exe_file: $m::of::MM_EXE_FILE,
                dentry_parent: $m::of::DENTRY_PARENT,
                dentry_name: $m::of::DENTRY_NAME,
                dentry_name_len: $m::of::DENTRY_NAME_LEN,
                mount_mnt: $m::of::MOUNT_MNT,
                mount_parent: $m::of::MOUNT_PARENT,
                mount_mountpoint: $m::of::MOUNT_MOUNTPOINT,
                mount_ns: $m::of::MOUNT_NS,
                mount_ns_user_ns: $m::of::MOUNT_NS_USER_NS,
                vfsmount_root: $m::of::VFSMOUNT_ROOT,
                socket_file: $m::of::SOCKET_FILE,
                socket_sk: $m::of::SOCKET_SK,
                sk_daddr: $m::of::SK_DADDR,
                sk_rcv_saddr: $m::of::SK_RCV_SADDR,
                sk_dport: $m::of::SK_DPORT,
                sk_num: $m::of::SK_NUM,
                sk_family: $m::of::SK_FAMILY,
                sk_state: $m::of::SK_STATE,
                sk_net: $m::of::SK_NET,
                sk_bits: $m::of::SK_BITS,
                bit_v6only: $m::of::BIT_V6ONLY,
                sk_node: $m::of::SK_NODE,
                sk_nulls_node: $m::of::SK_NULLS_NODE,
                sk_socket: $m::of::SK_SOCKET,
                hashinfo_ehash: $m::of::HASHINFO_EHASH,
                hashinfo_ehash_mask: $m::of::HASHINFO_EHASH_MASK,
                ehash_bucket_size: $m::of::EHASH_BUCKET_SIZE,
                udp_hash: $m::of::UDP_HASH,
                udp_mask: $m::of::UDP_MASK,
                udp_bucket_head: $m::of::UDP_BUCKET_HEAD,
                udp_bucket_size: $m::of::UDP_BUCKET_SIZE,
                flag_kthread: $m::of::FLAG_KTHREAD,
            },
        }
    };
}

/// Every guest kernel this build knows: virtax 0.1.20/0.1.21 (`272533ab...`), 0.1.22 (`c4d54b16...`), and 0.1.23 (`083012a2...`).
pub const TABLES: &[Table] = &[entry!(v0120), entry!(v0122), entry!(v0123)];
