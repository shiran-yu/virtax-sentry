//! Written by offsets/table.py for one kernel image. Do not edit.
//! bzImage sha256 272533abfd9e03c438644331abd9390ddfda771116cf53d9ecd40c7c2d48ce50 (upstream's pin in guest/linux/sums)

pub const BANNER: &str = "Linux version 6.18.66 (virtax@virtax) (gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42) #1 SMP PREEMPT_DYNAMIC Mon Nov 30 11:54:05 UTC 2026\n";
pub const BUILD_ID: [u8; 20] = [0x56, 0xa9, 0x08, 0xeb, 0x5a, 0xdc, 0xb0, 0xa3, 0xf6, 0x80, 0x99, 0x7d, 0x52, 0x55, 0x62, 0x93, 0x17, 0x22, 0xc5, 0xd0];

/// Link-time addresses.
pub mod at {
    pub const BUILD_ID: u64 = 0xffffffff82e46c90;
    pub const TEXT: u64 = 0xffffffff81000000;
    pub const LINUX_BANNER: u64 = 0xffffffff827c8820;
    pub const INIT_TOP_PGT: u64 = 0xffffffff83030000;
    pub const LEVEL4_KERNEL_PGT: u64 = 0xffffffff83032000;
    pub const LEVEL3_KERNEL_PGT: u64 = 0xffffffff83033000;
    pub const INIT_TASK: u64 = 0xffffffff8300e940;
    pub const SOCKET_FILE_OPS: u64 = 0xffffffff8277b020;
    pub const TCP_HASHINFO: u64 = 0xffffffff83d9ce00;
    pub const UDP_TABLE: u64 = 0xffffffff83321c00;
    pub const INIT_NET: u64 = 0xffffffff83d97f00;
    pub const INIT_USER_NS: u64 = 0xffffffff830538a0;
}

/// Offsets and sizes, in bytes.
pub mod of {
    pub const TASK_TASKS: u64 = 1344;
    pub const TASK_THREAD_NODE: u64 = 1728;
    pub const TASK_PID: u64 = 1552;
    pub const TASK_TGID: u64 = 1556;
    pub const TASK_COMM: u64 = 2040;
    pub const TASK_FLAGS: u64 = 44;
    pub const TASK_REAL_PARENT: u64 = 1568;
    pub const TASK_GROUP_LEADER: u64 = 1616;
    pub const TASK_START: u64 = 1848;
    pub const TASK_SIGNAL: u64 = 2120;
    pub const TASK_FILES: u64 = 2096;
    pub const TASK_MM: u64 = 1424;
    pub const TASK_THREAD_PID: u64 = 1656;
    pub const TASK_CRED: u64 = 2016;
    pub const CRED_UID: u64 = 8;
    pub const CRED_USER_NS: u64 = 144;
    pub const SIGNAL_THREADS: u64 = 16;
    pub const PID_LEVEL: u64 = 4;
    pub const PID_NUMBERS: u64 = 144;
    pub const UPID_SIZE: u64 = 16;
    pub const UPID_NR: u64 = 0;
    pub const FILES_FDT: u64 = 32;
    pub const FDT_MAX: u64 = 0;
    pub const FDT_FD: u64 = 8;
    pub const FILE_OP: u64 = 8;
    pub const FILE_PRIVATE: u64 = 24;
    pub const FILE_MNT: u64 = 64;
    pub const FILE_DENTRY: u64 = 72;
    pub const MM_EXE_FILE: u64 = 1320;
    pub const DENTRY_PARENT: u64 = 24;
    pub const DENTRY_NAME: u64 = 40;
    pub const DENTRY_NAME_LEN: u64 = 36;
    pub const MOUNT_MNT: u64 = 32;
    pub const MOUNT_PARENT: u64 = 16;
    pub const MOUNT_MOUNTPOINT: u64 = 24;
    pub const MOUNT_NS: u64 = 232;
    pub const MOUNT_NS_USER_NS: u64 = 112;
    pub const VFSMOUNT_ROOT: u64 = 0;
    pub const SOCKET_FILE: u64 = 16;
    pub const SOCKET_SK: u64 = 24;
    pub const SK_DADDR: u64 = 0;
    pub const SK_RCV_SADDR: u64 = 4;
    pub const SK_DPORT: u64 = 12;
    pub const SK_NUM: u64 = 14;
    pub const SK_FAMILY: u64 = 16;
    pub const SK_STATE: u64 = 18;
    pub const SK_NET: u64 = 48;
    pub const SK_BITS: u64 = 19;
    pub const BIT_V6ONLY: u64 = 32;
    pub const SK_NODE: u64 = 104;
    pub const SK_NULLS_NODE: u64 = 104;
    pub const SK_SOCKET: u64 = 288;
    pub const HASHINFO_EHASH: u64 = 0;
    pub const HASHINFO_EHASH_MASK: u64 = 16;
    pub const EHASH_BUCKET_SIZE: u64 = 8;
    pub const UDP_HASH: u64 = 0;
    pub const UDP_MASK: u64 = 24;
    pub const UDP_BUCKET_HEAD: u64 = 0;
    pub const UDP_BUCKET_SIZE: u64 = 16;
    pub const FLAG_KTHREAD: u64 = 2097152;
}
