//! sentry-peek: which process of a guest owns a connection, read from the host out of the guest's memory.
//! Reads only.
//!
//! What the answer is worth: nothing of it runs in the guest, so no process there can kill it or answer for it.
//! A process can still leave it without an answer, by closing the socket, by hiding its descriptor, by
//! coming and going faster than two looks agree, or by filling the guest with more than is read. The guest's root can
//! write the kernel memory it reads and so make it name any process. It is a lead for a person, never a ground to let a
//! packet pass.
//! It tells who holds the socket now, not who sent an earlier packet from the same port. For UDP it lists everyone on
//! the port: any process can send from another's address, so no one of them is the sender for sure.
//! The kernel gives the pid and the uid; name and path are the process's own choice.
//! It knows the guest kernels listed in `table.rs` (virtax 0.1.20/0.1.21, 0.1.22, and 0.1.23); any other, and anything that does not fit together, is `unknown`.

pub mod abi;
pub mod memory;
pub mod table;
pub mod walk;
