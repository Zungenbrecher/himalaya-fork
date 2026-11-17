//! # Resident
//!
//! 常驻进程、它持有的连接池、命令与它之间的 loopback 协议、任务进度与事件日志。
//!
//! 这一层只回答“谁在执行”和“执行到哪了”，不含任何邮件语义。

pub mod events;
pub mod login;
pub mod pool;
pub mod progress;
pub mod rpc;
pub mod status;
