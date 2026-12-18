use openraft::BasicNode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Cursor;

pub type NodeId = u64;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    #[serde(rename = "F")]
    pub f: String,
    #[serde(rename = "K", default)]
    pub k: i64,
    #[serde(rename = "V", default)]
    pub v: i64,
    #[serde(rename = "W", default)]
    pub w: i64,
    #[serde(rename = "SQL", default, skip_serializing_if = "String::is_empty")]
    pub sql: String,
}

/// Reject obviously nondeterministic or host-local SQL before logging to Raft.
/// This is a syntactic guard (scans outside string literals) so replicas replay identically.
pub fn validate_deterministic_sql(sql: &str) -> Result<(), String> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Err("empty sql".into());
    }
    // Strip single-quoted string literals so words inside strings aren't falsely flagged.
    let mut outside = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    let mut in_single = false;
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_single = false;
                }
            }
            outside.push(' ');
        } else if ch == '\'' {
            in_single = true;
            outside.push(' ');
        } else {
            outside.push(ch);
        }
    }
    if in_single {
        return Err("unterminated string literal".into());
    }
    if outside.contains(';') {
        return Err("use exec_batch for multiple statements".into());
    }
    let upper = outside.to_ascii_uppercase();
    let tokens: Vec<&str> = upper
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect();
    for forbidden in [
        "BEGIN",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
        "ATTACH",
        "DETACH",
        "VACUUM",
        "PRAGMA",
        "LOAD_EXTENSION",
        "RANDOM",
        "RANDOMBLOB",
        "CURRENT_TIMESTAMP",
        "CURRENT_TIME",
        "CURRENT_DATE",
        "DATETIME",
        "STRFTIME",
        "UNIXEPOCH",
        "JULIANDAY",
        "TIMEDIFF",
    ] {
        if tokens.contains(&forbidden) {
            return Err(format!("disallowed or nondeterministic SQL keyword: {forbidden}"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Ops")]
    pub ops: Vec<Op>,
}

impl Command {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty() || self.ops.is_empty() {
            return Err("invalid command".into());
        }
        for op in &self.ops {
            match op.f.as_str() {
                "read" | "write" | "append" | "list" => {}
                "sql" => validate_deterministic_sql(&op.sql)?,
                "cas" => {
                    if self.ops.len() != 1 {
                        return Err("single cas only".into());
                    }
                }
                _ => return Err("invalid op".into()),
            }
        }
        let encoded = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        if encoded.len() > 65536 {
            return Err("command too large".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    #[serde(rename = "Index")]
    pub index: u64,
    #[serde(rename = "Term")]
    pub term: u64,
    #[serde(rename = "Cmd")]
    pub cmd: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Archive {
    #[serde(rename = "Cluster")]
    pub cluster: String,
    #[serde(rename = "Index")]
    pub index: u64,
    #[serde(rename = "Term")]
    pub term: u64,
    #[serde(rename = "Records")]
    pub records: Vec<Record>,
    #[serde(rename = "Digest")]
    pub digest: String,
}

impl Archive {
    pub fn new(cluster: String, records: Vec<Record>) -> anyhow::Result<Self> {
        let last = records
            .last()
            .ok_or_else(|| anyhow::anyhow!("empty archive"))?;
        let digest = sha256_hex(&serde_json::to_vec(&records)?);
        Ok(Self {
            cluster,
            index: last.index,
            term: last.term,
            records,
            digest,
        })
    }

    pub fn validate(&self, genesis: &str) -> anyhow::Result<()> {
        if self.cluster != genesis || self.records.is_empty() {
            anyhow::bail!("wrong cluster or empty archive");
        }
        let want = sha256_hex(&serde_json::to_vec(&self.records)?);
        if self.digest != want {
            anyhow::bail!("wrong archive checksum");
        }
        let mut last_idx = 0u64;
        let mut last_term = 0u64;
        let mut ids = BTreeSet::new();
        for r in &self.records {
            if r.index <= last_idx || r.term < last_term || !ids.insert(r.cmd.id.clone()) {
                anyhow::bail!("non-monotonic archive");
            }
            last_idx = r.index;
            last_term = r.term;
        }
        if self.index != last_idx || self.term != last_term {
            anyhow::bail!("wrong checkpoint boundary");
        }
        Ok(())
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

openraft::declare_raft_types!(
    pub TypeConfig:
        D = Command,
        R = String,
        Node = BasicNode,
        SnapshotData = Cursor<Vec<u8>>,
);

pub type Raft = openraft::Raft<TypeConfig>;
pub type Entry = openraft::Entry<TypeConfig>;
pub type LogId = openraft::LogId<NodeId>;
pub type Vote = openraft::Vote<NodeId>;
pub type StoredMembership = openraft::StoredMembership<NodeId, BasicNode>;
pub type Snapshot = openraft::Snapshot<TypeConfig>;
pub type SnapshotMeta = openraft::SnapshotMeta<NodeId, BasicNode>;

#[derive(Debug, Serialize, Deserialize)]
pub enum RpcRequest {
    Vote(openraft::raft::VoteRequest<NodeId>),
    Append(openraft::raft::AppendEntriesRequest<TypeConfig>),
    Snapshot(openraft::raft::InstallSnapshotRequest<TypeConfig>),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum RpcResponse {
    Vote(Result<openraft::raft::VoteResponse<NodeId>, String>),
    Append(Result<openraft::raft::AppendEntriesResponse<NodeId>, String>),
    Snapshot(Result<openraft::raft::InstallSnapshotResponse<NodeId>, String>),
}
