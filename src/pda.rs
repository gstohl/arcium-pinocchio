//! PDA (Program Derived Address) utilities for Arcium integration
//!
//! These mirror the PDAs used by the Arcium program.

use pinocchio::pubkey::{find_program_address, Pubkey};

/// Arcium program ID
/// Address: BpaW2ZmCJnDwizWY8eM34JtVqp2kRgnmQcedSVc9USdP
pub const ARCIUM_PROGRAM_ID: Pubkey = [
    160, 197, 11, 224, 1, 45, 164, 114, 242, 134, 203, 116, 20, 68, 42, 241,
    109, 37, 13, 100, 63, 164, 1, 246, 20, 207, 168, 177, 244, 229, 47, 218,
];

/// PDA seeds used by Arcium
pub mod seeds {
    pub const MXE_ACCOUNT: &[u8] = b"MXEAccount";
    pub const MEMPOOL: &[u8] = b"Mempool";
    pub const EXECPOOL: &[u8] = b"Execpool";
    pub const COMPUTATION_ACCOUNT: &[u8] = b"ComputationAccount";
    pub const COMPUTATION_DEFINITION: &[u8] = b"ComputationDefinitionAccount";
    pub const CLUSTER: &[u8] = b"Cluster";
    pub const FEE_POOL: &[u8] = b"FeePool";
    pub const CLOCK: &[u8] = b"ClockAccount";
    pub const SIGNER: &[u8] = b"SignerAccount";
}

/// Compute a computation definition offset from the instruction name
/// This uses SHA256 and takes the first 4 bytes as u32
pub const fn comp_def_offset(name: &str) -> u32 {
    let hasher = sha2_const_stable::Sha256::new();
    let result = hasher.update(name.as_bytes()).finalize();
    u32::from_le_bytes([result[0], result[1], result[2], result[3]])
}

/// Derive MXE account PDA
/// Seeds: ["MXEAccount", mxe_program_id]
pub fn derive_mxe_pda(mxe_program_id: &Pubkey) -> (Pubkey, u8) {
    find_program_address(&[seeds::MXE_ACCOUNT, mxe_program_id], &ARCIUM_PROGRAM_ID)
}

/// Derive mempool account PDA
/// Seeds: ["Mempool", cluster_offset (u32 le bytes)]
pub fn derive_mempool_pda(cluster_offset: u32) -> (Pubkey, u8) {
    find_program_address(
        &[seeds::MEMPOOL, &cluster_offset.to_le_bytes()],
        &ARCIUM_PROGRAM_ID,
    )
}

/// Derive execpool account PDA
/// Seeds: ["Execpool", cluster_offset (u32 le bytes)]
pub fn derive_execpool_pda(cluster_offset: u32) -> (Pubkey, u8) {
    find_program_address(
        &[seeds::EXECPOOL, &cluster_offset.to_le_bytes()],
        &ARCIUM_PROGRAM_ID,
    )
}

/// Derive computation account PDA
/// Seeds: ["ComputationAccount", cluster_offset (u32), computation_offset (u64)]
pub fn derive_computation_pda(cluster_offset: u32, computation_offset: u64) -> (Pubkey, u8) {
    find_program_address(
        &[
            seeds::COMPUTATION_ACCOUNT,
            &cluster_offset.to_le_bytes(),
            &computation_offset.to_le_bytes(),
        ],
        &ARCIUM_PROGRAM_ID,
    )
}

/// Derive computation definition account PDA
/// Seeds: ["ComputationDefinitionAccount", mxe_program_id, comp_def_offset (u32)]
pub fn derive_comp_def_pda(mxe_program_id: &Pubkey, comp_def_offset: u32) -> (Pubkey, u8) {
    find_program_address(
        &[
            seeds::COMPUTATION_DEFINITION,
            mxe_program_id,
            &comp_def_offset.to_le_bytes(),
        ],
        &ARCIUM_PROGRAM_ID,
    )
}

/// Derive cluster account PDA
/// Seeds: ["Cluster", cluster_offset (u32)]
pub fn derive_cluster_pda(cluster_offset: u32) -> (Pubkey, u8) {
    find_program_address(
        &[seeds::CLUSTER, &cluster_offset.to_le_bytes()],
        &ARCIUM_PROGRAM_ID,
    )
}

/// Derive signer account PDA (for your program)
/// Seeds: ["SignerAccount"]
pub fn derive_signer_pda(program_id: &Pubkey) -> (Pubkey, u8) {
    find_program_address(&[seeds::SIGNER], program_id)
}
