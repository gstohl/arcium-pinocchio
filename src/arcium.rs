//! Arcium CPI (Cross-Program Invocation) helpers for Pinocchio
//!
//! This module provides functions to interact with the Arcium program
//! without depending on Anchor.

use pinocchio::{
    account_info::AccountInfo,
    cpi::slice_invoke_signed,
    instruction::{AccountMeta, Instruction, Seed, Signer},
    program_error::ProgramError,
    pubkey::Pubkey,
    ProgramResult,
};

use crate::pda::ARCIUM_PROGRAM_ID;

// ============================================================================
// Discriminators (from arcium.json IDL)
// ============================================================================

pub mod discriminators {
    /// init_computation_definition discriminator
    pub const INIT_COMP_DEF: [u8; 8] = [45, 185, 155, 17, 97, 77, 230, 73];
    /// queue_computation discriminator
    pub const QUEUE_COMPUTATION: [u8; 8] = [1, 149, 103, 13, 102, 227, 93, 164];
}

// ============================================================================
// Parameter & Output Types (for ComputationSignature)
// ============================================================================

/// Parameter types for computation definitions
#[repr(u8)]
#[derive(Clone, Copy, Debug)]
pub enum Parameter {
    PlaintextBool = 0,
    PlaintextU8 = 1,
    PlaintextU16 = 2,
    PlaintextU32 = 3,
    PlaintextU64 = 4,
    PlaintextU128 = 5,
    Ciphertext = 6,
    ArcisX25519Pubkey = 7,
    ArcisSignature = 8,
    PlaintextFloat = 9,
    PlaintextI8 = 10,
    PlaintextI16 = 11,
    PlaintextI32 = 12,
    PlaintextI64 = 13,
    PlaintextI128 = 14,
    PlaintextPoint = 15,
}

/// Output types for computation definitions
#[repr(u8)]
#[derive(Clone, Copy, Debug)]
pub enum Output {
    PlaintextBool = 0,
    PlaintextU8 = 1,
    PlaintextU16 = 2,
    PlaintextU32 = 3,
    PlaintextU64 = 4,
    PlaintextU128 = 5,
    Ciphertext = 6,
    ArcisX25519Pubkey = 7,
    PlaintextFloat = 8,
    PlaintextPoint = 9,
    PlaintextI8 = 10,
    PlaintextI16 = 11,
    PlaintextI32 = 12,
    PlaintextI64 = 13,
    PlaintextI128 = 14,
}

// ============================================================================
// ArgumentRef Types (for ArgumentList in queue_computation)
// ============================================================================

/// Argument reference types for queue_computation
/// These must match the Anchor enum variant ordering in the Arcium IDL
#[repr(u8)]
#[derive(Clone, Copy, Debug)]
pub enum ArgumentRefType {
    PlaintextBool = 0,
    PlaintextU8 = 1,
    PlaintextI8 = 2,
    PlaintextU16 = 3,  // index into plaintext_numbers
    PlaintextU32 = 4,
    PlaintextU64 = 5,
    PlaintextU128 = 6, // index into values_128_bit
    PlaintextFloat = 7,
    EncryptedBool = 8,
    EncryptedU8 = 9,   // index into byte_arrays
    EncryptedU16 = 10,
    EncryptedU32 = 11,
    EncryptedU64 = 12,
    EncryptedU128 = 13,
    EncryptedFloat = 14,
    X25519Pubkey = 15, // index into byte_arrays
    ArcisEd25519Signature = 16,
    Account = 17,
    PlaintextI16 = 18,
    PlaintextI32 = 19,
    PlaintextI64 = 20,
    PlaintextI128 = 21,
    EncryptedI8 = 22,
    EncryptedI16 = 23,
    EncryptedI32 = 24,
    EncryptedI64 = 25,
    EncryptedI128 = 26,
    PlaintextPoint = 27,
}

// ============================================================================
// Serialization Helpers
// ============================================================================

/// Serialize a u16 length-prefixed vector (Anchor's Vec serialization)
fn serialize_vec_u32_len(buf: &mut [u8], offset: &mut usize, len: usize) {
    let len_u32 = len as u32;
    buf[*offset..*offset + 4].copy_from_slice(&len_u32.to_le_bytes());
    *offset += 4;
}

/// Serialize a pubkey (32 bytes)
fn serialize_pubkey(buf: &mut [u8], offset: &mut usize, pubkey: &Pubkey) {
    buf[*offset..*offset + 32].copy_from_slice(pubkey);
    *offset += 32;
}

/// Serialize Option<T> with 1-byte tag (0=None, 1=Some)
fn serialize_option_none(buf: &mut [u8], offset: &mut usize) {
    buf[*offset] = 0;
    *offset += 1;
}

// ============================================================================
// Init Computation Definition
// ============================================================================

/// Configuration for initializing a computation definition
pub struct InitCompDefConfig<'a> {
    /// The computation definition offset (hash of instruction name)
    pub comp_def_offset: u32,
    /// The MXE program ID (your program's ID)
    pub mxe_program: &'a Pubkey,
    /// Length of the compiled circuit in bytes
    pub circuit_len: u32,
    /// Input parameters of the computation
    pub parameters: &'a [Parameter],
    /// Outputs of the computation
    pub outputs: &'a [Output],
    /// Compute units for this computation (weight)
    pub cu_amount: u64,
}

/// Initialize a computation definition with the Arcium program
///
/// # Accounts (in order)
/// 0. `[signer, writable]` Signer/Payer
/// 1. `[writable]` MXE Account (PDA)
/// 2. `[writable]` Computation Definition Account (PDA)
/// 3. `[]` System Program
/// 4. `[]` Arcium Program
pub fn init_computation_definition<'a>(
    accounts: &[&AccountInfo],
    config: &InitCompDefConfig,
) -> ProgramResult {
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let signer = accounts[0];
    let mxe_acc = accounts[1];
    let comp_def_acc = accounts[2];
    let system_program = accounts[3];

    // Build instruction data
    // Format:
    // - discriminator (8 bytes)
    // - comp_offset (u32, 4 bytes)
    // - mxe_program (Pubkey, 32 bytes)
    // - ComputationDefinitionMeta:
    //   - circuit_len (u32, 4 bytes)
    //   - ComputationSignature:
    //     - parameters (Vec<Parameter>: 4 bytes len + N bytes)
    //     - outputs (Vec<Output>: 4 bytes len + N bytes)
    // - circuit_source_override (Option<CircuitSource>: 1 byte None)
    // - cu_amount (u64, 8 bytes)
    // - finalization_authority (Option<Pubkey>: 1 byte None)

    let params_len = config.parameters.len();
    let outputs_len = config.outputs.len();

    let mut data = [0u8; 256]; // Should be enough
    let mut offset = 0;

    // Discriminator
    data[offset..offset + 8].copy_from_slice(&discriminators::INIT_COMP_DEF);
    offset += 8;

    // comp_offset (u32)
    data[offset..offset + 4].copy_from_slice(&config.comp_def_offset.to_le_bytes());
    offset += 4;

    // mxe_program (Pubkey)
    serialize_pubkey(&mut data, &mut offset, config.mxe_program);

    // ComputationDefinitionMeta.circuit_len (u32)
    data[offset..offset + 4].copy_from_slice(&config.circuit_len.to_le_bytes());
    offset += 4;

    // ComputationSignature.parameters (Vec<Parameter>)
    serialize_vec_u32_len(&mut data, &mut offset, params_len);
    for param in config.parameters {
        data[offset] = *param as u8;
        offset += 1;
    }

    // ComputationSignature.outputs (Vec<Output>)
    serialize_vec_u32_len(&mut data, &mut offset, outputs_len);
    for out in config.outputs {
        data[offset] = *out as u8;
        offset += 1;
    }

    // circuit_source_override: None
    serialize_option_none(&mut data, &mut offset);

    // cu_amount (u64)
    data[offset..offset + 8].copy_from_slice(&config.cu_amount.to_le_bytes());
    offset += 8;

    // finalization_authority: None
    serialize_option_none(&mut data, &mut offset);

    // Build account metas
    let account_metas = [
        AccountMeta::writable_signer(signer.key()),
        AccountMeta::writable(mxe_acc.key()),
        AccountMeta::writable(comp_def_acc.key()),
        AccountMeta::readonly(system_program.key()),
    ];

    let instruction = Instruction {
        program_id: &ARCIUM_PROGRAM_ID,
        accounts: &account_metas,
        data: &data[..offset],
    };

    // Invoke without signer seeds (regular CPI)
    slice_invoke_signed(&instruction, accounts, &[])
}

// ============================================================================
// Queue Computation
// ============================================================================

/// Builder for Arcium computation arguments (ArgumentList)
pub struct ArgListBuilder {
    /// Serialized argument references
    args: [u8; 64],
    args_len: usize,
    /// 32-byte arrays (ciphertexts, pubkeys)
    byte_arrays: [[u8; 32]; 8],
    byte_arrays_len: usize,
    /// 64-bit plaintext numbers
    plaintext_numbers: [u64; 8],
    plaintext_numbers_len: usize,
    /// 128-bit values
    values_128_bit: [u128; 4],
    values_128_bit_len: usize,
}

impl ArgListBuilder {
    pub const fn new() -> Self {
        Self {
            args: [0u8; 64],
            args_len: 0,
            byte_arrays: [[0u8; 32]; 8],
            byte_arrays_len: 0,
            plaintext_numbers: [0u64; 8],
            plaintext_numbers_len: 0,
            values_128_bit: [0u128; 4],
            values_128_bit_len: 0,
        }
    }

    /// Add an X25519 public key argument
    pub fn x25519_pubkey(mut self, key: [u8; 32]) -> Self {
        let idx = self.byte_arrays_len;
        self.byte_arrays[idx] = key;
        self.byte_arrays_len += 1;

        // ArgumentRef::X25519Pubkey(index)
        self.args[self.args_len] = ArgumentRefType::X25519Pubkey as u8;
        self.args[self.args_len + 1] = idx as u8;
        self.args_len += 2;

        self
    }

    /// Add a plaintext u128 value (e.g., nonce)
    pub fn plaintext_u128(mut self, value: u128) -> Self {
        let idx = self.values_128_bit_len;
        self.values_128_bit[idx] = value;
        self.values_128_bit_len += 1;

        // ArgumentRef::PlaintextU128(index)
        self.args[self.args_len] = ArgumentRefType::PlaintextU128 as u8;
        self.args[self.args_len + 1] = idx as u8;
        self.args_len += 2;

        self
    }

    /// Add an encrypted u8 ciphertext (32 bytes)
    pub fn encrypted_u8(mut self, ct: [u8; 32]) -> Self {
        let idx = self.byte_arrays_len;
        self.byte_arrays[idx] = ct;
        self.byte_arrays_len += 1;

        // ArgumentRef::EncryptedU8(index)
        self.args[self.args_len] = ArgumentRefType::EncryptedU8 as u8;
        self.args[self.args_len + 1] = idx as u8;
        self.args_len += 2;

        self
    }

    /// Add an encrypted ciphertext (32 bytes) - alias for encrypted_u8
    pub fn ciphertext(self, ct: [u8; 32]) -> Self {
        self.encrypted_u8(ct)
    }

    /// Add a plaintext u8 value (inline)
    pub fn plaintext_u8(mut self, value: u8) -> Self {
        self.args[self.args_len] = ArgumentRefType::PlaintextU8 as u8;
        self.args[self.args_len + 1] = value;
        self.args_len += 2;
        self
    }

    /// Add a plaintext bool value (inline)
    pub fn plaintext_bool(mut self, value: bool) -> Self {
        self.args[self.args_len] = ArgumentRefType::PlaintextBool as u8;
        self.args[self.args_len + 1] = if value { 1 } else { 0 };
        self.args_len += 2;
        self
    }

    /// Serialize the ArgumentList to bytes
    /// Returns (data, length)
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut offset = 0;

        // args: Vec<ArgumentRef> - serialize as pairs of (type, value/index)
        serialize_vec_u32_len(buf, &mut offset, self.args_len / 2);
        buf[offset..offset + self.args_len].copy_from_slice(&self.args[..self.args_len]);
        offset += self.args_len;

        // byte_arrays: Vec<[u8; 32]>
        serialize_vec_u32_len(buf, &mut offset, self.byte_arrays_len);
        for i in 0..self.byte_arrays_len {
            buf[offset..offset + 32].copy_from_slice(&self.byte_arrays[i]);
            offset += 32;
        }

        // plaintext_numbers: Vec<u64>
        serialize_vec_u32_len(buf, &mut offset, self.plaintext_numbers_len);
        for i in 0..self.plaintext_numbers_len {
            buf[offset..offset + 8].copy_from_slice(&self.plaintext_numbers[i].to_le_bytes());
            offset += 8;
        }

        // values_128_bit: Vec<u128>
        serialize_vec_u32_len(buf, &mut offset, self.values_128_bit_len);
        for i in 0..self.values_128_bit_len {
            buf[offset..offset + 16].copy_from_slice(&self.values_128_bit[i].to_le_bytes());
            offset += 16;
        }

        // accounts: Vec<AccountArgument> - empty for now
        serialize_vec_u32_len(buf, &mut offset, 0);

        offset
    }
}

impl Default for ArgListBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Callback account for queue_computation
pub struct CallbackAccount<'a> {
    pub pubkey: &'a Pubkey,
    pub is_writable: bool,
}

/// Callback instruction for queue_computation
pub struct CallbackInstruction<'a> {
    pub program_id: &'a Pubkey,
    pub discriminator: &'a [u8],
    pub accounts: &'a [CallbackAccount<'a>],
}

impl<'a> CallbackInstruction<'a> {
    /// Serialize the callback instruction
    pub fn serialize(&self, buf: &mut [u8]) -> usize {
        let mut offset = 0;

        // program_id (32 bytes)
        buf[offset..offset + 32].copy_from_slice(self.program_id);
        offset += 32;

        // discriminator (Vec<u8>: 4 bytes len + data)
        serialize_vec_u32_len(buf, &mut offset, self.discriminator.len());
        buf[offset..offset + self.discriminator.len()].copy_from_slice(self.discriminator);
        offset += self.discriminator.len();

        // accounts (Vec<CallbackAccount>: 4 bytes len + accounts)
        serialize_vec_u32_len(buf, &mut offset, self.accounts.len());
        for acc in self.accounts {
            // pubkey (32 bytes)
            buf[offset..offset + 32].copy_from_slice(acc.pubkey);
            offset += 32;
            // is_writable (1 byte)
            buf[offset] = if acc.is_writable { 1 } else { 0 };
            offset += 1;
        }

        offset
    }
}

/// Queue a computation with the Arcium network
///
/// # Accounts (in order)
/// 0. `[signer, writable]` Payer
/// 1. `[signer]` Sign PDA (program's signer account)
/// 2. `[writable]` Computation Account (PDA)
/// 3. `[]` MXE Account (PDA)
/// 4. `[writable]` Executing Pool Account (PDA)
/// 5. `[writable]` Mempool Account (PDA)
/// 6. `[]` Computation Definition Account (PDA)
/// 7. `[writable]` Cluster Account (PDA)
/// 8. `[writable]` Pool Account (Fee Pool PDA)
/// 9. `[]` System Program
/// 10. `[]` Clock Account (PDA)
/// 11. `[]` Arcium Program
pub fn queue_computation<'a>(
    accounts: &[&AccountInfo],
    mxe_program: &Pubkey,
    computation_offset: u64,
    comp_def_offset: u32,
    args: &ArgListBuilder,
    callback: Option<&CallbackInstruction>,
    signer_seeds: &[Seed],
) -> ProgramResult {
    if accounts.len() < 12 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    let payer = accounts[0];
    let sign_pda = accounts[1];
    let comp_acc = accounts[2];
    let mxe_acc = accounts[3];
    let exec_pool = accounts[4];
    let mempool = accounts[5];
    let comp_def_acc = accounts[6];
    let cluster = accounts[7];
    let pool_acc = accounts[8];
    let system_program = accounts[9];
    let clock = accounts[10];

    // Build instruction data
    // Format:
    // - discriminator (8 bytes)
    // - comp_offset (u64, 8 bytes)
    // - computation_definition_offset (u32, 4 bytes)
    // - cluster_index (Option<u16>: 1 byte None)
    // - args (ArgumentList: variable)
    // - mxe_program (Pubkey, 32 bytes)
    // - callback_url (Option<String>: 1 byte None)
    // - custom_callback_instructions (Vec<CallbackInstruction>: 4 bytes len + data)
    // - callback_transactions_required (u8)
    // - output_delivery_fee (u64)
    // - cu_price_micro (u64)

    let mut data = [0u8; 1024]; // Increase buffer for callback
    let mut offset = 0;

    // Discriminator
    data[offset..offset + 8].copy_from_slice(&discriminators::QUEUE_COMPUTATION);
    offset += 8;

    // comp_offset (u64)
    data[offset..offset + 8].copy_from_slice(&computation_offset.to_le_bytes());
    offset += 8;

    // computation_definition_offset (u32)
    data[offset..offset + 4].copy_from_slice(&comp_def_offset.to_le_bytes());
    offset += 4;

    // cluster_index: None
    serialize_option_none(&mut data, &mut offset);

    // args (ArgumentList)
    let args_len = args.serialize(&mut data[offset..]);
    offset += args_len;

    // mxe_program (Pubkey)
    serialize_pubkey(&mut data, &mut offset, mxe_program);

    // callback_url: None
    serialize_option_none(&mut data, &mut offset);

    // custom_callback_instructions
    if let Some(cb) = callback {
        serialize_vec_u32_len(&mut data, &mut offset, 1);
        let cb_len = cb.serialize(&mut data[offset..]);
        offset += cb_len;
        // callback_transactions_required: 1
        data[offset] = 1;
    } else {
        serialize_vec_u32_len(&mut data, &mut offset, 0);
        // callback_transactions_required: 0
        data[offset] = 0;
    }
    offset += 1;

    // output_delivery_fee: 0
    data[offset..offset + 8].copy_from_slice(&0u64.to_le_bytes());
    offset += 8;

    // cu_price_micro: 0
    data[offset..offset + 8].copy_from_slice(&0u64.to_le_bytes());
    offset += 8;

    // Build account metas (order from IDL)
    let account_metas = [
        AccountMeta::writable_signer(payer.key()),
        AccountMeta::readonly_signer(sign_pda.key()),
        AccountMeta::writable(comp_acc.key()),
        AccountMeta::readonly(mxe_acc.key()),
        AccountMeta::writable(exec_pool.key()),
        AccountMeta::writable(mempool.key()),
        AccountMeta::readonly(comp_def_acc.key()),
        AccountMeta::writable(cluster.key()),
        AccountMeta::writable(pool_acc.key()),
        AccountMeta::readonly(system_program.key()),
        AccountMeta::readonly(clock.key()),
    ];

    let instruction = Instruction {
        program_id: &ARCIUM_PROGRAM_ID,
        accounts: &account_metas,
        data: &data[..offset],
    };

    // Create signer from seeds
    let signer = Signer::from(signer_seeds);

    // Invoke with signer seeds for PDA signing
    slice_invoke_signed(&instruction, accounts, &[signer])
}

// ============================================================================
// Callback Output Parsing
// ============================================================================

/// Signed computation output structure
pub struct SignedOutput<'a> {
    pub success: bool,
    pub data: &'a [u8],
    pub signature: &'a [u8],
}

impl<'a> SignedOutput<'a> {
    /// Parse a signed output from raw bytes
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, ProgramError> {
        if bytes.is_empty() {
            return Err(ProgramError::InvalidInstructionData);
        }

        match bytes[0] {
            0 => {
                // Success variant
                if bytes.len() < 65 {
                    return Err(ProgramError::InvalidInstructionData);
                }

                let data_len = bytes.len() - 1 - 64;
                let data = &bytes[1..1 + data_len];
                let signature = &bytes[1 + data_len..];

                Ok(Self {
                    success: true,
                    data,
                    signature,
                })
            }
            1 => {
                // Failure variant
                Ok(Self {
                    success: false,
                    data: &[],
                    signature: &[],
                })
            }
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }
}

/// Encrypted output wrapper with decryption metadata
pub struct EncryptedOutput<'a> {
    pub nonce: u128,
    pub ciphertexts: &'a [u8],
    pub count: usize,
}

impl<'a> EncryptedOutput<'a> {
    /// Parse encrypted output (shared encryption)
    /// Format: pubkey (32) + nonce (16) + ciphertext count (1) + ciphertexts (32 each)
    pub fn from_shared_bytes(bytes: &'a [u8]) -> Result<Self, ProgramError> {
        if bytes.len() < 49 {
            return Err(ProgramError::InvalidInstructionData);
        }

        // Skip pubkey (first 32 bytes)
        let nonce = u128::from_le_bytes(
            bytes[32..48]
                .try_into()
                .map_err(|_| ProgramError::InvalidInstructionData)?,
        );
        let count = bytes[48] as usize;

        if bytes.len() < 49 + count * 32 {
            return Err(ProgramError::InvalidInstructionData);
        }

        Ok(Self {
            nonce,
            ciphertexts: &bytes[49..49 + count * 32],
            count,
        })
    }

    /// Get a specific ciphertext by index
    pub fn get_ciphertext(&self, index: usize) -> Option<&[u8]> {
        if index >= self.count {
            return None;
        }
        let start = index * 32;
        Some(&self.ciphertexts[start..start + 32])
    }
}
