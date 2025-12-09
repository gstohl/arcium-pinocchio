//! Pinarc - Pinocchio + Arcium Integration
//!
//! A lightweight wrapper to use Arcium's confidential computing
//! with Pinocchio instead of Anchor.

use pinocchio::{
    account_info::AccountInfo,
    entrypoint,
    instruction::{Seed, Signer},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvars::{rent::Rent, Sysvar},
    ProgramResult,
};

pub mod arcium;
pub mod pda;

pub use arcium::*;
pub use pda::*;

entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    // Instruction discriminator (first byte)
    let instruction = instruction_data
        .first()
        .ok_or(ProgramError::InvalidInstructionData)?;

    match instruction {
        // 0 = Initialize computation definition
        0 => process_init_comp_def(program_id, accounts, &instruction_data[1..]),
        // 1 = Queue computation (example: add two encrypted values)
        1 => process_queue_computation(program_id, accounts, &instruction_data[1..]),
        // 2 = Callback handler
        2 => process_callback(program_id, accounts, &instruction_data[1..]),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

/// Initialize a computation definition with the Arcium network
///
/// Instruction data format:
/// - circuit_len (u32, 4 bytes)
/// - cu_amount (u64, 8 bytes)
///
/// For the `add_together` instruction, parameters and outputs are hardcoded.
fn process_init_comp_def(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    // accounts[0] = payer (signer, mut)
    // accounts[1] = mxe_account (mut)
    // accounts[2] = comp_def_account (mut)
    // accounts[3] = system_program
    // accounts[4] = arcium_program

    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    if data.len() < 12 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let circuit_len = u32::from_le_bytes(
        data[0..4]
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?,
    );

    let cu_amount = u64::from_le_bytes(
        data[4..12]
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?,
    );

    // For add_together:
    // Input: Enc<Shared, InputValues> where InputValues = { v1: u8, v2: u8 }
    // This translates to: [X25519Pubkey, PlaintextU128 (nonce), Ciphertext, Ciphertext]
    let parameters = [
        Parameter::ArcisX25519Pubkey,
        Parameter::PlaintextU128,
        Parameter::Ciphertext,
        Parameter::Ciphertext,
    ];

    // Output: Enc<Shared, u16>
    // This translates to: Ciphertext
    let outputs = [Output::Ciphertext];

    let config = InitCompDefConfig {
        comp_def_offset: comp_def_offset("add_together"),
        mxe_program: program_id,
        circuit_len,
        parameters: &parameters,
        outputs: &outputs,
        cu_amount,
    };

    let account_refs: [&AccountInfo; 5] = [
        &accounts[0],
        &accounts[1],
        &accounts[2],
        &accounts[3],
        &accounts[4],
    ];

    init_computation_definition(&account_refs, &config)
}

/// Signer account space: 8 bytes discriminator + 1 byte bump = 9 bytes
const SIGNER_ACCOUNT_SPACE: usize = 9;

/// Queue a computation for encrypted execution
///
/// Instruction data format:
/// - computation_offset (u64, 8 bytes)
/// - ciphertext_0 (32 bytes) - encrypted v1
/// - ciphertext_1 (32 bytes) - encrypted v2
/// - encryption_pubkey (32 bytes) - X25519 public key
/// - nonce (u128, 16 bytes)
fn process_queue_computation(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    // accounts[0] = payer (signer, mut)
    // accounts[1] = sign_pda_account (mut, signer via PDA)
    // accounts[2] = computation_account (mut)
    // accounts[3] = mxe_account
    // accounts[4] = execpool_account (mut)
    // accounts[5] = mempool_account (mut)
    // accounts[6] = comp_def_account
    // accounts[7] = cluster_account (mut)
    // accounts[8] = pool_account (mut)
    // accounts[9] = system_program
    // accounts[10] = clock_account
    // accounts[11] = arcium_program

    if accounts.len() < 12 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    // Parse instruction data
    if data.len() < 120 {
        return Err(ProgramError::InvalidInstructionData);
    }

    let computation_offset = u64::from_le_bytes(
        data[0..8]
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?,
    );

    let mut ciphertext_0 = [0u8; 32];
    let mut ciphertext_1 = [0u8; 32];
    let mut pubkey = [0u8; 32];

    ciphertext_0.copy_from_slice(&data[8..40]);
    ciphertext_1.copy_from_slice(&data[40..72]);
    pubkey.copy_from_slice(&data[72..104]);

    let nonce = u128::from_le_bytes(
        data[104..120]
            .try_into()
            .map_err(|_| ProgramError::InvalidInstructionData)?,
    );

    // Build arguments using the new ArgListBuilder
    let args = ArgListBuilder::new()
        .x25519_pubkey(pubkey)
        .plaintext_u128(nonce)
        .encrypted_u8(ciphertext_0)
        .encrypted_u8(ciphertext_1);

    // Get signer PDA bump
    let (signer_pda, bump) = derive_signer_pda(program_id);

    // Verify signer PDA matches
    if signer_pda != *accounts[1].key() {
        return Err(ProgramError::InvalidSeeds);
    }

    // Prepare signer seeds using pinocchio's Seed type
    let bump_slice = [bump];
    let signer_seeds = [
        Seed::from(pda::seeds::SIGNER),
        Seed::from(&bump_slice),
    ];

    // Initialize the signer account if it doesn't exist yet
    let sign_pda_account = &accounts[1];
    if sign_pda_account.data_len() == 0 {
        // Account not initialized, create it
        let payer = &accounts[0];
        let system_program = &accounts[9];

        // Calculate rent
        let rent = Rent::get()?;
        let lamports = rent.minimum_balance(SIGNER_ACCOUNT_SPACE);

        // Create account using CPI to system program
        let signer = Signer::from(&signer_seeds);
        pinocchio_system::instructions::CreateAccount {
            from: payer,
            to: sign_pda_account,
            lamports,
            space: SIGNER_ACCOUNT_SPACE as u64,
            owner: program_id,
        }
        .invoke_signed(&[signer])?;

        // Initialize account data: write bump
        // Format: 8 byte discriminator (zeros) + 1 byte bump
        let mut account_data = sign_pda_account.try_borrow_mut_data()?;
        account_data[8] = bump;
    }

    // Convert AccountInfo slice to reference slice
    let account_refs: [&AccountInfo; 12] = [
        &accounts[0],
        &accounts[1],
        &accounts[2],
        &accounts[3],
        &accounts[4],
        &accounts[5],
        &accounts[6],
        &accounts[7],
        &accounts[8],
        &accounts[9],
        &accounts[10],
        &accounts[11],
    ];

    // Build callback instruction for our callback handler
    // Our callback instruction has discriminator = 2 (single byte for Pinocchio)
    // Required accounts: arcium_program, comp_def, mxe, computation, cluster, instructions_sysvar
    // Note: instructions_sysvar (Sysvar1nstructions1111111111111111111111111) is added by the ARX nodes
    const INSTRUCTIONS_SYSVAR: Pubkey = [
        0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x65,
        0x35, 0x50, 0x7b, 0x78, 0x1a, 0xdd, 0x54, 0x65,
        0x27, 0x9a, 0x3f, 0x42, 0x22, 0xda, 0x68, 0x1f,
        0x87, 0x6f, 0xd7, 0x51, 0xbb, 0x3f, 0xaf, 0x7d,
    ];

    let callback_accounts = [
        CallbackAccount { pubkey: &ARCIUM_PROGRAM_ID, is_writable: false },
        CallbackAccount { pubkey: accounts[6].key(), is_writable: false }, // comp_def_account
        CallbackAccount { pubkey: accounts[3].key(), is_writable: false }, // mxe_account
        CallbackAccount { pubkey: accounts[2].key(), is_writable: false }, // computation_account
        CallbackAccount { pubkey: accounts[7].key(), is_writable: false }, // cluster_account
        CallbackAccount { pubkey: &INSTRUCTIONS_SYSVAR, is_writable: false }, // instructions_sysvar
    ];

    let callback = CallbackInstruction {
        program_id,
        discriminator: &[2], // Our callback instruction discriminator
        accounts: &callback_accounts,
    };

    // Queue the computation
    queue_computation(
        &account_refs,
        program_id,
        computation_offset,
        comp_def_offset("add_together"),
        &args,
        Some(&callback),
        &signer_seeds,
    )
}

/// Handle callback from Arcium with computation results
fn process_callback(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    // accounts[0] = arcium_program
    // accounts[1] = comp_def_account
    // accounts[2] = mxe_account
    // accounts[3] = computation_account
    // accounts[4] = cluster_account
    // accounts[5] = instructions_sysvar

    if accounts.len() < 6 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }

    // Parse the signed computation output
    let output = SignedOutput::from_bytes(data)?;

    if !output.success {
        return Err(ProgramError::Custom(1)); // AbortedComputation
    }

    // The output.data contains the encrypted result
    // You would verify the BLS signature here using the cluster's public key
    // Then use the result as needed

    // For now, just log success (in a real program you'd do something with the result)
    pinocchio::log::sol_log("Callback received successfully");

    Ok(())
}
