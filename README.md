# arcium-pinocchio

> **EXPERIMENTAL**: This is an experimental integration of [Arcium](https://arcium.com) with [Pinocchio](https://github.com/anza-xyz/pinocchio). Use at your own risk.

A lightweight alternative to using Arcium with Anchor. This integration allows you to build Arcium-powered confidential computing programs using Pinocchio, resulting in significantly smaller program binaries (~33KB vs ~200KB with Anchor).

## Overview

Arcium provides Multi-Party Computation (MPC) capabilities on Solana, allowing you to perform computations on encrypted data. The official Arcium SDK uses Anchor, but this project demonstrates how to integrate with Arcium using Pinocchio instead.

## Prerequisites

- [Arcium CLI](https://docs.arcium.com) installed
- Rust with `cargo-build-sbf`
- Node.js (for testing)
- Solana CLI configured for localnet

## Project Structure

```
arcium-pinocchio/
├── src/
│   ├── lib.rs          # Main program entrypoint
│   ├── arcium.rs       # Arcium CPI helpers
│   └── pda.rs          # PDA derivation utilities
├── encrypted-ixs/      # Arcis encrypted instructions
│   └── src/lib.rs
├── Arcium.toml         # Arcium configuration
├── Anchor.toml         # Required for arcium CLI compatibility
└── test-full.mjs       # Integration test
```

## Key Differences from Anchor

### 1. Manual Instruction Discriminators

Anchor uses 8-byte discriminators derived from instruction names. With Pinocchio, we use simple single-byte discriminators:

```rust
match instruction {
    0 => process_init_comp_def(...),
    1 => process_queue_computation(...),
    2 => process_callback(...),
    _ => Err(ProgramError::InvalidInstructionData),
}
```

### 2. Manual CPI Serialization

Arcium's CPI instructions expect Anchor's serialization format. We manually serialize the instruction data:

```rust
// Discriminator (8 bytes - from Arcium IDL)
pub const INIT_COMP_DEF: [u8; 8] = [45, 185, 155, 17, 97, 77, 230, 73];
pub const QUEUE_COMPUTATION: [u8; 8] = [1, 149, 103, 13, 102, 227, 93, 164];

// Vec serialization uses 4-byte length prefix
fn serialize_vec_u32_len(buf: &mut [u8], offset: &mut usize, len: usize) {
    let len_u32 = len as u32;
    buf[*offset..*offset + 4].copy_from_slice(&len_u32.to_le_bytes());
    *offset += 4;
}
```

### 3. ArgumentRef Enum Values

The `ArgumentRef` enum must match Arcium's IDL exactly. Key values:

```rust
pub enum ArgumentRefType {
    PlaintextBool = 0,
    PlaintextU8 = 1,
    // ...
    PlaintextU128 = 6,    // For nonces
    // ...
    EncryptedU8 = 9,      // For encrypted u8 ciphertexts
    // ...
    X25519Pubkey = 15,    // For encryption public keys
    // ...
}
```

### 4. Signer PDA Initialization

Arcium requires a signer PDA owned by your program. With Anchor, this is handled by `init_if_needed`. With Pinocchio, we manually create it:

```rust
if sign_pda_account.data_len() == 0 {
    let rent = Rent::get()?;
    let lamports = rent.minimum_balance(SIGNER_ACCOUNT_SPACE);

    pinocchio_system::instructions::CreateAccount {
        from: payer,
        to: sign_pda_account,
        lamports,
        space: SIGNER_ACCOUNT_SPACE as u64,
        owner: program_id,
    }
    .invoke_signed(&[signer])?;

    // Write bump byte at offset 8
    let mut account_data = sign_pda_account.try_borrow_mut_data()?;
    account_data[8] = bump;
}
```

### 5. Callback Instructions

When queuing a computation, you must specify callback instructions with all required accounts:

```rust
let callback_accounts = [
    CallbackAccount { pubkey: &ARCIUM_PROGRAM_ID, is_writable: false },
    CallbackAccount { pubkey: comp_def_account, is_writable: false },
    CallbackAccount { pubkey: mxe_account, is_writable: false },
    CallbackAccount { pubkey: computation_account, is_writable: false },
    CallbackAccount { pubkey: cluster_account, is_writable: false },
    CallbackAccount { pubkey: &INSTRUCTIONS_SYSVAR, is_writable: false },
];

let callback = CallbackInstruction {
    program_id,
    discriminator: &[2], // Your callback instruction discriminator
    accounts: &callback_accounts,
};
```

### 6. Parameter and Output Types

Map your Arcis types to Arcium parameter types:

```rust
// For: Enc<Shared, InputValues> where InputValues = { v1: u8, v2: u8 }
let parameters = [
    Parameter::ArcisX25519Pubkey,  // Encryption public key
    Parameter::PlaintextU128,      // Nonce
    Parameter::Ciphertext,         // Encrypted v1
    Parameter::Ciphertext,         // Encrypted v2
];

// For: Enc<Shared, u16>
let outputs = [Output::Ciphertext];
```

## Building

1. Build encrypted instructions:
```bash
arcium build --no-program
```

2. Build the Solana program:
```bash
cargo build-sbf
```

## Testing with Localnet

1. Start Arcium localnet:
```bash
arcium localnet
```

2. Deploy your program:
```bash
solana program deploy target/deploy/arcium_pinocchio.so
```

3. Run the test:
```bash
ARCIUM_CLUSTER_OFFSET=0 node test-full.mjs
```

## Important Constants

### Arcium Program ID
```
BpaW2ZmCJnDwizWY8eM34JtVqp2kRgnmQcedSVc9USdP
```

### PDA Seeds
```rust
pub const MXE_ACCOUNT: &[u8] = b"MXEAccount";
pub const MEMPOOL: &[u8] = b"Mempool";
pub const EXECPOOL: &[u8] = b"Execpool";
pub const COMPUTATION_ACCOUNT: &[u8] = b"ComputationAccount";
pub const COMPUTATION_DEFINITION: &[u8] = b"ComputationDefinitionAccount";
pub const CLUSTER: &[u8] = b"Cluster";
pub const FEE_POOL: &[u8] = b"FeePool";
pub const CLOCK: &[u8] = b"ClockAccount";
pub const SIGNER: &[u8] = b"SignerAccount";
```

### Computation Definition Offset

Derived from SHA256 of the instruction name:

```rust
pub const fn comp_def_offset(name: &str) -> u32 {
    let hash = sha256(name.as_bytes());
    u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]])
}
```

## Caveats

1. **No macro support**: Unlike `arcium-anchor`, you must manually implement all account structures and CPI calls.

2. **Serialization must match exactly**: Any mismatch in serialization format will cause CPI failures.

3. **Callback accounts**: Make sure to include all 6 required accounts for callbacks, including the instructions sysvar.

4. **Testing**: Always test with `arcium localnet` first before deploying to devnet/mainnet.

5. **Version compatibility**: This was tested with `@arcium-hq/client` version 0.5.2. Other versions may have different IDL structures.

## Dependencies

```toml
[dependencies]
pinocchio = "0.9"
pinocchio-system = "0.3"
sha2-const-stable = "0.1"
```

## License

MIT

## Acknowledgments

- [Arcium](https://arcium.com) for the confidential computing network
- [Anza](https://github.com/anza-xyz) for Pinocchio
